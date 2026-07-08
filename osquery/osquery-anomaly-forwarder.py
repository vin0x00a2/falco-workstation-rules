#!/usr/bin/env python3
"""osquery-anomaly-forwarder — turn osquery differential results into Discord
alerts, with per-query filtering so the churn stays out of your feed.

osquery already runs differential process/state queries (see osquery.conf) and
writes every add/remove to /var/log/osquery/osqueryd.results.log — but nothing
consumes that file. A naive tail-and-post would have sent ~10k events over a
few weeks (chrome V8 JIT RWX regions, USB-audio kernel modules, clang build
churn). This forwarder splits the queries into two tiers:

  Tier 1 (paged to Discord on detection, ~<1/day):
    - identity_file_modifications   writes to /etc/passwd,shadow,group,gshadow
    - crontab_entries               new cron (persistence)
    - uid_zero_accounts             backdoor root accounts
    - external_listeners            new non-loopback listener (allowlisted)
    - ld_preload_processes          library injection (snap-allowlisted)
    - processes_in_delivery_zones   a process running from /tmp, /dev/shm, ...

  Tier 2 (accumulated to a state file for the weekly digest, NOT paged):
    - anonymous_rwx_regions         JIT/packer memory — too churny to page
    - processes_deleted_binary      deleted-backing-binary procs — dev churn
    - kernel_modules_inventory      module load/unload — USB churn
      ...except a kernel module whose name has never been seen before, which
      is promoted to a Tier-1 page (new-module-vs-baseline).

Design mirrors /usr/local/sbin/security-alert-forwarder.py: tail the source,
filter, dedup, post via /usr/local/sbin/discord-notify.sh (webhook stays in
/etc/falco-secrets.env, never in argv).

Modes:
  (default)     follow the log, page Tier-1, accumulate Tier-2.
  --dry-run     parse + filter but DO NOT post; print what WOULD be paged.
                Reads the whole file from the start (ignores the cursor) so you
                can audit historical signal before going live.
  --digest      emit the weekly Tier-2 digest to Discord, then reset the
                accumulator. (Run from a systemd timer.)
"""
import argparse
import collections
import json
import os
import re
import subprocess
import sys
import time

NOTIFIER = "/usr/local/sbin/discord-notify.sh"
RESULTS_LOG = "/var/log/osquery/osqueryd.results.log"
STATE_DIR = "/var/lib/osquery-anomaly-forwarder"
CURSOR_FILE = os.path.join(STATE_DIR, "offset")          # byte offset into the log
DIGEST_FILE = os.path.join(STATE_DIR, "digest.json")     # Tier-2 accumulator
BASELINE_KMOD = os.path.join(STATE_DIR, "kmod-baseline.json")  # seen module names
SEEN_FILE = os.path.join(STATE_DIR, "seen.json")         # dedup cache (Tier-1)

WINDOW = 15          # seconds — batch Tier-1 pages at most this often
DEDUP_TTL = 6 * 3600  # don't re-page an identical Tier-1 signature within 6h

TIER1 = {
    "identity_file_modifications",
    "crontab_entries",
    "uid_zero_accounts",
    "external_listeners",
    "ld_preload_processes",
    "processes_in_delivery_zones",
}
TIER2 = {
    "anonymous_rwx_regions",
    "processes_deleted_binary",
    "kernel_modules_inventory",
}

# ---------------------------------------------------------------------------
# Tier-1 allowlists — suppress the benign-but-matching rows. Every predicate
# returns True if the row is KNOWN-GOOD (i.e. should NOT page).
# ---------------------------------------------------------------------------

# Browsers and Electron apps open ephemeral high UDP ports (WebRTC / QUIC)
# constantly — osquery's listening_ports reports these and they are pure churn.
_EPHEMERAL_UDP_PROCS = {"chrome", "chromium", "firefox", "code", "electron",
                        "slack", "teams", "spotify"}


def _benign_listener(c):
    name = c.get("name", "")
    addr = c.get("address", "")
    proto = c.get("protocol", "")
    try:
        port = int(c.get("port", "0"))
    except ValueError:
        port = 0
    # libvirt dnsmasq (DHCP/DNS for the VM bridge).
    if name == "dnsmasq":
        return True
    # multicast / mDNS group addresses are not real inbound listeners.
    if addr.startswith("224.") or addr.startswith("ff") or addr == "224.0.0.251":
        return True
    # Browser/Electron WebRTC+QUIC: UDP (proto 17) on an ephemeral port
    # (>=32768). These are outbound-associated sockets, not real servers.
    if name in _EPHEMERAL_UDP_PROCS and proto == "17" and port >= 32768:
        return True
    return False


# Stock Debian/Ubuntu system cron entries — present on every install, reported
# as "added" on osquery's first run. A genuinely new cron (attacker persistence)
# will not match these exact commands.
_SYSTEM_CRON_MARKERS = (
    "run-parts --report /etc/cron.",
    "e2scrub_all",
    "debian-sa1",                 # sysstat
    "/etc/init.d/anacron",
    "invoke-rc.d anacron",
)


def _benign_crontab(c):
    cmd = c.get("command", "")
    path = c.get("path", "")
    # Only trust entries in the system crontab locations…
    if path not in ("/etc/crontab",) and not path.startswith("/etc/cron.d/"):
        return False
    # …that match a known stock command.
    return any(m in cmd for m in _SYSTEM_CRON_MARKERS)


def _benign_ld_preload(c):
    # Mirror the Falco carve-out: the snap desktop-launch / firefox helpers set
    # LD_PRELOAD pointing into the read-only snap squashfs.
    val = c.get("value", "")
    return "/snap/" in val and "bindtextdomain.so" in val


def _benign_delivery_zone(c):
    # No blanket allowlist here — a process executing from /tmp or /dev/shm is
    # exactly what we want to hear about. (Left as a hook if a legit dev tool
    # shows up; keep it empty so nothing is silently trusted.)
    return False


# Map Tier-1 query -> allowlist predicate (absent = always page on 'added').
TIER1_ALLOWLIST = {
    "external_listeners": _benign_listener,
    "ld_preload_processes": _benign_ld_preload,
    "processes_in_delivery_zones": _benign_delivery_zone,
    "crontab_entries": _benign_crontab,
}

# Which columns to show in the alert body, per query (keeps output readable).
DISPLAY_COLS = {
    "identity_file_modifications": ("path", "mtime", "uid", "mode"),
    "crontab_entries": ("event", "minute", "hour", "command", "path"),
    "uid_zero_accounts": ("username", "uid", "gid", "shell", "directory"),
    "external_listeners": ("name", "address", "port", "protocol", "pid"),
    "ld_preload_processes": ("name", "pid", "value"),
    "processes_in_delivery_zones": ("name", "path", "cmdline", "uid", "pid"),
    "kernel_modules_inventory": ("name", "address"),
}


def _fmt_row(query, c):
    cols = DISPLAY_COLS.get(query)
    if cols:
        parts = [f"{k}={c[k]}" for k in cols if c.get(k) not in (None, "")]
    else:
        parts = [f"{k}={v}" for k, v in c.items()]
    return " ".join(parts)


# ---------------------------------------------------------------------------
# State helpers
# ---------------------------------------------------------------------------

def _load_json(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except (FileNotFoundError, ValueError):
        return default


def _save_json(path, obj):
    os.makedirs(STATE_DIR, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(obj, f)
    os.replace(tmp, path)


def post(title, body):
    if not body:
        return
    try:
        subprocess.run([NOTIFIER, "--title", title, body], check=False, timeout=15)
    except Exception as e:
        print(f"osquery-fwd: notify failed: {e}", file=sys.stderr, flush=True)


# ---------------------------------------------------------------------------
# Core classification: given a parsed osquery event, decide what to do.
# Returns ("page", text) | ("digest", None) | ("skip", None).
# ---------------------------------------------------------------------------

def classify(evt, baseline_kmod):
    if evt.get("action") != "added":
        return ("skip", None)
    query = evt.get("name", "")
    cols = evt.get("columns", {}) or {}

    if query in TIER1:
        allow = TIER1_ALLOWLIST.get(query)
        if allow and allow(cols):
            return ("skip", None)
        return ("page", f"[{query}] {_fmt_row(query, cols)}")

    if query == "kernel_modules_inventory":
        name = cols.get("name", "")
        # Promote a never-before-seen module name to a Tier-1 page.
        if name and name not in baseline_kmod:
            baseline_kmod[name] = int(time.time())
            return ("page", f"[new_kernel_module] {_fmt_row(query, cols)}")
        return ("digest", None)

    if query in TIER2:
        return ("digest", None)

    # Unknown query — be conservative, record to digest rather than drop.
    return ("digest", None)


def _dedup_key(text):
    # Collapse volatile fields (pid, mtime, addresses) so we don't re-page the
    # same finding every poll interval.
    k = re.sub(r"\b(pid|mtime|address|start|end)=\S+", "", text)
    return re.sub(r"\s+", " ", k).strip()


# ---------------------------------------------------------------------------
# Modes
# ---------------------------------------------------------------------------

def run_dry():
    """Replay the whole log, print what WOULD page. No posts, no state writes."""
    baseline = dict(_load_json(BASELINE_KMOD, {}))
    would_page = []
    digest = collections.Counter()
    with open(RESULTS_LOG, errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                evt = json.loads(line)
            except ValueError:
                continue
            kind, text = classify(evt, baseline)
            if kind == "page":
                would_page.append(text)
            elif kind == "digest":
                digest[evt.get("name", "?")] += 1
    # Dedup the page list the same way the live path would.
    seen = {}
    deduped = []
    for t in would_page:
        key = _dedup_key(t)
        if key in seen:
            continue
        seen[key] = True
        deduped.append(t)
    print(f"=== DRY RUN over {RESULTS_LOG} ===")
    print(f"Tier-1 pages (raw):     {len(would_page)}")
    print(f"Tier-1 pages (deduped): {len(deduped)}")
    print()
    for t in deduped:
        print("  PAGE:", t)
    print()
    print("Tier-2 (would go to weekly digest):")
    for q, n in digest.most_common():
        print(f"  {n:6d}  {q}")


def run_digest():
    """Emit the accumulated Tier-2 digest, then reset it."""
    digest = _load_json(DIGEST_FILE, {})
    if not digest:
        print("osquery-fwd: digest empty, nothing to send", flush=True)
        return
    lines = []
    for query, counts in sorted(digest.items()):
        total = sum(counts.values()) if isinstance(counts, dict) else counts
        lines.append(f"{query}: {total} events")
        if isinstance(counts, dict):
            top = sorted(counts.items(), key=lambda kv: -kv[1])[:5]
            for name, n in top:
                lines.append(f"    {n:5d}  {name}")
    post("📊 osquery weekly anomaly digest", "\n".join(lines))
    _save_json(DIGEST_FILE, {})


def run_follow():
    """Tail the results log; page Tier-1, accumulate Tier-2."""
    os.makedirs(STATE_DIR, exist_ok=True)
    baseline = _load_json(BASELINE_KMOD, {})
    digest = _load_json(DIGEST_FILE, {})
    seen = _load_json(SEEN_FILE, {})

    # First run (no cursor yet): start from the END of the log so we don't
    # replay weeks of historical "added" events (identity-file initial
    # population, etc.) as a startup burst — mirrors the Falco forwarder's
    # seek_tail. Subsequent runs resume from the saved byte offset.
    cursor = _load_json(CURSOR_FILE, None)
    if cursor is None:
        try:
            offset = os.path.getsize(RESULTS_LOG)
        except OSError:
            offset = 0
        print("osquery-fwd: first run, starting from end of log", flush=True)
    else:
        offset = cursor.get("offset", 0)

    # If the log was rotated/truncated, restart from the top.
    try:
        if os.path.getsize(RESULTS_LOG) < offset:
            offset = 0
    except OSError:
        offset = 0

    print(f"osquery-fwd: following {RESULTS_LOG} from offset {offset}", flush=True)
    pending = []
    last_flush = time.time()

    while True:
        with open(RESULTS_LOG, errors="replace") as f:
            f.seek(offset)
            # Use readline() (not `for line in f`) so we can call f.tell():
            # iterating a file object with for-in disables tell() due to the
            # read-ahead buffer, which raised OSError and crash-looped the unit.
            while True:
                line = f.readline()
                if not line:
                    break  # EOF
                if not line.endswith("\n"):
                    break  # partial line; wait for the writer to finish it
                offset = f.tell()
                line = line.strip()
                if not line:
                    continue
                try:
                    evt = json.loads(line)
                except ValueError:
                    continue
                kind, text = classify(evt, baseline)
                if kind == "page":
                    key = _dedup_key(text)
                    now = int(time.time())
                    if now - seen.get(key, 0) < DEDUP_TTL:
                        continue
                    seen[key] = now
                    pending.append(text)
                elif kind == "digest":
                    q = evt.get("name", "?")
                    sub = (evt.get("columns", {}) or {}).get("name", q)
                    digest.setdefault(q, {})
                    digest[q][sub] = digest[q].get(sub, 0) + 1

        # Flush a batched page + persist state.
        if pending and (time.time() - last_flush) >= WINDOW:
            post("🔎 osquery process anomaly", "\n".join(pending))
            pending = []
            last_flush = time.time()
        # Prune the dedup cache.
        cutoff = int(time.time()) - DEDUP_TTL
        seen = {k: v for k, v in seen.items() if v >= cutoff}
        _save_json(CURSOR_FILE, {"offset": offset})
        _save_json(DIGEST_FILE, digest)
        _save_json(BASELINE_KMOD, baseline)
        _save_json(SEEN_FILE, seen)
        time.sleep(WINDOW)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--dry-run", action="store_true",
                    help="replay the whole log, print what would page, post nothing")
    ap.add_argument("--digest", action="store_true",
                    help="emit the weekly Tier-2 digest and reset the accumulator")
    args = ap.parse_args()
    if args.dry_run:
        run_dry()
    elif args.digest:
        run_digest()
    else:
        run_follow()


if __name__ == "__main__":
    main()
