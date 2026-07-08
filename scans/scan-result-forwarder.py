#!/usr/bin/env python3
"""scan-result-forwarder — surface the security scanners' findings to Discord,
on detection only, with per-scanner baseline/diff so known false positives and
unchanged state stay quiet.

The workstation runs several scanners on timers (clamdscan, yara-memscan,
rkhunter, chkrootkit, trivy, lynis) that write to /var/log/security-scans/ (and
a couple to the journal). Nothing consumed those results — a clean scan and a
real hit were equally invisible. This forwarder posts to Discord only when a
scan actually finds something *new*, and separately when a scan fails to run at
all (silent-death detection, mirroring falco-healthcheck).

Detection semantics per scanner (tuned against real output — most raw counts
are false-positive-laden, so we diff against a per-scanner baseline):

  clamdscan   -> log lines ending in "FOUND" (malware). Clean log => silent.
  yara-memscan-> "scan complete: N hit(s)" with N > 0.
  rkhunter    -> NEW "Warning:" lines vs baseline. rkhunter's raw warnings and
                 "Possible rootkits" count are dominated by benign hidden-file
                 / dev-node FPs on a desktop, so only previously-unseen warning
                 text pages.
  chkrootkit  -> journal lines containing "INFECTED" (excluding "not infected").
  trivy       -> NEW CVE IDs vs the previous scan's set (first run seeds the
                 baseline silently — the current scan has 4,400+ HIGH/CRIT, most
                 Ubuntu-ESM + Go-module noise, so only newly-appearing IDs page).
  lynis       -> hardening_index DROP vs the previous run.

Plus: any scanner whose timer's last run FAILED (systemctl) pages once.

Run modes:
  --check            evaluate all scanners now, page on new findings, update
                     baselines. (Invoked from a systemd timer after scans run.)
  --dry-run          evaluate but post nothing; print what would page.
  --seed-baselines   record current state as the baseline WITHOUT paging (run
                     once at install so the first --check doesn't dump history).
"""
import argparse
import glob
import json
import os
import re
import subprocess
import sys

NOTIFIER = "/usr/local/sbin/discord-notify.sh"
SCAN_DIR = "/var/log/security-scans"
RKHUNTER_LOG = "/var/log/rkhunter.log"
STATE_DIR = "/var/lib/scan-result-forwarder"

# Timers whose failure-to-run should page.
SCAN_UNITS = [
    "clamdscan-weekly.service",
    "yara-memscan.service",
    "rkhunter.service",
    "chkrootkit.service",
    "trivy-weekly.service",
    "lynis-monthly.service",
]


def _state_path(name):
    return os.path.join(STATE_DIR, name)


def _load(name, default):
    try:
        with open(_state_path(name)) as f:
            return json.load(f)
    except (FileNotFoundError, ValueError):
        return default


def _save(name, obj):
    os.makedirs(STATE_DIR, exist_ok=True)
    tmp = _state_path(name) + ".tmp"
    with open(tmp, "w") as f:
        json.dump(obj, f)
    os.replace(tmp, _state_path(name))


def post(title, body, dry):
    line = f"[{title}] {body}"
    if dry:
        print("  WOULD PAGE:", line)
        return
    try:
        subprocess.run([NOTIFIER, "--title", title, body], check=False, timeout=15)
    except Exception as e:
        print(f"scan-fwd: notify failed: {e}", file=sys.stderr, flush=True)


def _latest(pattern):
    """Newest file matching a glob under SCAN_DIR (ignoring empty rotations)."""
    files = [f for f in glob.glob(os.path.join(SCAN_DIR, pattern))
             if os.path.isfile(f) and os.path.getsize(f) > 0]
    if not files:
        return None
    return max(files, key=os.path.getmtime)


def _read(path):
    try:
        with open(path, errors="replace") as f:
            return f.read()
    except OSError:
        return ""


# ---------------------------------------------------------------------------
# Per-scanner checks. Each returns a list of (title, body) pairs to page.
# `mode` is "check" (update baseline + return findings) or "seed" (update
# baseline, return nothing) or "dry" (return findings, don't touch baseline).
# ---------------------------------------------------------------------------

def check_clamdscan(mode):
    log = _latest("clamdscan-*.log*")
    if not log:
        return []
    found = [ln for ln in _read(log).splitlines() if ln.rstrip().endswith("FOUND")]
    if found and mode != "seed":
        return [("🦠 ClamAV detection",
                 f"{len(found)} infected file(s) in {os.path.basename(log)}:\n"
                 + "\n".join(found[:15]))]
    return []


def check_yara(mode):
    log = _latest("yara-memscan-*.log*")
    if not log:
        return []
    m = re.findall(r"scan complete:\s*(\d+)\s*hit", _read(log))
    hits = max((int(x) for x in m), default=0)
    if hits > 0 and mode != "seed":
        return [("🧬 YARA memory hit",
                 f"{hits} YARA hit(s) in process memory ({os.path.basename(log)})")]
    return []


def check_rkhunter(mode):
    text = _read(RKHUNTER_LOG)
    # Collect distinct warning texts (strip the leading [HH:MM:SS] timestamp).
    warnings = set()
    for ln in text.splitlines():
        m = re.match(r"\[\d\d:\d\d:\d\d\]\s+(Warning:.*)", ln)
        if m:
            warnings.add(m.group(1).strip())
    baseline = set(_load("rkhunter-warnings.json", []))
    new = sorted(warnings - baseline)
    if mode in ("check", "seed"):
        _save("rkhunter-warnings.json", sorted(warnings))
    if new and mode != "seed":
        return [("🔎 rkhunter new warning",
                 f"{len(new)} new warning(s):\n" + "\n".join(new[:12]))]
    return []


def check_chkrootkit(mode):
    try:
        out = subprocess.run(
            ["journalctl", "-u", "chkrootkit.service", "--since", "8 days ago",
             "-o", "cat", "--no-pager"],
            capture_output=True, text=True, timeout=20).stdout
    except Exception:
        out = ""
    infected = [ln for ln in out.splitlines()
                if "INFECTED" in ln and "not infected" not in ln.lower()]
    if infected and mode != "seed":
        return [("🦠 chkrootkit INFECTED",
                 "\n".join(infected[:15]))]
    return []


def _trivy_cve_ids(path):
    ids = set()
    try:
        data = json.loads(_read(path))
    except ValueError:
        return ids
    for r in data.get("Results", []) or []:
        for v in (r.get("Vulnerabilities") or []):
            vid = v.get("VulnerabilityID")
            if vid:
                ids.add(vid)
    return ids


def check_trivy(mode):
    latest = os.path.join(SCAN_DIR, "trivy-latest.json")
    target = latest if os.path.exists(latest) else _latest("trivy-*.json*")
    if not target:
        return []
    current = _trivy_cve_ids(target)
    baseline = set(_load("trivy-cves.json", []))
    new = sorted(current - baseline)
    if mode in ("check", "seed"):
        _save("trivy-cves.json", sorted(current))
    # Only page CRITICAL-bearing deltas would be ideal, but we don't re-open the
    # file per id; page the count with a sample. Suppress on first seed.
    if new and mode != "seed" and baseline:  # baseline empty => first run, stay quiet
        return [("📦 Trivy new CVEs",
                 f"{len(new)} new HIGH/CRITICAL CVE(s) since last scan:\n"
                 + ", ".join(new[:20]) + ("…" if len(new) > 20 else ""))]
    return []


def check_lynis(mode):
    dat = os.path.join(SCAN_DIR, "lynis-latest.dat")
    target = dat if os.path.exists(dat) else _latest("lynis-*.dat*")
    if not target:
        return []
    m = re.search(r"hardening_index=(\d+)", _read(target))
    if not m:
        return []
    idx = int(m.group(1))
    prev = _load("lynis-index.json", {}).get("index")
    if mode in ("check", "seed"):
        _save("lynis-index.json", {"index": idx})
    if prev is not None and idx < prev and mode != "seed":
        return [("📉 lynis hardening drop",
                 f"Hardening index dropped {prev} → {idx}")]
    return []


def check_failed_runs(mode):
    """Page once per unit whose last run failed (only on a fresh failure)."""
    if mode == "seed":
        # Record current failed set as baseline so we don't page pre-existing.
        failed = _current_failed()
        _save("failed-units.json", sorted(failed))
        return []
    failed = _current_failed()
    known = set(_load("failed-units.json", []))
    new_fail = sorted(failed - known)
    if mode == "check":
        _save("failed-units.json", sorted(failed))
    out = []
    for unit in new_fail:
        out.append(("⚠️ Scan failed to run", f"{unit} last run FAILED — scan did not complete"))
    return out


def _current_failed():
    failed = set()
    for unit in SCAN_UNITS:
        try:
            r = subprocess.run(["systemctl", "show", unit,
                                "-p", "Result", "--value"],
                               capture_output=True, text=True, timeout=10)
            if r.stdout.strip() not in ("success", ""):
                failed.add(unit)
        except Exception:
            pass
    return failed


CHECKS = [check_clamdscan, check_yara, check_rkhunter, check_chkrootkit,
          check_trivy, check_lynis, check_failed_runs]


def run(mode):
    findings = []
    for chk in CHECKS:
        try:
            findings.extend(chk(mode))
        except Exception as e:
            print(f"scan-fwd: {chk.__name__} failed: {e}", file=sys.stderr, flush=True)
    if mode == "seed":
        print(f"scan-fwd: baselines seeded ({STATE_DIR})", flush=True)
        return
    if mode == "dry":
        print(f"=== DRY RUN — {len(findings)} finding(s) would page ===")
    for title, body in findings:
        post(title, body, dry=(mode == "dry"))
    if mode == "check" and not findings:
        print("scan-fwd: all clear, nothing to page", flush=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--check", action="store_true", help="evaluate + page + update baselines")
    g.add_argument("--dry-run", action="store_true", help="evaluate + print, post nothing")
    g.add_argument("--seed-baselines", action="store_true", help="record current state, page nothing")
    args = ap.parse_args()
    if args.seed_baselines:
        run("seed")
    elif args.dry_run:
        run("dry")
    else:
        run("check")


if __name__ == "__main__":
    main()
