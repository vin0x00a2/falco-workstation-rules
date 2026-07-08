# osquery anomaly forwarder

Turns osquery's differential process/state results into Discord alerts, with
per-query filtering so churn stays out of the feed.

osquery (`osquery.conf`) already runs differential queries over processes,
listeners, kernel modules, identity files, and cron — and writes every
add/remove to `/var/log/osquery/osqueryd.results.log`. Nothing consumed that
file. This forwarder does, splitting the queries into two tiers.

## Tiers

**Tier 1 — paged to Discord on detection** (≈ <1/day in practice):

| Query | Fires on | Allowlist |
|---|---|---|
| `identity_file_modifications` | write to /etc/passwd,shadow,group,gshadow | — |
| `crontab_entries` | new cron entry | stock Debian system cron |
| `uid_zero_accounts` | non-root account with uid 0 | — |
| `external_listeners` | new non-loopback listener | dnsmasq, mDNS, browser QUIC ephemeral UDP |
| `ld_preload_processes` | process with LD_PRELOAD set | snap `bindtextdomain.so` |
| `processes_in_delivery_zones` | process running from /tmp, /dev/shm, /var/tmp | — |

**Tier 2 — weekly digest, not paged** (too churny to page):

`anonymous_rwx_regions` (JIT/packer memory), `processes_deleted_binary`
(deleted-backing-binary procs), `kernel_modules_inventory` (module load/unload).
Exception: a kernel module whose name is **not in the baseline** is promoted to
a Tier-1 page (new-module detection).

## Why the filtering matters

A naive tail-and-post over a few weeks of history would have sent ~10,000
messages (Chrome V8 JIT RWX regions, USB-audio module churn, clang build temp
binaries, Chrome QUIC ephemeral ports). The tiering + allowlists cut that to
the handful of events that actually mean something. Validate before/after any
filter change with:

```sh
sudo /usr/local/sbin/osquery-anomaly-forwarder.py --dry-run
```

which replays the whole log and prints exactly what *would* page — post nothing.

## Layout

```
osquery/
├── osquery-anomaly-forwarder.py        the forwarder (follow / --dry-run / --digest)
├── osquery-anomaly-forwarder.service   Tier-1 follower (systemd, hardened)
├── osquery-anomaly-digest.service      weekly Tier-2 digest (oneshot)
├── osquery-anomaly-digest.timer        Mon 08:00, Persistent
└── install.sh                          seeds kmod baseline + deploys units
```

## Setup

Prerequisites: `osqueryd` running with the differential queries, plus
`/usr/local/sbin/discord-notify.sh` and `/etc/falco-secrets.env` from the Falco
setup (the webhook lives there, never in argv).

```sh
./install.sh
```

The installer seeds the kernel-module baseline from `lsmod` so currently-loaded
modules don't page as "new", installs the follower + digest units, and enables
both. The follower starts from the *end* of the log on first run (no historical
burst). State (cursor, digest accumulator, baseline, dedup cache) lives in
`/var/lib/osquery-anomaly-forwarder/`.

## Tuning

- **A benign event keeps paging** → add an allowlist predicate in the
  `_benign_*` functions (Tier-1) and re-run `--dry-run` to confirm.
- **Promote/demote a query between tiers** → edit the `TIER1` / `TIER2` sets.
- **Dedup window** is 6h per identical signature (`DEDUP_TTL`); volatile fields
  (pid, mtime, address) are stripped from the dedup key.
