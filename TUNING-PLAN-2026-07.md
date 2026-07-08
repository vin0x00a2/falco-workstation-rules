# Signal-to-Noise Tuning & Integration Plan — 2026-07-07

Diagnosis from 260 Falco alerts over the last ~2.5 weeks (`/var/log/falco/alerts.json` + rotations).
Alert path: Falco → Falcosidekick → Discord (warning+). The clamonacc/yara journald
forwarder produced **zero** warnings this week — not a noise source.

## Noise inventory (top offenders, all benign)

| Count | Rule | Prio | Cause | Fix |
|---|---|---|---|---|
| 134 | LD_PRELOAD Execution | Warn | snap `desktop-launch` wrapper sets LD_PRELOAD then runs ln/ls/mkdir/rm | Phase 1 |
| 38 | Read ssh information | Err | own scanners (clamdscan, osqueryd, trivy) read ~/.ssh | Phase 2 (exclude at scanner) |
| 20 | Write below etc | Err | chrome cron re-adds apt repo; vscode/chrome postinst | Phase 1 |
| 12 | Read sensitive file untrusted | Warn | lynis greps /etc/shadow, /etc/pam.* | Phase 1 |
| 4 | Unexpected AEAD Crypto Socket | **CRIT** | bluetoothd benign Bluetooth crypto | Phase 3 |

## Phase 1 — Kill benign Falco noise (trust-gated exceptions)

All exceptions gated on `[proc.is_exe_from_memfd=false, proc.is_exe_upper_layer=false]`
per existing convention. Scope by `proc.exepath` where possible.

1. **LD_PRELOAD Execution** — except snap `desktop-launch` lineage. Match on
   `proc.pname=desktop-launch` (+ exepath of the child) rather than blanket ln/ls,
   so only the snap wrapper's children are trusted, not ln/ls globally.
2. **Write below etc** — extend existing chrome exceptions to cover:
   - `proc.name=google-chrome` (dash) writing `/etc/apt/sources.list.d/google-chrome.sources*`
     under `run-parts` cron lineage.
   - `bash` running `code.postinst` writing `/etc/apt/sources.list.d/vscode.sources`.
   - `sed` under `google-chrome-s` postinst (dpkg lineage) — already partly covered.
3. **Read sensitive file untrusted** — except lynis-lineage greps of /etc/shadow, /etc/pam.*,
   scoped to `proc.pname in (lynis)` + the audit file set. (lynis auditing these IS its job.)

## Phase 2 — Fix scanner blind-spot noise at the source (per user decision)

Rather than Falco exceptions, exclude sensitive paths from the *noisy* scanners —
**but keep AIDE integrity-checking them** (change-detection there is high signal, already excepted).

1. **clamdscan-weekly** — the on-demand scan doesn't need ~/.ssh (keys aren't malware
   delivery). Add `--exclude=/home/vin0x00a2/.ssh` to the ExecStart. (clamonacc on-access
   already only watches Downloads/Desktop/var-tmp — no change needed.)
2. **osquery** — `osquery.conf` schedules something reading authorized_keys. Drop the
   `ssh_keys`/`authorized_keys`/`user_ssh_keys` query from the pack (osquery reading every
   user's keys nightly is noise, not signal, on a single-user workstation).
3. **trivy** — Phase 4 replaces the failing invocation; the new one runs offline so it
   won't traverse ~/.ssh the same way.
4. Verify remaining SSH-read alerts after this = **zero benign**, so any future
   "Read ssh information" alert is real signal.

## Phase 3 — CVE-2026-31431 AEAD rule (per user decision: allowlist + patch check)

1. Add `bluetoothd` to `known_af_alg_binaries` via `override: {items: append}` (the file's
   own reminder), gated by exepath `/usr/libexec/bluetooth/bluetoothd`.
2. **Check kernel 6.17.0-35-generic against the CVE-2026-31431 fix** (Ubuntu CVE tracker).
   - If patched: recommend retiring the compensating rule (or downgrade CRIT→NOTICE as tripwire).
   - If not: keep armed, note the module mitigation (`install algif_aead /bin/false`) as option.

## Phase 4 — Raise signal (integrate the dormant scanners properly)

Currently trivy fails weekly (Maven 429), and clamdscan/yara/lynis results are logged to
`/var/log/security-scans/` but **never surface** — no Discord path, no failure alerting.

1. **Fix trivy-weekly** — the 429 is Trivy hitting Maven Central to resolve Java deps.
   Add `--offline-scan` (and/or `--skip-db-update` scheduling) so it scans installed
   packages without live registry calls. Add `--severity HIGH,CRITICAL` to cut low-value CVEs.
2. **Surface scan results to Discord with high signal** — extend the forwarder (or add a
   small post-scan reporter) so that:
   - clamdscan / yara / rkhunter / chkrootkit → Discord **only on detection** (infected count > 0).
   - trivy → Discord **only** for new HIGH/CRITICAL CVEs (diff against last run, don't re-alert).
   - lynis → Discord only when hardening index **drops** vs last run.
   - Any scan **failing to run** (like trivy now) → Discord once (silent-death detection,
     mirroring the existing falco-healthcheck philosophy).
3. **De-dup / rate-limit** — batch window already exists in the forwarder; add per-signature
   dedup so a recurring benign-but-unexcepted event can't flood.

## Phase 5 — Validate & deploy

1. `./falco/apply-rules.sh` — renders, `falco --validate`, deploys, drift-checks.
2. Replay the last week's alerts through the new ruleset (offline `falco` eval if feasible,
   else monitor 48h) and confirm the 5 noise rules drop to ~0 while nothing real is masked.
3. Commit each phase separately with clear messages. Nothing auto-pushed.

## Guardrails

- Every exception scoped by exepath + trust-gate; no blanket proc.name allowlists.
- No sensitive-path exclusion without a compensating control (AIDE keeps watching ~/.ssh).
- Keep an INFORMATIONAL forensic trail where we suppress (existing 60-known-good pattern).
- CVE rule stays armed unless kernel is confirmed patched.
