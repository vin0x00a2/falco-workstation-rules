#!/bin/bash
# Falco health check.
# Deployed to /usr/local/sbin/falco-healthcheck and run by systemd timer.
#
# Verifies:
#   1. falco-modern-bpf.service is active.
#   2. falcosidekick.service is active.
#   3. /var/log/falco/alerts.json has been written to in the last 24h.
#      (Some Falco event must have been logged — even one daily Chrome cron
#      alert is enough to prove the pipeline works.)
#   4. Falco's HTTP healthz endpoint returns 200.
#
# On failure, posts a single message to the Discord webhook (read from
# /etc/falco-secrets.env) and exits non-zero.

set -euo pipefail

ALERTS_FILE="/var/log/falco/alerts.json"
SECRETS_ENV="/etc/falco-secrets.env"
STALE_THRESHOLD_SECONDS=86400   # 24h
HEALTHZ_URL="http://127.0.0.1:8765/healthz"

problems=()

# 1 & 2. Service status
for svc in falco-modern-bpf.service falcosidekick.service; do
    if ! systemctl is-active --quiet "$svc"; then
        problems+=("service $svc is not active")
    fi
done

# 3. Alerts file freshness
if [ ! -f "$ALERTS_FILE" ]; then
    problems+=("alerts file $ALERTS_FILE missing")
else
    age=$(( $(date +%s) - $(stat -c %Y "$ALERTS_FILE") ))
    if [ "$age" -gt "$STALE_THRESHOLD_SECONDS" ]; then
        problems+=("alerts file last written ${age}s ago (threshold ${STALE_THRESHOLD_SECONDS}s)")
    fi
fi

# 4. Falco HTTP healthz
if ! curl -fsS --max-time 5 "$HEALTHZ_URL" >/dev/null 2>&1; then
    problems+=("Falco healthz endpoint $HEALTHZ_URL not responding")
fi

if [ ${#problems[@]} -eq 0 ]; then
    exit 0
fi

# Format failure message.
host=$(hostname)
msg="**Falco health check FAILED on \`$host\`**"
for p in "${problems[@]}"; do
    msg="$msg"$'\n'"• $p"
done

# Post to Discord. Read secret without echoing or leaving it in argv.
if [ -r "$SECRETS_ENV" ]; then
    # shellcheck disable=SC1090
    . "$SECRETS_ENV"
fi

if [ -n "${DISCORD_WEBHOOKURL:-}" ]; then
    payload=$(jq -nc --arg content "$msg" '{content: $content}')
    # Pass the URL via --config stdin so the secret never appears in argv
    # (and therefore not in /proc/<pid>/cmdline).
    printf 'url = "%s"\n' "$DISCORD_WEBHOOKURL" | curl -fsS --max-time 10 \
        --config - \
        -H "Content-Type: application/json" \
        -X POST \
        --data-binary "$payload" >/dev/null || true
fi

# Always log to journal too.
echo "falco-healthcheck failures: ${problems[*]}" >&2
exit 1
