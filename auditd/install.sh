#!/bin/bash
# Install auditd rules + logrotate config and patch /etc/audit/auditd.conf
# to disable built-in rotation (logrotate takes over).
#
# Idempotent — safe to re-run.
#
# Usage: sudo ./auditd/install.sh

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

# Source repo .env for HOME_DIR substitution in audit.rules.
ENV_FILE="$SCRIPT_DIR/../falco/.env"
if [ ! -f "$ENV_FILE" ]; then
    echo "ERROR: $ENV_FILE not found." >&2
    exit 1
fi
set -a
# shellcheck disable=SC1090
. "$ENV_FILE"
set +a
: "${HOME_DIR:?HOME_DIR must be set in .env}"

if [ "$EUID" -ne 0 ]; then
    echo "ERROR: run with sudo." >&2
    exit 1
fi

# ---------------------------------------------------------------------------
# 1. Install auditd if missing
# ---------------------------------------------------------------------------
if ! dpkg -s auditd >/dev/null 2>&1; then
    echo "Installing auditd..."
    apt-get update
    apt-get install -y auditd audispd-plugins
fi

# ---------------------------------------------------------------------------
# 2. Render and deploy audit rules
# ---------------------------------------------------------------------------
RULES_RENDERED="$(mktemp)"
trap 'rm -f "$RULES_RENDERED"' EXIT
envsubst '${HOME_DIR}' < "$SCRIPT_DIR/audit.rules" > "$RULES_RENDERED"

if grep -nE '\$\{[A-Z_]+\}' "$RULES_RENDERED"; then
    echo "ERROR: rendered audit.rules still contains \${...} placeholders." >&2
    exit 1
fi

echo "Deploying audit rules to /etc/audit/rules.d/falco-fallback.rules..."
install -m 0640 -o root -g root "$RULES_RENDERED" /etc/audit/rules.d/falco-fallback.rules

# ---------------------------------------------------------------------------
# 3. Patch auditd.conf — disable built-in rotation
# ---------------------------------------------------------------------------
CONF=/etc/audit/auditd.conf
if grep -qE '^\s*max_log_file_action\s*=\s*IGNORE\s*$' "$CONF"; then
    echo "auditd.conf already set to max_log_file_action = IGNORE."
else
    echo "Patching $CONF — disabling built-in rotation (logrotate will handle it)..."
    # Backup once, the first time we touch it.
    [ -f "$CONF.orig" ] || cp -a "$CONF" "$CONF.orig"
    sed -i 's/^\s*max_log_file_action\s*=.*/max_log_file_action = IGNORE/' "$CONF"
fi

# ---------------------------------------------------------------------------
# 4. Deploy logrotate config
# ---------------------------------------------------------------------------
echo "Deploying logrotate config to /etc/logrotate.d/audit..."
install -m 0644 -o root -g root "$SCRIPT_DIR/audit.logrotate" /etc/logrotate.d/audit
logrotate --debug /etc/logrotate.d/audit >/dev/null

# ---------------------------------------------------------------------------
# 5. Reload rules + restart auditd to pick up auditd.conf change
# ---------------------------------------------------------------------------
echo "Loading audit rules..."
augenrules --load

# auditd.conf changes need a daemon restart, not just a rule reload.
# Use `service auditd restart` (not systemctl) — auditd doesn't always
# stop cleanly under systemd's signal handling.
echo "Restarting auditd..."
service auditd restart

echo ""
echo "Done."
echo "  Rules loaded: $(auditctl -l | wc -l) rules active"
echo "  Verify:       sudo auditctl -l"
echo "  Recent SUID:  sudo ausearch -k chmod_setid -ts recent"
