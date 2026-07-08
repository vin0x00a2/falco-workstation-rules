#!/bin/bash
# Install the osquery anomaly forwarder: the Tier-1 follower service and the
# weekly Tier-2 digest timer. Seeds the kernel-module baseline from currently
# loaded modules so existing modules don't page as "new" on first run.
#
# Usage: ./install.sh
#
# Prerequisites:
#   - osqueryd running with the differential queries from osquery.conf.
#   - /usr/local/sbin/discord-notify.sh present (from the falco setup).
#   - /etc/falco-secrets.env present (holds DISCORD_WEBHOOKURL).

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

SBIN="/usr/local/sbin/osquery-anomaly-forwarder.py"
STATE_DIR="/var/lib/osquery-anomaly-forwarder"
BASELINE="$STATE_DIR/kmod-baseline.json"

UNIT_SVC="osquery-anomaly-forwarder.service"
DIGEST_SVC="osquery-anomaly-digest.service"
DIGEST_TIMER="osquery-anomaly-digest.timer"

if [ ! -r /etc/falco-secrets.env ]; then
    echo "ERROR: /etc/falco-secrets.env not found (needed for the webhook)." >&2
    exit 1
fi
if [ ! -x /usr/local/sbin/discord-notify.sh ]; then
    echo "ERROR: /usr/local/sbin/discord-notify.sh not found." >&2
    exit 1
fi

echo "Installing forwarder script..."
sudo install -m 0755 -o root -g root "$SCRIPT_DIR/osquery-anomaly-forwarder.py" "$SBIN"

echo "Creating state dir $STATE_DIR..."
sudo install -d -m 0755 -o root -g root "$STATE_DIR"

# Seed the kernel-module baseline (loaded modules) so the "new module" alert
# only fires on modules that appear AFTER install. Idempotent: won't clobber an
# existing baseline.
if sudo test -e "$BASELINE"; then
    echo "Baseline already exists, leaving it in place: $BASELINE"
else
    echo "Seeding kernel-module baseline from lsmod..."
    lsmod | awk 'NR>1 {print $1}' | python3 -c "
import sys, json, time
now = int(time.time())
seen = {name.strip(): now for name in sys.stdin if name.strip()}
print(json.dumps(seen))
" | sudo tee "$BASELINE" >/dev/null
    sudo chmod 644 "$BASELINE"
    echo "  baseline: $(sudo python3 -c "import json;print(len(json.load(open('$BASELINE'))))") modules"
fi

echo "Installing systemd units..."
sudo install -m 0644 -o root -g root "$SCRIPT_DIR/$UNIT_SVC"     "/etc/systemd/system/$UNIT_SVC"
sudo install -m 0644 -o root -g root "$SCRIPT_DIR/$DIGEST_SVC"   "/etc/systemd/system/$DIGEST_SVC"
sudo install -m 0644 -o root -g root "$SCRIPT_DIR/$DIGEST_TIMER" "/etc/systemd/system/$DIGEST_TIMER"

sudo systemctl daemon-reload
sudo systemctl enable --now "$UNIT_SVC"
sudo systemctl enable --now "$DIGEST_TIMER"

echo ""
echo "Done."
echo "  Follower:  systemctl status $UNIT_SVC"
echo "  Digest:    systemctl list-timers $DIGEST_TIMER"
echo "  Live logs: journalctl -u $UNIT_SVC -f"
echo "  Dry-run:   sudo $SBIN --dry-run"
