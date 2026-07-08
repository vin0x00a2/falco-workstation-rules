#!/bin/bash
# Install the scan-result forwarder: evaluates the security scanners' output and
# pages Discord only on new detections (and on a scan failing to run).
#
# Usage: ./install.sh
#
# Seeds per-scanner baselines FIRST (so the initial check doesn't page on
# pre-existing rkhunter FPs / the full historical trivy CVE set), then installs
# the oneshot service + polling timer.
#
# Prerequisites:
#   - /usr/local/sbin/discord-notify.sh and /etc/falco-secrets.env (falco setup).
#   - The scan units exist (clamdscan-weekly, yara-memscan, rkhunter,
#     chkrootkit, trivy-weekly, lynis-monthly).

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

SBIN="/usr/local/sbin/scan-result-forwarder.py"
SVC="scan-result-forwarder.service"
TIMER="scan-result-forwarder.timer"

if [ ! -r /etc/falco-secrets.env ]; then
    echo "ERROR: /etc/falco-secrets.env not found (needed for the webhook)." >&2
    exit 1
fi
if [ ! -x /usr/local/sbin/discord-notify.sh ]; then
    echo "ERROR: /usr/local/sbin/discord-notify.sh not found." >&2
    exit 1
fi

echo "Installing forwarder script..."
sudo install -m 0755 -o root -g root "$SCRIPT_DIR/scan-result-forwarder.py" "$SBIN"

echo "Seeding baselines (records current state, pages nothing)..."
sudo install -d -m 0755 -o root -g root /var/lib/scan-result-forwarder
sudo python3 "$SBIN" --seed-baselines

echo "Installing systemd units..."
sudo install -m 0644 -o root -g root "$SCRIPT_DIR/$SVC"   "/etc/systemd/system/$SVC"
sudo install -m 0644 -o root -g root "$SCRIPT_DIR/$TIMER" "/etc/systemd/system/$TIMER"
sudo systemctl daemon-reload
sudo systemctl enable --now "$TIMER"

echo ""
echo "Done."
echo "  Timer:    systemctl list-timers $TIMER"
echo "  Run now:  sudo systemctl start $SVC"
echo "  Dry-run:  sudo $SBIN --dry-run"
echo "  Re-seed:  sudo $SBIN --seed-baselines   (e.g. after acknowledging new FPs)"
