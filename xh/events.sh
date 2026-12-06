#!/bin/sh
# [xh] Turn the fork's event push on or off for the running DevSpace service. root. Usage: xh/events.sh on|off|status
# Off = plain DevSpace (nothing of the extension runs). The switch is a systemd drop-in; DevSpace restarts (a few seconds).
set -eu
UNIT=${DEVSPACE_UNIT:-devspace.service}
DROPIN=/etc/systemd/system/$UNIT.d/xh-events.conf
case "${1:-status}" in
  on)
    mkdir -p "$(dirname "$DROPIN")"
    printf '[Service]\nEnvironment=XH_EVENTS_ENABLED=1\n' > "$DROPIN"
    systemctl daemon-reload && systemctl restart "$UNIT"
    echo "events on" ;;
  off)
    rm -f "$DROPIN"
    systemctl daemon-reload && systemctl restart "$UNIT"
    echo "events off (plain DevSpace)" ;;
  status)
    if [ -f "$DROPIN" ]; then echo "events on ($DROPIN)"; else echo "events off"; fi
    journalctl -u "$UNIT" --since "-1h" --no-pager 2>/dev/null | grep '\[xh\]' | tail -5 || true ;;
  *) sed -n '2,3p' "$0"; exit 2 ;;
esac
