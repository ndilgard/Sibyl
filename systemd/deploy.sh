#!/usr/bin/env bash
# Copies this repo's hids.service / hids-dashboard.service into the user's own systemd
# instance (~/.config/systemd/user), reloads it, and restarts both units. User-scope
# deliberately — both run as the invoking user, never root, no sudo needed for this script
# or for day-to-day restarts. Run manually whenever the unit files change.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
USER_UNIT_DIR="$HOME/.config/systemd/user"

mkdir -p "$USER_UNIT_DIR"
cp "$SCRIPT_DIR/hids.service" "$USER_UNIT_DIR/hids.service"
cp "$SCRIPT_DIR/hids-dashboard.service" "$USER_UNIT_DIR/hids-dashboard.service"
systemctl --user daemon-reload
systemctl --user restart hids.service hids-dashboard.service

sleep 2
systemctl --user status hids.service hids-dashboard.service --no-pager
