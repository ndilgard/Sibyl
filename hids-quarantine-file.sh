#!/usr/bin/env bash
# Quarantines a single file — the execution step behind a confirmed quarantine_file
# recommendation for a fim tamper finding. HIDS improvement #10, see
# ~/.claude/plans/hids-additional-response-actions.md.
#
# Run as root via a one-time sudoers entry only Nate can add (visudo), since hids.service runs
# unprivileged, and most watched paths (/usr/bin/*, etc) are root-owned:
#   nate ALL=(root) NOPASSWD: /home/nate/Claude_Code/Projects/HIDS/hids-quarantine-file.sh
# (exact path, no wildcard args — sudoers restricts by path; this script restricts the argument
# shape itself below, so even a looser sudoers line stays safe.)
#
# Never trust the caller: web/server.ts already validated the target matched a real fim alert's
# path in this incident's own evidence before invoking this, but that's a different
# process/language — this script re-validates its own argument independently, same posture as
# hids-block-ip.sh and hids-kill-pid.sh.
set -euo pipefail

# Overridable via HIDS_QUARANTINE_DIR so tests can exercise the real chmod+move logic against a
# throwaway temp dir, without needing root or ever touching the real production location.
QUARANTINE_DIR="${HIDS_QUARANTINE_DIR:-/var/lib/hids-quarantine}"

# A legitimate tamper detection on one of these is still reported and still has a human reading
# the report — this just stops a single bad confirm (or a correlation that somehow named one of
# these as its evidence path) from bricking the host. Mirrors hids-kill-pid.sh refusing pid 1
# regardless of what the caller claims matched the evidence.
REFUSE_LIST=(
	"/usr/bin/bash"
	"/usr/bin/sh"
	"/bin/bash"
	"/bin/sh"
	"/usr/bin/sudo"
	"/usr/bin/su"
	"/usr/lib/systemd/systemd"
	"/usr/bin/systemd"
	"/usr/bin/env"
	"/usr/bin/bun"
)

raw="${1:-}"

if [[ -z "$raw" || "$raw" != /* ]]; then
	echo "hids-quarantine-file.sh: not an absolute path: $raw" >&2
	exit 1
fi

if [[ ! -f "$raw" ]]; then
	echo "hids-quarantine-file.sh: not a regular file (or doesn't exist): $raw" >&2
	exit 1
fi

# Resolve symlinks before checking the refuse-list and before moving — never act on the literal
# argument if it's actually a symlink to something else (that something else is what would
# really get moved).
resolved="$(realpath -e "$raw")"

for refused in "${REFUSE_LIST[@]}"; do
	if [[ "$resolved" == "$refused" ]]; then
		echo "hids-quarantine-file.sh: refusing to quarantine $resolved (on the refuse-list)" >&2
		exit 1
	fi
done

mkdir -p "$QUARANTINE_DIR"
chmod 700 "$QUARANTINE_DIR"

safe_name="$(date -u +%Y%m%dT%H%M%SZ)__$(echo "$resolved" | tr '/' '_')"
dest="$QUARANTINE_DIR/$safe_name"

chmod 000 "$resolved"
mv "$resolved" "$dest"

echo "Quarantined $resolved -> $dest"
