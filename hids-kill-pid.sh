#!/usr/bin/env bash
# Kills a single process, including a root-owned one — the execution step behind a confirmed
# kill_process recommendation when the plain unprivileged kill (web/server.ts's
# executeRecommendedAction, tried first) gets EPERM. HIDS improvement #7, see
# ~/.claude/plans/hids-human-confirmed-response.md.
#
# Run as root via a one-time sudoers entry only Nate can add (visudo), since hids.service runs
# unprivileged:
#   nate ALL=(root) NOPASSWD: /home/nate/Claude_Code/Projects/HIDS/hids-kill-pid.sh
# (exact path, no wildcard args — sudoers restricts by path; this script restricts the argument
# shape itself below, so even a looser sudoers line stays safe.)
#
# Never trust the caller: web/server.ts already validates the target is a bare digit string that
# matched a pid actually present in the incident's own evidence before invoking this, but that's
# a different process/language — this script re-validates its own argument independently rather
# than assuming the caller did it right, same posture as hids-block-ip.sh.
set -euo pipefail

pid="${1:-}"

if [[ ! "$pid" =~ ^[0-9]+$ ]]; then
	echo "hids-kill-pid.sh: not a valid pid: $pid" >&2
	exit 1
fi

# /proc/1 is the init system — refuse outright regardless of what the caller claims matched the
# evidence. No legitimate recommendation should ever name pid 1, and killing it would take the
# whole host down, which is a worse outcome than any finding this script exists to act on.
if [[ "$pid" == "1" ]]; then
	echo "hids-kill-pid.sh: refusing to kill pid 1 (init)" >&2
	exit 1
fi

if [[ ! -d "/proc/$pid" ]]; then
	echo "hids-kill-pid.sh: pid $pid is not running" >&2
	exit 1
fi

kill -9 "$pid"

echo "Killed pid $pid."
