#!/usr/bin/env bash
# Kills every process currently running from a specific binary path, by pid — the execution
# step behind a confirmed kill_by_exe_path recommendation for a process-module tamper finding.
# HIDS improvement #10, see ~/.claude/plans/hids-additional-response-actions.md.
#
# Unlike hids-kill-pid.sh's privileged fallback (only reached when the unprivileged direct kill
# got EPERM on a process nate owns), this action ALWAYS goes through this privileged script —
# scanning /proc/*/exe for every match on the host needs visibility into other users' processes
# that an unprivileged nate can't get on its own. This exists specifically to catch malware that
# respawns under a new pid the moment its old one dies, which a single kill_process can't.
#
# Run as root via a one-time sudoers entry only Nate can add (visudo):
#   nate ALL=(root) NOPASSWD: /home/nate/Claude_Code/Projects/HIDS/hids-kill-by-path.sh
#
# Never trust the caller: web/server.ts already validated the target matched a real process
# alert's exePath in this incident's own evidence before invoking this, but this script
# re-validates its own argument independently anyway — same posture as the other two scripts.
set -euo pipefail

# Same refuse-list spirit as hids-kill-pid.sh refusing pid 1 and hids-quarantine-file.sh refusing
# core system binaries — a confirmed recommendation naming one of these is almost certainly a
# correlation mistake, not something we want a single confirm click to actually mass-kill.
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
	"/usr/bin/sshd"
)

raw="${1:-}"

if [[ -z "$raw" || "$raw" != /* ]]; then
	echo "hids-kill-by-path.sh: not an absolute path: $raw" >&2
	exit 1
fi

for refused in "${REFUSE_LIST[@]}"; do
	if [[ "$raw" == "$refused" ]]; then
		echo "hids-kill-by-path.sh: refusing to mass-kill $raw (on the refuse-list)" >&2
		exit 1
	fi
done

killed=0
for exe_link in /proc/[0-9]*/exe; do
	# The target may already be a deleted binary (exactly the case this action exists for), in
	# which case /proc/<pid>/exe still resolves via readlink to "<path> (deleted)" — compare
	# against that form too, not just a live, existing file.
	target="$(readlink "$exe_link" 2>/dev/null || true)"
	[[ -z "$target" ]] && continue

	if [[ "$target" == "$raw" || "$target" == "$raw (deleted)" ]]; then
		pid="$(basename "$(dirname "$exe_link")")"
		if kill -9 "$pid" 2>/dev/null; then
			echo "Killed pid $pid ($target)"
			killed=$((killed + 1))
		fi
	fi
done

if [[ "$killed" -eq 0 ]]; then
	echo "hids-kill-by-path.sh: no running process currently resolves to $raw" >&2
	exit 1
fi

echo "Killed $killed process(es) running from $raw"
