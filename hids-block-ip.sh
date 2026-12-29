#!/usr/bin/env bash
# Blocks a single IP at the firewall — the execution step behind a confirmed block_ip
# recommendation (HIDS improvement #7, see ~/.claude/plans/hids-human-confirmed-response.md).
#
# Run as root via a one-time sudoers entry only Nate can add (visudo), since hids.service runs
# unprivileged:
#   nate ALL=(root) NOPASSWD: /home/nate/Claude_Code/Projects/HIDS/hids-block-ip.sh
# (exact path, no wildcard args — sudoers restricts by path; this script restricts the argument
# shape itself below, so even a looser sudoers line stays safe.)
#
# Never trust the caller: web/server.ts already validates the target with isValidIp() before
# invoking this, but that's a different process/language — this script re-validates its own
# argument independently rather than assuming the caller did it right.
set -euo pipefail

ip="${1:-}"

ipv4_re='^([0-9]{1,3}\.){3}[0-9]{1,3}$'
ipv6_re='^[0-9a-fA-F:]+$'

if [[ "$ip" =~ $ipv4_re ]]; then
	IFS='.' read -r a b c d <<<"$ip"
	for octet in "$a" "$b" "$c" "$d"; do
		if ((octet > 255)); then
			echo "hids-block-ip.sh: not a valid IPv4 address: $ip" >&2
			exit 1
		fi
	done
elif [[ "$ip" =~ $ipv6_re && "$ip" == *:* && ${#ip} -ge 3 ]]; then
	: # plausible IPv6 — good enough, same bar as triage.ts's isValidIp
else
	echo "hids-block-ip.sh: not a valid IP address: $ip" >&2
	exit 1
fi

# -C checks if the rule already exists; idempotent re-confirmation (e.g. a retried request)
# shouldn't error out or add a duplicate DROP rule.
if ! iptables -C INPUT -s "$ip" -j DROP 2>/dev/null; then
	iptables -I INPUT -s "$ip" -j DROP
fi

echo "Blocked $ip at the firewall (iptables INPUT DROP)."
