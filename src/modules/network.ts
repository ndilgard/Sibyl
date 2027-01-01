import { upsertScanStatus } from "../state/history-db.ts";
import { readJson, writeJsonAtomic } from "../state/json-store.ts";
import { createPackageLookup } from "../state/package-ownership.ts";
import { noopSignatureDbStore } from "../state/signature-db-store.ts";
import { captureLaunchContext } from "./launch-context.ts";
import {
	buildDeletedBinaryFinding,
	buildSuspiciousFinding,
	checkSuspiciousExePath,
	hashSuspiciousBinary,
	resolveExePath,
} from "./suspicious-process.ts";
import type { Module, ModuleContext } from "./types.ts";

// Linux default ephemeral port range (net.ipv4.ip_local_port_range). This is where WebRTC/QUIC
// and other transient app sockets get assigned from — not configurable-detection here, just the
// common default, documented as an assumption rather than silently hardcoded.
const EPHEMERAL_PORT_MIN = 32768;
const EPHEMERAL_PORT_MAX = 65535;

// A process gets to open this many distinct ephemeral UDP ports (each one alerting normally)
// before the pattern is treated as established repeated churn and further ones are suppressed.
// Deliberately NOT tied to the process module's own known-binary allowlist — that allowlist gets
// populated by an independent 10s poll, so any process (malicious or not) that happens to survive
// one poll before opening its listener would already read as "known," which would make "an
// unrecognized process still alerts" untrustworthy. This counter is self-contained instead: it
// only trusts a process once *this exact behavior* — repeatedly binding new ephemeral UDP ports —
// has actually been observed a few times from it.
const EPHEMERAL_UDP_TRUST_THRESHOLD = 3;

export interface Listener {
	proto: string;
	localAddress: string;
	process: string;
}

export interface OutboundConn {
	proto: string;
	localAddress: string;
	peerAddress: string;
	process: string;
}

export function extractPort(localAddress: string): number | null {
	const parts = localAddress.split(":");
	const port = Number(parts[parts.length - 1]);
	return Number.isFinite(port) ? port : null;
}

export function extractPid(processField: string): number | null {
	const match = processField.match(/pid=(\d+)/);
	return match ? Number(match[1]) : null;
}

/** Basic IPv4/IPv6 shape validation. This is a real security boundary in more than one caller
 * (triage.ts's tool-execution layer before a string reaches `Bun.spawnSync(["whois", ip])`;
 * web/server.ts's respond-confirm route before a string reaches the block-ip script) — rejects
 * hostnames, shell-metacharacter-bearing strings, and anything else that isn't a plausible IP,
 * regardless of how the caller arrived at that string. Lives here (not in triage.ts, where it
 * originated) so server.ts can use it too without a circular import through policy.ts. */
export function isValidIp(s: string): boolean {
	const ipv4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
	const v4Match = s.match(ipv4);
	if (v4Match) {
		return v4Match.slice(1, 5).every((octet) => Number(octet) <= 255);
	}
	// Simplified IPv6: hex groups and ":" only, at least one "::" or enough groups — good enough
	// to reject non-IP input without implementing the full RFC 4291 compression grammar.
	const ipv6 = /^[0-9a-fA-F:]+$/;
	return ipv6.test(s) && s.includes(":") && s.length >= 3;
}

/** Strips the port, handling both "1.2.3.4:443" and bracketed IPv6 "[2606:...]:443". */
export function extractDestinationHost(peerAddress: string): string {
	if (peerAddress.startsWith("[")) {
		const closeIdx = peerAddress.indexOf("]");
		return closeIdx === -1 ? peerAddress : peerAddress.slice(1, closeIdx);
	}
	const idx = peerAddress.lastIndexOf(":");
	return idx === -1 ? peerAddress : peerAddress.slice(0, idx);
}

/** Expands "::" shorthand to the full 8 hextets, so a subnet prefix can be read positionally
 * regardless of where the compression happened (e.g. "2600:1901:0:92a9::" vs "2001::1234:5678"). */
export function expandIpv6(address: string): string[] {
	const [head, tail] = address.split("::");
	const headParts = head ? head.split(":").filter(Boolean) : [];
	const tailParts = tail ? tail.split(":").filter(Boolean) : [];
	if (tail === undefined) return headParts; // no "::" present, already fully expanded
	const missing = 8 - headParts.length - tailParts.length;
	return [...headParts, ...Array(Math.max(missing, 0)).fill("0"), ...tailParts];
}

/** Groups a destination IP down to a /24 (IPv4) or /48 (IPv6) subnet key. CDNs (Google, Akamai,
 * GitHub, Azure, etc.) hand a client a different edge IP within the same subnet on practically
 * every connection — tracking trust at the exact-IP level turns that normal churn into a constant
 * stream of "new destination" alerts. Subnet-level grouping is the fix shape flagged as the
 * likely-needed follow-up when this design was first built (see the outbound Layer 2 design notes
 * above); this is that follow-up, applied against the CDN noise actually observed in practice
 * rather than pre-guessed. A genuinely new destination in an already-trusted /24 or /48 still
 * won't alert — that's the accepted tradeoff for killing this specific noise source.
 */
export function toSubnetKey(destinationHost: string): string {
	if (destinationHost.includes(":")) {
		return expandIpv6(destinationHost).slice(0, 3).join(":");
	}
	const octets = destinationHost.split(".");
	return octets.length === 4 ? octets.slice(0, 3).join(".") : destinationHost;
}

export function parseListeners(output: string): Listener[] {
	const lines = output.split("\n").slice(1); // drop header
	const listeners: Listener[] = [];
	for (const line of lines) {
		if (!line.trim()) continue;
		const fields = line.trim().split(/\s+/);
		const [proto, , , , localAddress] = fields;
		if (!proto || !localAddress) continue;
		const process = fields.slice(6).join(" ");
		listeners.push({ proto, localAddress, process });
	}
	return listeners;
}

export function listenerKey(l: Listener): string {
	return `${l.proto}:${l.localAddress}`;
}

/** Finds a listener by its `listenerKey()` in a fresh `ss -tulnp` re-scan. Pulled out as its own
 * function so the retry logic in scanNow() is testable without mocking Bun.spawnSync. */
export function findListenerByKey(
	listeners: Listener[],
	key: string,
): Listener | undefined {
	return listeners.find((l) => listenerKey(l) === key);
}

// `ss -p`'s pid resolution is a known race, not just a permissions gap: it walks /proc/*/fd/* at
// call time to match each socket's inode to a pid, and that per-row match can silently come back
// empty even for a same-uid, long-running, perfectly normal process — reproduced live on Ixalan
// 2026-12-19 (`ss -lunp` on Spotify's own 5353/mDNS cluster: 4 of 5 identical rows resolved
// "spotify", the 5th had a blank process field, same instant, same port, same process). That blank
// row is indistinguishable by itself from a genuine unattributable listener (the thing this module
// must treat as ALARMING per policy — see the comment at the alert site below), so a one-shot `ss`
// read isn't enough evidence either way. A couple of short-delay re-reads resolve the race in the
// common (benign) case without weakening the "truly unknown stays ALARMING" guarantee: a real
// hidden listener will still fail to resolve across every retry too.
const PROCESS_RESOLUTION_RETRIES = 2;
const PROCESS_RESOLUTION_RETRY_DELAY_MS = 300;

async function resolveListenerProcess(listener: Listener): Promise<Listener> {
	if (listener.process) return listener; // already resolved, nothing to retry
	const key = listenerKey(listener);
	for (let attempt = 0; attempt < PROCESS_RESOLUTION_RETRIES; attempt++) {
		await Bun.sleep(PROCESS_RESOLUTION_RETRY_DELAY_MS);
		const retryResult = Bun.spawnSync(["ss", "-tulnp"]);
		const retried = findListenerByKey(
			parseListeners(retryResult.stdout.toString()),
			key,
		);
		if (retried?.process) return retried;
	}
	return listener; // still unresolved after retries — treat as genuinely unknown
}

/** `ss -tnp state established` — no Netid column (already tcp-only): RecvQ SendQ Local Peer Process */
export function parseEstablishedTcp(output: string): OutboundConn[] {
	const lines = output.split("\n").slice(1);
	const conns: OutboundConn[] = [];
	for (const line of lines) {
		if (!line.trim()) continue;
		const fields = line.trim().split(/\s+/);
		const [, , localAddress, peerAddress] = fields;
		if (!localAddress || !peerAddress) continue;
		conns.push({
			proto: "tcp",
			localAddress,
			peerAddress,
			process: fields.slice(4).join(" "),
		});
	}
	return conns;
}

/** `ss -unp` — same layout, but UDP is connectionless so most rows show peer `*:*` (bind-only,
 * already covered by the listener check above); only rows with a real peer represent a UDP
 * socket actually talking somewhere. */
export function parseConnectedUdp(output: string): OutboundConn[] {
	const lines = output.split("\n").slice(1);
	const conns: OutboundConn[] = [];
	for (const line of lines) {
		if (!line.trim()) continue;
		const fields = line.trim().split(/\s+/);
		// `ss -unp` has the same RecvQ/SendQ leading columns as `ss -tnp` — fields[0]/[1] are queue
		// sizes (usually "0"), not addresses. Indices 2/3 are Local/Peer, matching parseEstablishedTcp.
		const [, , localAddress, peerAddress] = fields;
		if (!localAddress || !peerAddress || peerAddress === "*:*") continue;
		conns.push({
			proto: "udp",
			localAddress,
			peerAddress,
			process: fields.slice(4).join(" "),
		});
	}
	return conns;
}

export function createNetworkModule(ctx: ModuleContext): Module {
	const { config, db, recorder } = ctx;
	const signatureDb = ctx.signatureDb ?? noopSignatureDbStore();
	const packageLookup = ctx.packageLookup ?? createPackageLookup();
	const baselinePath = `${config.dataDir}/baseline-network.json`;
	const outboundFirstSeenPath = `${config.dataDir}/outbound-first-seen.json`;
	let timer: ReturnType<typeof setInterval> | null = null;

	// Mirrors process.ts's alertedCriticalKeys: a still-running suspicious process (e.g. a
	// self-updating binary whose old file was unlinked while the process kept running) alerts once
	// per pid instead of once per poll cycle for every established connection it holds — without
	// this, a long-lived process making outbound calls to a rotating set of CDN edge IPs (e.g. the
	// daemon's own bun runtime calling api.anthropic.com) re-alerts every single poll, forever.
	// Replaced wholesale each scan, so a pid that exits is pruned and free to alert again on
	// recurrence (new pid, or the same pid reappearing suspicious another way).
	let alertedSuspiciousKeys = new Set<string>();

	function checkOutbound(
		conns: OutboundConn[],
		isFirstOutboundRun: boolean,
	): number {
		// Trust is keyed by (exePath, destination subnet), not exePath alone — this is what closes
		// the "trust once forever" gap for a binary that's compromised via process injection (no
		// file ever changes, so FIM's tampering check can't catch it) but starts reaching new
		// infrastructure. Every new destination subnet for a binary alerts, no matter how long that
		// binary has been trusted. Grouped by /24 (v4) or /48 (v6) rather than exact IP — CDN edge-IP
		// churn turned out to be a real noise source in practice (Firefox/Citrix reconnecting to
		// rotating Google/Akamai/GitHub/Azure edge IPs for the same services), so this was tuned
		// against that observed noise rather than pre-guessed away. See toSubnetKey() above.
		const firstSeen = readJson<Record<string, Record<string, true>>>(
			outboundFirstSeenPath,
			{},
		);
		let newPairs = 0;
		const currentSuspiciousKeys = new Set<string>();

		for (const conn of conns) {
			const pid = extractPid(conn.process);
			const exePath = pid !== null ? resolveExePath(pid) : null;
			if (pid === null || !exePath) continue; // process exited between listing and resolving — can't attribute

			// Layer 1: a process already suspicious for existing (deleted binary / suspicious path) is
			// alert-worthy the moment it talks to the network — but deduped per pid+reason+exePath,
			// mirroring process.ts's alertedCriticalKeys, so a long-lived offender (e.g. a self-updating
			// binary whose old file was unlinked while the process kept running) alerts once instead of
			// once per poll cycle for every established connection and every rotating CDN edge IP it
			// talks to. A fresh pid (process restarted) or a new suspicious reason still alerts again.
			const suspicious = checkSuspiciousExePath(
				exePath,
				config.process.suspiciousDirs,
				config.process.deletedBinaryAllowlist,
			);
			if (suspicious.suspicious) {
				const key = `${suspicious.reason}:${pid}:${exePath}`;
				currentSuspiciousKeys.add(key);
				if (!alertedSuspiciousKeys.has(key)) {
					const sha256 = hashSuspiciousBinary(pid, suspicious);
					const base = {
						summaryBase: `Suspicious process (${suspicious.reason}) made an outbound connection: ${exePath} -> ${conn.peerAddress} (${conn.proto})`,
						detail: { ...conn, exePath, launch: captureLaunchContext(pid) },
						sha256,
						match: sha256 ? signatureDb.lookup(sha256) : null,
					};
					const finding =
						suspicious.reason === "deleted" && suspicious.resolvedExePath
							? buildDeletedBinaryFinding({
									...base,
									exePath: suspicious.resolvedExePath,
									graceDays: config.process.packageUpgradeGraceDays,
									lookup: packageLookup,
								})
							: {
									severity: "critical" as const,
									...buildSuspiciousFinding(base),
								};
					recorder.record({ module: "network", ...finding });
				}
				continue;
			}

			// Layer 2: first-ever connection from this exe path to this destination's subnet.
			// Exempt paths (browsers) skip this entirely — see outboundExemptExePaths' doc comment.
			const resolvedExePath = exePath.endsWith(" (deleted)")
				? exePath.slice(0, -" (deleted)".length)
				: exePath;
			if (config.network.outboundExemptExePaths.includes(resolvedExePath))
				continue;

			const destinationHost = extractDestinationHost(conn.peerAddress);
			const subnetKey = toSubnetKey(destinationHost);
			const isNewBinary = !firstSeen[exePath];
			const isNewDestination = isNewBinary || !firstSeen[exePath]![subnetKey];

			if (isNewDestination) {
				firstSeen[exePath] ??= {};
				firstSeen[exePath]![subnetKey] = true;
				newPairs++;
				if (!isFirstOutboundRun) {
					const summary = isNewBinary
						? `New process making outbound connections: ${exePath} -> ${conn.peerAddress} (${conn.proto})`
						: `Known process contacting a new destination: ${exePath} -> ${conn.peerAddress} (${conn.proto})`;
					recorder.record({
						module: "network",
						severity: "warning",
						summary,
						detail: { ...conn, exePath, launch: captureLaunchContext(pid) },
					});
				}
			}
		}

		writeJsonAtomic(outboundFirstSeenPath, firstSeen);
		alertedSuspiciousKeys = currentSuspiciousKeys;
		return newPairs;
	}

	async function scanNow(): Promise<void> {
		const known = new Set(readJson<string[]>(baselinePath, []));
		const isFirstRun = known.size === 0;
		const ephemeralUdpCountsPath = `${config.dataDir}/ephemeral-udp-counts.json`;
		const ephemeralUdpCounts = readJson<Record<string, number>>(
			ephemeralUdpCountsPath,
			{},
		);

		const listenResult = Bun.spawnSync(["ss", "-tulnp"]);
		const listeners = parseListeners(listenResult.stdout.toString());
		let newListeners = 0;

		for (const rawListener of listeners) {
			const key = listenerKey(rawListener);
			if (!known.has(key)) {
				known.add(key);
				newListeners++;

				// A blank process field from `ss` gets a couple of short-delay re-reads before we
				// trust it as genuinely unattributable — see resolveListenerProcess()'s comment for
				// why a single `ss` read isn't reliable evidence either way.
				const listener = await resolveListenerProcess(rawListener);

				// Resolved once per new listener (not just inside the UDP-ephemeral branch below) so
				// it can also be attached to the alert's `detail` — that's what lets the dashboard's
				// whitelist feature match "this process" rather than a raw, pid-bearing `ss` string.
				const listenerPid = extractPid(listener.process);
				const listenerExePath =
					listenerPid !== null ? resolveExePath(listenerPid) : null;

				// UDP "listeners" from `ss` include ephemeral bind()-only sockets ordinary apps open
				// constantly (WebRTC/QUIC/DNS on high ports) — those look identical to a genuine new
				// listener by port number alone. Rather than ignore all UDP (which would blind us to
				// a real UDP-based backdoor), only suppress once a SPECIFIC process has demonstrated
				// this exact pattern — repeatedly binding new ephemeral ports — a few times. The
				// first few ephemeral-UDP binds from any process (known or not) still alert; only
				// after EPHEMERAL_UDP_TRUST_THRESHOLD distinct ports from the same exe path do
				// further ones quiet down. This does NOT depend on the process module's own
				// allowlist (which populates from an independent 10s poll and could make an
				// unrecognized process look "known" before its first UDP bind is even evaluated) —
				// the trust here is earned by this behavior specifically, not borrowed from elsewhere.
				let suppressAsEphemeralNoise = false;
				if (listener.proto === "udp" && !config.network.alertOnUdp) {
					const port = extractPort(listener.localAddress);
					const isEphemeralPort =
						port !== null &&
						port >= EPHEMERAL_PORT_MIN &&
						port <= EPHEMERAL_PORT_MAX;
					if (isEphemeralPort && listenerExePath) {
						const priorCount = ephemeralUdpCounts[listenerExePath] ?? 0;
						ephemeralUdpCounts[listenerExePath] = priorCount + 1;
						suppressAsEphemeralNoise =
							priorCount >= EPHEMERAL_UDP_TRUST_THRESHOLD;
					}
					// exePath unresolved (process already exited, or permissions) — can't establish
					// a trust history, so it stays alert-worthy rather than silently passing through.
				}

				if (
					!isFirstRun &&
					config.network.alertOnNewListener &&
					!suppressAsEphemeralNoise
				) {
					recorder.record({
						module: "network",
						severity: "warning",
						summary: `New listening port: ${listener.proto} ${listener.localAddress} (${listener.process || "unknown process"})`,
						detail: {
							...listener,
							exePath: listenerExePath,
							launch:
								listenerPid !== null ? captureLaunchContext(listenerPid) : null,
						},
					});
				}
			}
		}

		writeJsonAtomic(baselinePath, [...known]);
		writeJsonAtomic(ephemeralUdpCountsPath, ephemeralUdpCounts);

		// Outbound: C2/exfil/tunneling checks — see checkOutbound() for the two-layer design.
		let outboundNewPairs = 0;
		let outboundConnCount = 0;
		if (config.network.alertOnOutbound) {
			const isFirstOutboundRun =
				Object.keys(
					readJson<Record<string, Record<string, true>>>(
						outboundFirstSeenPath,
						{},
					),
				).length === 0;
			const tcpResult = Bun.spawnSync(["ss", "-tnp", "state", "established"]);
			const udpResult = Bun.spawnSync(["ss", "-unp"]);
			const conns = [
				...parseEstablishedTcp(tcpResult.stdout.toString()),
				...parseConnectedUdp(udpResult.stdout.toString()),
			];
			outboundConnCount = conns.length;
			outboundNewPairs = checkOutbound(conns, isFirstOutboundRun);
		}

		upsertScanStatus(
			db,
			"network",
			isFirstRun
				? `baseline created (${listeners.length} listeners)`
				: `ok (${listeners.length} listeners, +${newListeners} new${
						config.network.alertOnOutbound
							? `, ${outboundConnCount} outbound, +${outboundNewPairs} new process/destination pairs`
							: ""
					})`,
		);
	}

	function start(): void {
		timer = setInterval(() => void scanNow(), config.network.pollIntervalMs);
	}

	function stop(): void {
		if (timer) clearInterval(timer);
	}

	return { scanNow, start, stop };
}
