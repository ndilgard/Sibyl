import { createHash } from "node:crypto";
import { readFileSync, readlinkSync } from "node:fs";
import type { Severity } from "../state/history-db.ts";
import {
	checkPackageUpgradeExplanation,
	type PackageLookup,
} from "../state/package-ownership.ts";
import type { SignatureEntry } from "../state/signature-db-store.ts";

export interface SuspiciousCheck {
	suspicious: boolean;
	reason: "deleted" | "suspicious-path" | null;
	resolvedExePath: string | null;
}

/**
 * Shared with process.ts's own binary checks: exe path under a suspicious dir (/tmp, /dev/shm,
 * /var/tmp) or a binary that's been deleted from disk post-launch — both classic tamper/fileless
 * indicators. Used both when scanning /proc directly (process.ts) and when resolving a PID found
 * via `ss` (network.ts's outbound checks), so the two modules share one definition of "suspicious"
 * instead of drifting apart.
 *
 * `deletedBinaryAllowlist` is an exact-path escape hatch for the single noisiest false-positive
 * pattern: a package manager (pacman) replaces a system/session binary on disk while the old
 * process keeps running from the now-unlinked inode (ibus, gdm, pipewire, at-spi, etc. — none of
 * these ever exit on their own, so they ride out every update). That's routine Arch churn, not
 * tampering — FIM's own "Trusted process binary changed" finding already captures the hash change
 * for anything FIM tracks, so this isn't a loss of signal, just a dedup of a second, noisier alert
 * for the same benign event. Matched on the full resolved path (never a basename) so a malicious
 * binary dropped at a different path under the same name still flags normally.
 */
export function checkSuspiciousExePath(
	exePath: string,
	suspiciousDirs: string[],
	deletedBinaryAllowlist: string[] = [],
): SuspiciousCheck {
	const deleted = exePath.endsWith(" (deleted)");
	const resolvedExePath = deleted
		? exePath.slice(0, -" (deleted)".length)
		: exePath;

	if (deleted) {
		if (deletedBinaryAllowlist.includes(resolvedExePath)) {
			return { suspicious: false, reason: null, resolvedExePath };
		}
		return { suspicious: true, reason: "deleted", resolvedExePath };
	}
	if (suspiciousDirs.some((dir) => resolvedExePath.startsWith(dir))) {
		return { suspicious: true, reason: "suspicious-path", resolvedExePath };
	}
	return { suspicious: false, reason: null, resolvedExePath };
}

export function resolveExePath(pid: number): string | null {
	try {
		return readlinkSync(`/proc/${pid}/exe`);
	} catch {
		return null; // process exited between listing and resolving, or not our user
	}
}

/**
 * Hashes an already-flagged-suspicious binary for a signature-DB lookup. For `reason: "deleted"`,
 * the file is unlinked from `resolvedExePath` but `/proc/<pid>/exe` still resolves to the live
 * (deleted) inode as long as the process hasn't exited yet — that window closes forever once it
 * does, so this must be called at detection time, not deferred to a later async pass. For
 * `reason: "suspicious-path"`, the file is still on disk at `resolvedExePath`. Never throws — a
 * hash miss (file gone, permissions) must never block the alert that's already firing.
 */
export function hashSuspiciousBinary(
	pid: string | number,
	check: SuspiciousCheck,
): string | null {
	const pathToHash =
		check.reason === "deleted" ? `/proc/${pid}/exe` : check.resolvedExePath;
	if (!pathToHash) return null;
	try {
		return createHash("sha256").update(readFileSync(pathToHash)).digest("hex");
	} catch {
		return null;
	}
}

/** Builds the enriched summary/detail for a suspicious-binary finding — pure function so the
 * match-formatting logic is unit-testable without touching /proc. A match is enrichment only: it
 * never changes whether the finding fires, only what it says. `detail` is deliberately typed
 * `unknown` (not `Record<string, unknown>`) so callers can pass their own concrete detail types
 * (e.g. process.ts's ProcInfo) without a cast — Object.assign avoids the object-spread typing
 * restriction that a plain `{...detail}` would hit on a non-index-signature interface. */
export function buildSuspiciousFinding(input: {
	summaryBase: string;
	detail: unknown;
	sha256: string | null;
	match: SignatureEntry | null;
}): { summary: string; detail: unknown } {
	const { summaryBase, detail, sha256, match } = input;
	const summary = match
		? `MATCHES KNOWN MALWARE (${match.signature ?? match.sha256}): ${summaryBase}`
		: summaryBase;
	const baseDetail =
		typeof detail === "object" && detail !== null ? detail : {};
	return {
		summary,
		detail: Object.assign({}, baseDetail, {
			sha256,
			malwareBazaarMatch: match,
		}),
	};
}

/** Finding for a process running from a deleted binary. Downgraded to warning (still recorded and
 * triaged, never dropped) only when a recent package update explains it. A malware signature match
 * always stays critical, whatever the package manager says. */
export function buildDeletedBinaryFinding(input: {
	summaryBase: string;
	detail: object;
	exePath: string;
	sha256: string | null;
	match: SignatureEntry | null;
	graceDays: number;
	lookup: PackageLookup;
}): { severity: Severity; summary: string; detail: unknown } {
	const { summaryBase, detail, exePath, sha256, match, graceDays, lookup } =
		input;
	const packageUpgrade = checkPackageUpgradeExplanation(
		exePath,
		graceDays,
		lookup,
	);
	const downgrade = packageUpgrade.explained && !match;
	return {
		severity: downgrade ? "warning" : "critical",
		...buildSuspiciousFinding({
			summaryBase: downgrade
				? `${summaryBase} — likely explained by a recent update of the ${packageUpgrade.package} package`
				: summaryBase,
			detail: { ...detail, packageUpgrade },
			sha256,
			match,
		}),
	};
}
