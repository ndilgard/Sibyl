import { readFileSync } from "node:fs";

/**
 * Shared package-manager lookups: "does an installed package own this path" and "was that
 * package upgraded recently". Backed by dpkg/apt on Debian-family hosts (rama/OMV) and by pacman
 * on Arch hosts (Ixalan) — createPackageLookup() picks whichever is present at startup. Used by
 * three callers — agent/triage.ts's `check_package_ownership` tool (shows the model whether/which
 * package owns a suspicious path), modules/process.ts's deleted-binary pre-filter, and
 * modules/fim.ts's trusted-binary-changed check (all three need the same ownership check, plus
 * the recency check, to explain away a routine package-manager update as something other than
 * tampering) — one package-manager-reading implementation per distro, not duplicated per caller.
 */

/** Sanity check before a path reaches `Bun.spawnSync(["dpkg", "-S", path])` — not primarily a
 * shell-injection concern (args array, not a shell string, is already immune to that), but bounds
 * length and requires an absolute path so the tool does only what it's for. Rejects null bytes
 * outright, since those are never valid in a real filesystem path and Bun.spawnSync (like Node)
 * throws on them anyway — better to fail with a clear "invalid input" than a cryptic runtime error
 * deeper in the call stack. */
export function isPlausiblePath(s: string): boolean {
	if (s.length === 0 || s.length > 4096) return false;
	if (s.includes("\0")) return false;
	return s.startsWith("/");
}

const DPKG_OUTPUT_MAX_CHARS = 500;

export interface DpkgQueryResult {
	owned: boolean;
	/** Raw, trimmed (and length-capped) `dpkg -S` stdout when owned; empty string when not. */
	rawOutput: string;
}

/** Runs `dpkg -S <path>` and reports whether some installed package owns it, plus the raw output
 * for display. Caller is responsible for validating `path` first (see isPlausiblePath) — this
 * function shells out unconditionally. */
export function queryDpkgOwner(path: string): DpkgQueryResult {
	const result = Bun.spawnSync(["dpkg", "-S", path], { timeout: 10_000 });
	if (result.exitCode !== 0) return { owned: false, rawOutput: "" };
	const output = result.stdout.toString().trim();
	return {
		owned: true,
		rawOutput:
			output.length > DPKG_OUTPUT_MAX_CHARS
				? `${output.slice(0, DPKG_OUTPUT_MAX_CHARS)}\n...(truncated)`
				: output,
	};
}

/** Parses the owning package name out of `dpkg -S`'s first line, e.g. "coreutils:amd64: /bin/ls"
 * -> "coreutils" (drops the ":amd64" multiarch suffix). Multiple packages can own overlapping
 * paths (diversions); this only looks at the first line, which is enough for a recency check —
 * any one owner having been upgraded recently is sufficient to explain the finding. Returns null
 * if the output doesn't look like the expected "<pkgspec>: /path" shape. */
export function parseOwningPackage(rawOutput: string): string | null {
	const firstLine = rawOutput.split("\n")[0] ?? "";
	const sepIndex = firstLine.indexOf(": /");
	if (sepIndex === -1) return null;
	const pkgSpec = firstLine.slice(0, sepIndex);
	const name = pkgSpec.split(":")[0]?.trim();
	return name && name.length > 0 ? name : null;
}

const DEFAULT_APT_HISTORY_LOG = "/var/log/apt/history.log";
const MS_PER_DAY = 24 * 60 * 60 * 1000;

/** Whether `pkg` (a bare package name, no :arch suffix) appears in an Upgrade:/Install: line of
 * an apt history entry started within the last `graceDays` days.
 *
 * Deliberately a SIMPLE recency check, not precise correlation with the deletion event: this only
 * asks "was this package touched by apt recently", never tries to line up dpkg's timestamp against
 * `/proc/<pid>/exe`'s mtime — that was discussed and rejected as too fragile (mtimes get smudged
 * by hardlinks/atomic-rename package managers use, clock skew, etc). A package that was upgraded
 * at all in the window is explanation enough for a deleted-on-disk finding appearing that same
 * window.
 *
 * Only reads the live, uncompressed `history.log` — not rotated `history.log.<N>.gz` archives.
 * apt's default logrotate policy (`/etc/logrotate.d/apt`, monthly rotation) keeps well over a
 * month of history in that one file before the first rotation, comfortably outliving any sane
 * grace window (days, not weeks) this check is configured with.
 *
 * Throws if the log can't be read at all (missing, permission denied) — the caller must treat
 * that as "unknown", never as "not recently upgraded", per this feature's fail-safe design: a
 * lookup failure is never evidence of benignity. */
export function wasPackageRecentlyUpgraded(
	pkg: string,
	graceDays: number,
	historyLogPath: string = DEFAULT_APT_HISTORY_LOG,
): boolean {
	const content = readFileSync(historyLogPath, "utf-8");
	const cutoff = Date.now() - graceDays * MS_PER_DAY;

	for (const entry of content.split(/\n(?=Start-Date: )/)) {
		const dateMatch = entry.match(/^Start-Date:\s*(.+)$/m);
		if (!dateMatch?.[1]) continue;
		// apt writes "YYYY-MM-DD  HH:MM:SS" (local time, no offset); normalize the date/time gap
		// to "T" so Date can parse it, same as any other space run in the field.
		const startedAt = new Date(dateMatch[1].trim().replace(/\s+/, "T"));
		if (Number.isNaN(startedAt.getTime()) || startedAt.getTime() < cutoff) {
			continue;
		}

		const actionLines = entry.match(/^(?:Upgrade|Install):\s*.+$/gm) ?? [];
		for (const line of actionLines) {
			const specs = line.replace(/^(?:Upgrade|Install):\s*/, "").split(/,\s*/);
			if (specs.some((spec) => spec.split(":")[0]?.trim() === pkg)) {
				return true;
			}
		}
	}
	return false;
}

const DEFAULT_PACMAN_LOG = "/var/log/pacman.log";

export interface PacmanQueryResult {
	owned: boolean;
	/** Raw, trimmed `pacman -Qo` stdout when owned; empty string when not. */
	rawOutput: string;
}

/** Runs `pacman -Qo <path>` and reports whether some installed package owns it, plus the raw
 * output for display. Caller is responsible for validating `path` first (see isPlausiblePath) —
 * this function shells out unconditionally. */
export function queryPacmanOwner(path: string): PacmanQueryResult {
	const result = Bun.spawnSync(["pacman", "-Qo", path], { timeout: 10_000 });
	if (result.exitCode !== 0) return { owned: false, rawOutput: "" };
	return { owned: true, rawOutput: result.stdout.toString().trim() };
}

/** Parses the owning package name out of `pacman -Qo`'s output, e.g.
 * "/usr/bin/curl is owned by curl 8.24.0-1" -> "curl". Returns null if the output doesn't look
 * like pacman's expected "<path> is owned by <pkg> <version>" shape. */
export function parsePacmanOwningPackage(rawOutput: string): string | null {
	const match = rawOutput.match(/is owned by (\S+)/);
	return match?.[1] ?? null;
}

/** Whether `pkg` appears in an "upgraded"/"installed" ALPM line of `/var/log/pacman.log` timed
 * within the last `graceDays` days. Same deliberately-simple recency semantics as
 * wasPackageRecentlyUpgraded (see that function's doc comment) — just parsing pacman's log format
 * instead of apt's. pacman writes one line per transaction, each already timestamped
 * (`[2026-12-22T09:31:41-0500] [ALPM] upgraded curl (8.10.1-1 -> 8.11.0-1)`), so there's no
 * separate "entry" grouping to do — each matching line stands alone.
 *
 * Throws if the log can't be read at all (missing, permission denied) — same fail-safe contract:
 * a lookup failure is never evidence of benignity. */
export function wasPackagePacmanRecentlyUpgraded(
	pkg: string,
	graceDays: number,
	logPath: string = DEFAULT_PACMAN_LOG,
): boolean {
	const content = readFileSync(logPath, "utf-8");
	const cutoff = Date.now() - graceDays * MS_PER_DAY;
	const lineRe = /^\[([^\]]+)\] \[ALPM\] (?:upgraded|installed) (\S+)/gm;

	for (const lineMatch of content.matchAll(lineRe)) {
		const [, tsRaw, matchedPkg] = lineMatch;
		if (matchedPkg !== pkg) continue;
		const ts = new Date(tsRaw ?? "").getTime();
		if (!Number.isNaN(ts) && ts >= cutoff) return true;
	}
	return false;
}

export interface PackageLookup {
	/** Owning package name for `path`, or null if no installed package owns it (or the path isn't
	 * plausible). Throws if the underlying package-manager call itself fails unexpectedly (not
	 * merely "no match", which returns null) — callers must treat a throw as inconclusive, never
	 * as "unowned". */
	ownerOf(path: string): string | null;
	/** See wasPackageRecentlyUpgraded/wasPackagePacmanRecentlyUpgraded — throws under the same
	 * fail-safe conditions. */
	wasRecentlyUpgraded(pkg: string, graceDays: number): boolean;
}

export interface PackageUpgradeCheck {
	/** True when the path is package-owned AND that package was upgraded within the configured
	 * grace window — the only case that downgrades a finding. */
	explained: boolean;
	/** The owning package name, if any was found (independent of `explained` — set even when the
	 * package wasn't recently upgraded, purely for dashboard/triage visibility). */
	package: string | null;
}

/**
 * Explains away the routine "a package-manager upgrade touched a binary we're watching, and that
 * change looks identical to tampering" shape — originally built for process.ts's deleted-binary
 * check (apt/dpkg unlinking a still-running binary), reused by fim.ts's trusted-binary-changed
 * check (pacman replacing a trusted binary's contents in place) since both are the same question:
 * "did an installed package explain this change, recently".
 *
 * Deliberately a SIMPLE recency check ("was the owning package upgraded within the last N days"),
 * not precise correlation between the change and the package manager's own transaction timestamp
 * — that was discussed and rejected as too fragile (mtimes get smudged by hardlinks/atomic-rename
 * package managers use, clock skew, etc). See wasRecentlyUpgraded for the exact recency semantics.
 *
 * Fail-safe by construction: not package-owned, not recently upgraded, and the lookup itself
 * throwing (package manager missing, log missing/unreadable, anything unexpected) all fall
 * through to `explained: false` here — a lookup failure is never treated as evidence of
 * benignity, only a clean positive match ever downgrades the finding.
 */
export function checkPackageUpgradeExplanation(
	path: string,
	graceDays: number,
	lookup: PackageLookup,
): PackageUpgradeCheck {
	try {
		const pkg = lookup.ownerOf(path);
		if (!pkg) return { explained: false, package: null };
		return {
			explained: lookup.wasRecentlyUpgraded(pkg, graceDays),
			package: pkg,
		};
	} catch {
		return { explained: false, package: null };
	}
}

/** The real, system-calling implementation. Picks pacman when present (Ixalan, Arch) and falls
 * back to dpkg/apt otherwise (rama/OMV, Debian) — checked once at construction via `Bun.which`,
 * matching this codebase's existing convention of shelling out to system tools for facts it
 * doesn't want to reimplement (network.ts's `ss`, auth.ts's `journalctl`, triage.ts's `whois`).
 * Kept separate from callers so tests can inject a fake instead of touching the real filesystem/
 * binaries. */
export function createPackageLookup(): PackageLookup {
	if (Bun.which("pacman")) {
		return {
			ownerOf(path) {
				if (!isPlausiblePath(path)) return null;
				const { owned, rawOutput } = queryPacmanOwner(path);
				return owned ? parsePacmanOwningPackage(rawOutput) : null;
			},
			wasRecentlyUpgraded(pkg, graceDays) {
				return wasPackagePacmanRecentlyUpgraded(pkg, graceDays);
			},
		};
	}
	return {
		ownerOf(path) {
			if (!isPlausiblePath(path)) return null;
			const { owned, rawOutput } = queryDpkgOwner(path);
			return owned ? parseOwningPackage(rawOutput) : null;
		},
		wasRecentlyUpgraded(pkg, graceDays) {
			return wasPackageRecentlyUpgraded(pkg, graceDays);
		},
	};
}
