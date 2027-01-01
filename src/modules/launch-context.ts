import { readFileSync } from "node:fs";

/**
 * Captures how a process was started, at the moment a finding fires. Short-lived processes are
 * usually gone by the time triage runs minutes later, so this can't be looked up afterwards.
 *
 * Everything here is attacker-influenced (a process chooses its own arguments and name): it
 * explains a finding, it never suppresses one. It's stored nested under `detail.launch` so parent
 * commands can't be picked up as whitelist fields, correlation identifiers or response targets.
 */
export interface LaunchContext {
	/** The process's own command line, with secrets hidden. */
	command: string;
	/** Parent commands, nearest first, with secrets hidden. */
	startedBy: string[];
	/** The systemd unit it ran under, e.g. "cronie.service". Null when unknown. */
	service: string | null;
}

const MAX_PARENTS = 6;
const MAX_COMMAND_CHARS = 400;
const HIDDEN = "[hidden]";

const SENSITIVE_NAME =
	"[\\w-]*(?:passw|pwd|token|secret|credential|api[-_]?key|access[-_]?key|private[-_]?key|auth[-_]?key)[\\w-]*";
const SENSITIVE_FLAG_RE = new RegExp(`^--?${SENSITIVE_NAME}$`, "i");
const SENSITIVE_ASSIGNMENT_RE = new RegExp(
	`(${SENSITIVE_NAME}["']?\\s*[=:]\\s*)("[^"]*"|'[^']*'|[^\\s"',;&]+)`,
	"gi",
);
const SENSITIVE_FLAG_IN_TEXT_RE = new RegExp(
	`(--?${SENSITIVE_NAME}\\s+)("[^"]*"|'[^']*'|[^\\s"'-][^\\s"']*)`,
	"gi",
);
const AUTH_HEADER_RE =
	/(\b(?:authorization|cookie|x-api-key)\s*:\s*)[^"'\r\n]+/gi;
const BEARER_RE = /\b(bearer|basic)\s+[\w.~+/=-]{8,}/gi;
const URL_PASSWORD_RE = /(\w+:\/\/[^\s/:@]*:)[^\s/@]+@/g;
const KNOWN_KEY_RE =
	/\b(?:sk-[\w-]{10,}|gh[pousr]_\w{10,}|github_pat_\w{10,}|xox[a-z]-[\w-]{10,}|AKIA\w{12,}|AIza[\w-]{20,}|eyJ[\w-]{10,}\.[\w.-]+)/g;
/** Long runs mixing letters and digits that aren't part of a path or filename. */
const LONG_OPAQUE_RE =
	/(?<![\w/.-])(?=[\w+=-]*\d)(?=[\w+=-]*[a-z])[\w+=-]{32,}(?![\w/.-])/gi;

/** Hides secrets inside one piece of text. Errs toward hiding too much. */
export function redactSecrets(text: string): string {
	return text
		.replace(AUTH_HEADER_RE, `$1${HIDDEN}`)
		.replace(BEARER_RE, `$1 ${HIDDEN}`)
		.replace(URL_PASSWORD_RE, `$1${HIDDEN}@`)
		.replace(SENSITIVE_ASSIGNMENT_RE, `$1${HIDDEN}`)
		.replace(SENSITIVE_FLAG_IN_TEXT_RE, `$1${HIDDEN}`)
		.replace(KNOWN_KEY_RE, HIDDEN)
		.replace(LONG_OPAQUE_RE, HIDDEN);
}

/** Turns an argument list into one readable line with secrets hidden. Works on separate arguments
 * first, so a flag's whole value is hidden even when it contains spaces. */
export function formatCommand(argv: string[]): string {
	const program = (argv[0] ?? "").split("/").at(-1) ?? "";
	const takesPasswordInP = /^(sshpass|mysql|mysqldump|mariadb)/.test(program);
	const parts = argv.map((arg, i) => {
		const previous = argv[i - 1] ?? "";
		if (i > 1 && SENSITIVE_FLAG_RE.test(previous)) return HIDDEN;
		if (/^(-u|--user|--proxy-user)$/.test(previous) && arg.includes(":")) {
			return HIDDEN;
		}
		if (takesPasswordInP && previous === "-p") return HIDDEN;
		if (takesPasswordInP && /^-p./.test(arg)) return `-p${HIDDEN}`;
		const safe = redactSecrets(arg);
		return /\s/.test(safe) ? `"${safe}"` : safe;
	});
	// Newlines would let a command line fake extra lines in an email or an AI prompt.
	const line = parts.join(" ").replace(/\s+/g, " ").trim();
	return line.length > MAX_COMMAND_CHARS
		? `${line.slice(0, MAX_COMMAND_CHARS)}…`
		: line;
}

/** Parent pid from a /proc stat line. The process name sits in parentheses and may itself contain
 * spaces or ")", so fields are counted from the last ")". */
export function parseParentPid(stat: string): number | null {
	const fields = stat
		.slice(stat.lastIndexOf(")") + 1)
		.trim()
		.split(/\s+/);
	const ppid = Number(fields[1]);
	return Number.isInteger(ppid) && ppid > 0 ? ppid : null;
}

/** The unit name a cgroup path ends in, with systemd's \x2d-style escapes undone. */
export function parseServiceUnit(cgroup: string): string | null {
	const last = cgroup.trim().split("\n").at(-1)?.split("/").at(-1) ?? "";
	if (!/\.(service|scope)$/.test(last)) return null;
	return last.replace(/\\x([0-9a-f]{2})/gi, (_, hex) =>
		String.fromCharCode(Number.parseInt(hex, 16)),
	);
}

function readProc(pid: number, file: string): string | null {
	try {
		return readFileSync(`/proc/${pid}/${file}`, "utf-8");
	} catch {
		return null; // already exited, or not ours to read
	}
}

function readCommand(pid: number): string | null {
	const raw = readProc(pid, "cmdline");
	if (!raw) return null;
	return formatCommand(raw.replace(/\0+$/, "").split("\0")) || null;
}

/** Returns null when the process has already exited. Never throws: missing context must not block
 * the alert that's already firing. */
export function captureLaunchContext(pid: number): LaunchContext | null {
	const command = readCommand(pid);
	if (!command) return null;

	const startedBy: string[] = [];
	let current = pid;
	while (startedBy.length < MAX_PARENTS) {
		const stat = readProc(current, "stat");
		const parent = stat ? parseParentPid(stat) : null;
		if (parent === null || parent === 1) break;
		const parentCommand = readCommand(parent);
		if (!parentCommand) break;
		startedBy.push(parentCommand);
		current = parent;
	}

	const cgroup = readProc(pid, "cgroup");
	return {
		command,
		startedBy,
		service: cgroup ? parseServiceUnit(cgroup) : null,
	};
}
