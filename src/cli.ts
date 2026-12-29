#!/usr/bin/env bun
import {
	chmodSync,
	existsSync,
	mkdirSync,
	unlinkSync,
	writeFileSync,
} from "node:fs";
import { dirname } from "node:path";
import { createInterface } from "node:readline/promises";
import { createMailer } from "./alert/email.ts";
import { AlertRecorder, safeCreateMailer } from "./alert/policy.ts";
import { loadConfig } from "./config.ts";
import { createAuthModule } from "./modules/auth.ts";
import { createFimModule } from "./modules/fim.ts";
import { createNetworkModule } from "./modules/network.ts";
import { createProcessModule } from "./modules/process.ts";
import { createSignatureDbModule } from "./modules/signature-db.ts";
import type { Module } from "./modules/types.ts";
import { getAlerts, getScanStatus, openHistoryDb } from "./state/history-db.ts";
import { createPackageLookup } from "./state/package-ownership.ts";
import { createSignatureDbStore } from "./state/signature-db-store.ts";
import { hashPassword } from "./web/session-auth.ts";

const BASELINE_FILES: Record<string, string | null> = {
	fim: "baseline-fim.json",
	process: "baseline-processes.json",
	network: "baseline-network.json",
	auth: null, // event-driven, no baseline file
	signatureDb: "signature-db-cache.json",
};

/**
 * Deliberately no real mailer here: `scan-now`/`init` are for manual, local inspection — only the
 * persistent daemon should ever dispatch real alert emails. Findings still get recorded to
 * alerts.jsonl (visible via `hids alerts`) so a manual scan is still useful, they just don't
 * trigger a live page. `test-email` builds its own mailer separately since sending is the whole
 * point of that command.
 */
function buildContext() {
	const config = loadConfig();
	const db = openHistoryDb(config.dataDir);
	const recorder = new AlertRecorder(
		db,
		null,
		config.alert.debounceMs,
		config.web.port,
	);
	const signatureDb = createSignatureDbStore(config.dataDir);
	const packageLookup = createPackageLookup();
	return { config, db, recorder, signatureDb, packageLookup };
}

function buildModules(
	ctx: ReturnType<typeof buildContext>,
): Record<string, Module> {
	return {
		fim: createFimModule(ctx),
		process: createProcessModule(ctx),
		auth: createAuthModule(ctx),
		network: createNetworkModule(ctx),
		signatureDb: createSignatureDbModule(ctx),
	};
}

// signatureDb is deliberately NOT in the default no-arg set below (same treatment as
// heartbeat/agent) — it needs a MalwareBazaar Auth-Key configured first (see README), so
// `hids init`/`hids scan-now` with no module arg must keep working for everyone else. Still
// reachable explicitly: `hids init signatureDb` / `hids scan-now signatureDb`.
function moduleNames(arg: string | undefined): string[] {
	if (arg && arg in BASELINE_FILES) return [arg];
	if (arg) {
		console.error(
			`Unknown module "${arg}". Valid: fim, process, auth, network, signatureDb`,
		);
		process.exit(1);
	}
	return ["fim", "process", "auth", "network"];
}

async function cmdInit(args: string[]) {
	const force = args.includes("--force");
	const moduleArg = args.find((a) => !a.startsWith("--"));
	const ctx = buildContext();
	const modules = buildModules(ctx);

	for (const name of moduleNames(moduleArg)) {
		const baselineFile = BASELINE_FILES[name];
		if (baselineFile) {
			const path = `${ctx.config.dataDir}/${baselineFile}`;
			if (existsSync(path) && !force) {
				console.error(
					`Baseline already exists for ${name} (${path}). Use --force to overwrite.`,
				);
				continue;
			}
			if (existsSync(path)) unlinkSync(path);
		}
		console.log(`Building baseline for ${name}...`);
		await modules[name]!.scanNow();
	}
	console.log("Done.");
	// Explicit exit: with no real mailer there's nothing worth lingering for, but the alert
	// recorder's debounce timer would otherwise keep this process alive for up to debounceMs
	// doing nothing — don't leave a silent background process hanging around after a manual scan.
	process.exit(0);
}

async function cmdScanNow(args: string[]) {
	const moduleArg = args[0];
	const ctx = buildContext();
	const modules = buildModules(ctx);
	for (const name of moduleNames(moduleArg)) {
		console.log(`Scanning ${name}...`);
		await modules[name]!.scanNow();
	}
	console.log("Scan complete. See `hids alerts` for any findings.");
	process.exit(0);
}

function cmdStatus() {
	const ctx = buildContext();
	const rows = getScanStatus(ctx.db);
	if (rows.length === 0) {
		console.log("No scans recorded yet. Run `hids init` first.");
		return;
	}
	for (const row of rows) {
		console.log(
			`${row.module.padEnd(10)} last: ${row.last_scan_ts}  ${row.last_result}`,
		);
	}
}

function cmdAlerts(args: string[]) {
	const ctx = buildContext();
	let since: string | undefined;
	let module: string | undefined;
	for (let i = 0; i < args.length; i++) {
		if (args[i] === "--since") since = args[++i];
		if (args[i] === "--module") module = args[++i];
	}
	const rows = getAlerts(ctx.db, { since, module });
	if (rows.length === 0) {
		console.log("No alerts.");
		return;
	}
	for (const row of rows) {
		console.log(
			`[${row.ts}] ${row.module} ${row.severity.toUpperCase()}: ${row.summary}`,
		);
	}
}

function cmdConfig() {
	const config = loadConfig();
	console.log(JSON.stringify(config, null, 2));
}

async function cmdTestEmail() {
	const config = loadConfig();
	const mailer = safeCreateMailer(createMailer, config.gmailEnvPath);
	if (!mailer) {
		console.error("Email is not configured — check the startup warning above.");
		process.exit(1);
	}
	await mailer.send(
		"HIDS test email",
		"This is a test alert from `hids test-email`.",
	);
	console.log("Sent. Check your inbox.");
}

/** Reads one line from stdin without echoing it to the terminal — no readline-internals hack,
 * no new dependency, just raw-mode stdin read a character at a time. Only used interactively
 * (hids set-dashboard-password); never in a script/pipe context. */
function promptHiddenPassword(label: string): Promise<string> {
	process.stdout.write(label);
	return new Promise((resolve) => {
		const stdin = process.stdin;
		const wasRaw = stdin.isTTY ? stdin.isRaw : undefined;
		if (stdin.isTTY) stdin.setRawMode(true);
		stdin.resume();
		stdin.setEncoding("utf8");
		let input = "";
		const onData = (chunk: string) => {
			for (const char of chunk) {
				if (char === "\n" || char === "\r") {
					stdin.removeListener("data", onData);
					if (stdin.isTTY) stdin.setRawMode(wasRaw ?? false);
					stdin.pause();
					process.stdout.write("\n");
					resolve(input);
					return;
				}
				if (char === "\u0003") process.exit(130); // Ctrl+C
				if (char === "\u007f" || char === "\b") {
					input = input.slice(0, -1);
					continue;
				}
				input += char;
			}
		};
		stdin.on("data", onData);
	});
}

async function cmdSetDashboardPassword() {
	const config = loadConfig();

	const rl = createInterface({ input: process.stdin, output: process.stdout });
	const username = (await rl.question("Dashboard username: ")).trim();
	rl.close();
	if (!username) {
		console.error("Username can't be empty. Nothing was changed.");
		process.exit(1);
	}

	const password = await promptHiddenPassword("New dashboard password: ");
	if (password.length < 8) {
		console.error(
			"Password must be at least 8 characters. Nothing was changed.",
		);
		process.exit(1);
	}
	const confirm = await promptHiddenPassword("Confirm password: ");
	if (password !== confirm) {
		console.error("Passwords didn't match. Nothing was changed.");
		process.exit(1);
	}

	const { hash, salt } = hashPassword(password);
	const path = config.dashboardPasswordEnvPath;
	const dir = dirname(path);
	if (!existsSync(dir)) mkdirSync(dir, { recursive: true });
	writeFileSync(
		path,
		`DASHBOARD_USERNAME=${username}\nDASHBOARD_PASSWORD_HASH=${hash}\nDASHBOARD_PASSWORD_SALT=${salt}\n`,
	);
	chmodSync(path, 0o600);

	console.log(`Dashboard username/password set (${path}).`);
	console.log(
		"Restart the dashboard for it to take effect: sudo systemctl restart hids-dashboard.service",
	);
	process.exit(0);
}

async function cmdDaemon() {
	await import("./daemon.ts");
}

function cmdServiceAction(action: "start" | "stop" | "restart") {
	const result = Bun.spawnSync(["systemctl", "--user", action, "hids.service"]);
	process.stdout.write(result.stdout);
	process.stderr.write(result.stderr);
	process.exit(result.exitCode);
}

async function main() {
	const [command, ...args] = process.argv.slice(2);

	switch (command) {
		case "init":
		case "baseline":
			return cmdInit(args);
		case "scan-now":
			return cmdScanNow(args);
		case "status":
			return cmdStatus();
		case "alerts":
			return cmdAlerts(args);
		case "config":
			return cmdConfig();
		case "test-email":
			return cmdTestEmail();
		case "set-dashboard-password":
			return cmdSetDashboardPassword();
		case "daemon":
			return cmdDaemon();
		case "start":
		case "stop":
		case "restart":
			return cmdServiceAction(command);
		default:
			console.log(`Usage: hids <command>

Commands:
  init [module] [--force]   Build baseline (fim/process/network; auth has none). signatureDb not
                            included by default — run \`hids init signatureDb\` once a
                            MalwareBazaar Auth-Key is configured (see README)
  scan-now [module]         Run a one-off scan now (recorded to \`alerts\`, does not send email —
                            only the daemon sends real alert emails)
  status                    Show last-scan status per module
  alerts [--since] [--module]  List recorded alerts
  config                    Print resolved config
  test-email                Send a test alert email
  set-dashboard-password    Set/change the dashboard login password (prompts interactively,
                            never echoed) — must be set once before the dashboard will start
  daemon                    Run the foreground daemon (systemd execs this)
  start|stop|restart        Control the systemd --user service`);
			process.exit(command ? 1 : 0);
	}
}

void main();
