import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { loadEnv } from "../alert/email.ts";
import type { HidsConfig } from "../config.ts";
import { isValidIp } from "../modules/network.ts";
import {
	type Alert,
	getAlertById,
	getAlerts,
	getScanStatus,
	type HistoryStore,
	type ScanStatus,
} from "../state/history-db.ts";
import {
	getIncidentById,
	getIncidents,
	type IncidentRecord,
	updateIncident,
} from "../state/incident-store.ts";
import {
	addWhitelistRule,
	defaultWhitelistField,
	getWhitelistRules,
	removeWhitelistRule,
} from "../state/whitelist-store.ts";
import {
	getOrCreateLinkSecret,
	signAlertToken,
	verifyAlertToken,
} from "./link-auth.ts";
import {
	clearSessionCookieHeader,
	getOrCreateSessionSecret,
	isAuthenticated,
	sessionCookieHeader,
	verifyPassword,
	verifyUsername,
} from "./session-auth.ts";

/** Exported for reuse by policy.ts's HTML alert emails — same escaping need, same rule: any
 * value that could contain attacker-influenced or AI-generated content must be escaped before
 * landing in HTML, here or there. */
export function escapeHtml(s: unknown): string {
	return String(s).replace(
		/[&<>"']/g,
		(c) =>
			({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
				c
			]!,
	);
}

function whitelistConfirmPage(alert: Alert, id: string, token: string): string {
	const field = defaultWhitelistField(alert.module);
	const detail = alert.detail as Record<string, unknown> | null;
	const value = detail && detail[field] != null ? String(detail[field]) : "";
	return `<!doctype html>
<html><head><meta charset="utf-8"><title>Whitelist — HIDS</title>
<style>body{font-family:system-ui,sans-serif;max-width:560px;margin:40px auto;padding:0 16px;color:#222}
label{display:block;margin-top:12px;font-size:0.9em;color:#555}
input{width:100%;padding:6px;font-size:1em;box-sizing:border-box}
button{margin-top:16px;padding:8px 16px;font-size:1em}
.detail{background:#f4f4f4;padding:12px;border-radius:4px;font-size:0.85em;overflow-x:auto}</style>
</head><body>
<h2>Whitelist this finding?</h2>
<p><strong>${escapeHtml(alert.module)}</strong> — ${escapeHtml(alert.severity)}<br>${escapeHtml(alert.summary)}</p>
<pre class="detail">${escapeHtml(JSON.stringify(alert.detail, null, 2))}</pre>
<form method="POST" action="/api/whitelist-confirm">
<input type="hidden" name="id" value="${escapeHtml(id)}">
<input type="hidden" name="token" value="${escapeHtml(token)}">
<label>Field<input type="text" name="field" value="${escapeHtml(field)}"></label>
<label>Value<input type="text" name="value" value="${escapeHtml(value)}"></label>
<label>Note (optional)<input type="text" name="note"></label>
<button type="submit">Add to Whitelist</button>
</form>
</body></html>`;
}

function whitelistSuccessPage(rule: {
	module: string;
	field: string;
	value: string;
}): string {
	return `<!doctype html>
<html><head><meta charset="utf-8"><title>Whitelisted — HIDS</title>
<style>body{font-family:system-ui,sans-serif;max-width:560px;margin:40px auto;padding:0 16px;color:#222}</style>
</head><body>
<h2>Rule added</h2>
<p>${escapeHtml(rule.module)} — ${escapeHtml(rule.field)} = ${escapeHtml(rule.value)}</p>
<p><a href="/">Back to dashboard</a></p>
</body></html>`;
}

function respondConfirmPage(
	incident: IncidentRecord,
	id: string,
	token: string,
): string {
	const action = incident.recommendedAction!;
	const label =
		action.action === "kill_process"
			? `Kill process ${action.target}`
			: action.action === "kill_by_exe_path"
				? `Kill every process running ${action.target}`
				: action.action === "quarantine_file"
					? `Quarantine ${action.target}`
					: `Block ${action.target} at the firewall`;
	return `<!doctype html>
<html><head><meta charset="utf-8"><title>Confirm response — HIDS</title>
<style>body{font-family:system-ui,sans-serif;max-width:560px;margin:40px auto;padding:0 16px;color:#222}
.detail{background:#f4f4f4;padding:12px;border-radius:4px;font-size:0.9em}
button{margin-top:16px;padding:8px 16px;font-size:1em}</style>
</head><body>
<h2>Confirm recommended response?</h2>
<p><strong>${escapeHtml(label)}</strong></p>
<p class="detail">${escapeHtml(action.rationale)}</p>
<p>This will actually run on the host the moment you click confirm. It cannot be undone from here.</p>
<form method="POST" action="/api/respond-confirm">
<input type="hidden" name="id" value="${escapeHtml(id)}">
<input type="hidden" name="token" value="${escapeHtml(token)}">
<button type="submit">Confirm and run it</button>
</form>
</body></html>`;
}

function respondResultPage(message: string, ok: boolean): string {
	return `<!doctype html>
<html><head><meta charset="utf-8"><title>${ok ? "Done" : "Failed"} — HIDS</title>
<style>body{font-family:system-ui,sans-serif;max-width:560px;margin:40px auto;padding:0 16px;color:#222}</style>
</head><body>
<h2>${ok ? "Done" : "Failed"}</h2>
<p>${escapeHtml(message)}</p>
<p><a href="/">Back to dashboard</a></p>
</body></html>`;
}

type ScriptResult = { ok: true } | { ok: false; error: string };

/** Runs one of the repo-root privileged wrapper scripts (hids-block-ip.sh, hids-kill-pid.sh) via
 * `sudo -n` (non-interactive — fails fast with "password is required" instead of hanging a web
 * request if the sudoers entry isn't there yet, rather than a confusing timeout). Shared by both
 * action types below so the "needs a one-time sudoers entry" message stays consistent.
 *
 * This is the one real side-effecting call in this file — it can actually kill a process or
 * change the firewall. Exported so tests can pass a fake in place of it (see server.test.ts):
 * once a real sudoers entry exists on the machine running the tests, letting this run for real
 * means `bun test` can actually execute `iptables`/`kill`, which already happened once
 * (2026-12-28 — a test's "sudoers not configured" assumption stopped holding the moment Nate
 * added the real entries, and the test suite silently added a live DROP rule as a result). Tests
 * must inject a fake runner for anything that reaches this function; only
 * executeRecommendedAction's default argument below is the real one. */
export function runPrivilegedScript(
	scriptName: string,
	arg: string,
): ScriptResult {
	const scriptPath = join(import.meta.dir, "..", "..", scriptName);
	const result = Bun.spawnSync(["sudo", "-n", scriptPath, arg]);
	if (result.exitCode === 0) return { ok: true };
	const stderr = new TextDecoder().decode(result.stderr).trim();
	return {
		ok: false,
		error: stderr.includes("password is required")
			? `needs a one-time sudoers entry — see ${scriptName}'s header comment`
			: stderr || `${scriptName} exited ${result.exitCode}`,
	};
}

/** Re-validates everything (the target shape, isValidIp again for block_ip) rather than
 * trusting what's already in the incident record — the same defense-in-depth posture as the
 * wrapper scripts re-validating their own argument even though this is their only caller.
 * Returns the error text on failure rather than throwing, so the route can record it verbatim as
 * responseError.
 *
 * `runScript` defaults to the real `runPrivilegedScript` — tests MUST override it (see the
 * warning on that function) so `bun test` never actually shells out to sudo. */
export async function executeRecommendedAction(
	action: NonNullable<IncidentRecord["recommendedAction"]>,
	runScript: (
		scriptName: string,
		arg: string,
	) => ScriptResult = runPrivilegedScript,
): Promise<ScriptResult> {
	if (action.action === "kill_process") {
		if (!/^\d+$/.test(action.target)) {
			return { ok: false, error: `not a valid pid: ${action.target}` };
		}
		const pid = Number(action.target);
		if (!existsSync(`/proc/${pid}`)) {
			return { ok: false, error: `pid ${pid} is no longer running` };
		}
		try {
			// Fast, no-sudo path first: works outright for any process nate owns, which covers a
			// lot of real cases (a compromised user-level cron job, a malicious npm postinstall
			// script, a browser exploit payload). Only fall back to the privileged script below
			// when the kernel itself says no.
			process.kill(pid, "SIGKILL");
			return { ok: true };
		} catch (err) {
			const code = (err as NodeJS.ErrnoException).code;
			if (code === "EPERM") {
				return runScript("hids-kill-pid.sh", String(pid));
			}
			if (code === "ESRCH") {
				return {
					ok: false,
					error: `pid ${pid} exited before it could be killed`,
				};
			}
			return {
				ok: false,
				error: err instanceof Error ? err.message : String(err),
			};
		}
	}

	if (action.action === "kill_by_exe_path") {
		if (!action.target.startsWith("/")) {
			return { ok: false, error: `not an absolute path: ${action.target}` };
		}
		return runScript("hids-kill-by-path.sh", action.target);
	}

	if (action.action === "quarantine_file") {
		if (!action.target.startsWith("/")) {
			return { ok: false, error: `not an absolute path: ${action.target}` };
		}
		return runScript("hids-quarantine-file.sh", action.target);
	}

	// block_ip
	if (!isValidIp(action.target)) {
		return { ok: false, error: `not a valid ip: ${action.target}` };
	}
	return runScript("hids-block-ip.sh", action.target);
}

function errorPage(status: number, message: string): Response {
	return new Response(
		`<!doctype html><html><head><meta charset="utf-8"><title>Error — HIDS</title></head><body><h2>${escapeHtml(message)}</h2></body></html>`,
		{ status, headers: { "content-type": "text/html" } },
	);
}

export class DashboardPasswordNotConfigured extends Error {}

/** Reads DASHBOARD_PASSWORD_HASH/DASHBOARD_PASSWORD_SALT from the KEY=VALUE credentials file —
 * same loadEnv() shape as email.ts's Gmail credentials and triage.ts's Anthropic key. Throws
 * rather than falling back to "no password" when missing: a dashboard that silently serves
 * unauthenticated the moment a credentials file goes missing is worse than one that refuses to
 * start, since the whole point of this file existing is to gate access. */
export function loadDashboardPassword(path: string): {
	username: string;
	hash: string;
	salt: string;
} {
	if (!existsSync(path)) {
		throw new DashboardPasswordNotConfigured(
			`Dashboard password not set — ${path} doesn't exist. Run \`hids set-dashboard-password\` first.`,
		);
	}
	const env = loadEnv(path);
	const username = env.DASHBOARD_USERNAME;
	const hash = env.DASHBOARD_PASSWORD_HASH;
	const salt = env.DASHBOARD_PASSWORD_SALT;
	if (!username || !hash || !salt) {
		throw new DashboardPasswordNotConfigured(
			`${path} is missing DASHBOARD_USERNAME, DASHBOARD_PASSWORD_HASH, or DASHBOARD_PASSWORD_SALT — re-run \`hids set-dashboard-password\`.`,
		);
	}
	return { username, hash, salt };
}

function loginPage(error: boolean): string {
	return `<!doctype html>
<html><head><meta charset="utf-8"><title>Log in — Sibyl</title>
<style>body{font-family:system-ui,sans-serif;max-width:360px;margin:80px auto;padding:0 16px;color:#222}
input{width:100%;padding:8px;font-size:1em;box-sizing:border-box;margin-top:4px}
button{margin-top:16px;padding:8px 16px;font-size:1em;width:100%}
.error{color:#b00020;font-size:0.9em;margin-top:8px}</style>
</head><body>
<h2>Sibyl</h2>
<form method="POST" action="/login" autocomplete="on">
<label>Username<input type="text" name="username" autocomplete="username" autofocus></label>
<label>Password<input type="password" name="password" autocomplete="current-password"></label>
${error ? '<p class="error">Wrong username or password.</p>' : ""}
<button type="submit">Log in</button>
</form>
</body></html>`;
}

/** Modules with a genuinely fixed, short poll interval — the only reliable signal that the
 * detection daemon (not just this dashboard process) is actually still alive and scanning. FIM's
 * reconcile pass is 15 minutes and only reruns on a config change or a real file event, and auth's
 * journalctl stream only updates its timestamp on (re)connect, not per line watched — both can sit
 * "stale" for hours while working perfectly normally, so neither belongs in this check. */
const LIVENESS_MODULES = ["process", "network", "heartbeat"];
const LIVENESS_STALE_MS = 5 * 60 * 1000; // 5 minutes — comfortably more than 3x the slowest of the three (heartbeat, 2 min)

function computeLiveness(statuses: (ScanStatus & { module: string })[]) {
	const relevant = statuses.filter((s) => LIVENESS_MODULES.includes(s.module));
	if (relevant.length === 0) {
		return { aliveAsOf: null, staleMs: null, likelyDown: true };
	}
	const mostRecentMs = Math.max(
		...relevant.map((s) => new Date(s.last_scan_ts).getTime()),
	);
	const staleMs = Date.now() - mostRecentMs;
	return {
		aliveAsOf: new Date(mostRecentMs).toISOString(),
		staleMs,
		likelyDown: staleMs > LIVENESS_STALE_MS,
	};
}

const INDEX_HTML_PATH = join(import.meta.dir, "public", "index.html");

/** healthchecks.io's own view of the check (up/down/grace), polled server-side rather than on
 * every dashboard load — this is a convenience mirror of what's already visible on their site, not
 * a replacement for it. If HIDS itself is down, this endpoint (and the whole dashboard) is exactly
 * as unavailable as everything else on this host; healthchecks.io's email alert remains the only
 * signal that actually survives that case. */
let remoteHeartbeatCache: { data: unknown; fetchedAt: number } | null = null;
const REMOTE_HEARTBEAT_CACHE_MS = 60_000;

function extractCheckUuid(pingUrl: string): string | null {
	const match = pingUrl.match(/([0-9a-f]{8}-[0-9a-f-]{27})\/?$/i);
	return match ? match[1]! : null;
}

async function getRemoteHeartbeatStatus(config: HidsConfig): Promise<unknown> {
	if (!config.heartbeat.enabled || !config.heartbeat.apiKey) {
		return { configured: false };
	}
	if (
		remoteHeartbeatCache &&
		Date.now() - remoteHeartbeatCache.fetchedAt < REMOTE_HEARTBEAT_CACHE_MS
	) {
		return remoteHeartbeatCache.data;
	}

	const uuid = extractCheckUuid(config.heartbeat.url);
	if (!uuid) return { configured: false };

	try {
		const res = await fetch(`https://healthchecks.io/api/v3/checks/${uuid}`, {
			headers: { "X-Api-Key": config.heartbeat.apiKey },
		});
		if (!res.ok) {
			const data = { configured: true, error: `HTTP ${res.status}` };
			remoteHeartbeatCache = { data, fetchedAt: Date.now() };
			return data;
		}
		const check = (await res.json()) as {
			status: string;
			last_ping: string | null;
			next_ping: string | null;
		};
		const data = {
			configured: true,
			status: check.status,
			last_ping: check.last_ping,
			next_ping: check.next_ping,
		};
		remoteHeartbeatCache = { data, fetchedAt: Date.now() };
		return data;
	} catch (err) {
		const data = { configured: true, error: (err as Error).message };
		remoteHeartbeatCache = { data, fetchedAt: Date.now() };
		return data;
	}
}

export function startDashboard(db: HistoryStore, config: HidsConfig) {
	const {
		username: dashboardUsername,
		hash: passwordHash,
		salt: passwordSalt,
	} = loadDashboardPassword(config.dashboardPasswordEnvPath);
	const sessionSecret = getOrCreateSessionSecret(db.dataDir);

	// A one-time, HMAC-signed action-confirm link (whitelist, kill/block/quarantine) is its own
	// independent security boundary — evidence-bound, single-use — and stays reachable without a
	// login session so it still works from a phone that was never logged into the dashboard in a
	// browser. /login itself obviously can't require being already logged in.
	function isPublicRoute(pathname: string): boolean {
		return (
			pathname === "/login" ||
			pathname === "/api/whitelist-confirm" ||
			pathname === "/api/respond-confirm"
		);
	}

	/** Everything that was the dashboard before login existed — unchanged, just extracted into
	 * its own function so fetch() below can gate it with one auth check up front instead of
	 * touching every individual route's return statement. */
	async function routeRequest(req: Request, url: URL): Promise<Response> {
		if (url.pathname === "/" || url.pathname === "/index.html") {
			return new Response(readFileSync(INDEX_HTML_PATH, "utf-8"), {
				// no-store: this page is actively iterated on and has no version/asset hash to
				// bust a stale cache with — always serve the current file, not a cached one.
				headers: {
					"content-type": "text/html",
					"cache-control": "no-store",
				},
			});
		}

		if (url.pathname === "/api/status") {
			return Response.json(getScanStatus(db));
		}

		if (url.pathname === "/api/liveness") {
			return Response.json(computeLiveness(getScanStatus(db)));
		}

		if (url.pathname === "/api/heartbeat-remote") {
			return getRemoteHeartbeatStatus(config).then((data) =>
				Response.json(data),
			);
		}

		if (url.pathname === "/api/alerts") {
			const since = url.searchParams.get("since") ?? undefined;
			const module = url.searchParams.get("module") ?? undefined;
			const limit = url.searchParams.get("limit");
			const suppressed = url.searchParams.get("suppressed");
			return Response.json(
				getAlerts(db, {
					since,
					module,
					limit: limit ? Number(limit) : undefined,
					suppressed: suppressed === null ? undefined : suppressed === "true",
				}),
			);
		}

		if (url.pathname === "/api/incidents") {
			const limit = url.searchParams.get("limit");
			const incidents = getIncidents(db, {
				limit: limit ? Number(limit) : undefined,
			});
			// Computed on the fly, never stored — same token the email link carries, just a
			// second way to reach the identical verified /api/respond-confirm endpoint (one-
			// time use, evidence-bound). This is strictly more disclosure than the email-only
			// design (the token is now readable by anyone who can load this already-
			// unauthenticated dashboard), which is exactly the tradeoff Nate chose when asking
			// for a dashboard button on top of the email link, not instead of it.
			const secret = getOrCreateLinkSecret(db.dataDir);
			const withTokens = incidents.map((inc) => {
				if (!inc.recommendedAction || inc.responseStatus !== "pending") {
					return inc;
				}
				const { action, target } = inc.recommendedAction;
				return {
					...inc,
					respondToken: signAlertToken(secret, `${inc.id}:${action}:${target}`),
				};
			});
			return Response.json(withTokens);
		}

		if (
			url.pathname.startsWith("/api/incidents/") &&
			url.pathname.endsWith("/review") &&
			req.method === "POST"
		) {
			const id = url.pathname.slice(
				"/api/incidents/".length,
				-"/review".length,
			);
			const body = (await req.json()) as { reviewed?: boolean };
			if (typeof body.reviewed !== "boolean") {
				return Response.json(
					{ error: "reviewed (boolean) is required" },
					{ status: 400 },
				);
			}
			const updated = updateIncident(db, id, { reviewed: body.reviewed });
			if (!updated) {
				return Response.json({ error: "incident not found" }, { status: 404 });
			}
			return Response.json(updated);
		}

		if (url.pathname === "/api/whitelist" && req.method === "GET") {
			return Response.json(getWhitelistRules(db));
		}

		if (url.pathname === "/api/whitelist" && req.method === "POST") {
			const body = (await req.json()) as {
				module?: string;
				field?: string;
				value?: string;
				note?: string;
			};
			if (!body.module || !body.field || !body.value) {
				return Response.json(
					{ error: "module, field, and value are required" },
					{ status: 400 },
				);
			}
			const rule = addWhitelistRule(db, {
				module: body.module,
				field: body.field,
				value: body.value,
				note: body.note,
			});
			return Response.json(rule, { status: 201 });
		}

		if (url.pathname.startsWith("/api/whitelist/") && req.method === "DELETE") {
			const id = url.pathname.slice("/api/whitelist/".length);
			removeWhitelistRule(db, id);
			return new Response(null, { status: 204 });
		}

		if (url.pathname === "/api/whitelist-confirm" && req.method === "GET") {
			const id = url.searchParams.get("id");
			const token = url.searchParams.get("token");
			if (!id || !token) return errorPage(400, "Missing id or token.");
			const secret = getOrCreateLinkSecret(db.dataDir);
			if (!verifyAlertToken(secret, id, token)) {
				return errorPage(403, "Invalid or expired link.");
			}
			const alert = getAlertById(db, id);
			if (!alert) return errorPage(404, "Alert not found.");
			return new Response(whitelistConfirmPage(alert, id, token), {
				headers: { "content-type": "text/html" },
			});
		}

		if (url.pathname === "/api/whitelist-confirm" && req.method === "POST") {
			const form = await req.formData();
			const id = form.get("id")?.toString();
			const token = form.get("token")?.toString();
			const field = form.get("field")?.toString();
			const value = form.get("value")?.toString();
			const note = form.get("note")?.toString() || undefined;
			if (!id || !token || !field || !value) {
				return errorPage(400, "Missing required fields.");
			}
			const secret = getOrCreateLinkSecret(db.dataDir);
			if (!verifyAlertToken(secret, id, token)) {
				return errorPage(403, "Invalid or expired link.");
			}
			const alert = getAlertById(db, id);
			if (!alert) return errorPage(404, "Alert not found.");
			const rule = addWhitelistRule(db, {
				module: alert.module,
				field,
				value,
				note,
			});
			return new Response(whitelistSuccessPage(rule), {
				headers: { "content-type": "text/html" },
			});
		}

		if (url.pathname === "/api/respond-confirm" && req.method === "GET") {
			const id = url.searchParams.get("id");
			const token = url.searchParams.get("token");
			if (!id || !token) return errorPage(400, "Missing id or token.");
			const incident = getIncidentById(db, id);
			const action = incident?.recommendedAction;
			if (!incident || !action) return errorPage(404, "Incident not found.");
			if (incident.responseStatus !== "pending") {
				return errorPage(
					403,
					"This link has already been used or is no longer current.",
				);
			}
			const secret = getOrCreateLinkSecret(db.dataDir);
			if (
				!verifyAlertToken(
					secret,
					`${id}:${action.action}:${action.target}`,
					token,
				)
			) {
				return errorPage(403, "Invalid or expired link.");
			}
			return new Response(respondConfirmPage(incident, id, token), {
				headers: { "content-type": "text/html" },
			});
		}

		if (url.pathname === "/api/respond-confirm" && req.method === "POST") {
			const form = await req.formData();
			const id = form.get("id")?.toString();
			const token = form.get("token")?.toString();
			if (!id || !token) return errorPage(400, "Missing required fields.");
			const incident = getIncidentById(db, id);
			const action = incident?.recommendedAction;
			if (!incident || !action) return errorPage(404, "Incident not found.");
			if (incident.responseStatus !== "pending") {
				return errorPage(
					403,
					"This link has already been used or is no longer current.",
				);
			}
			const secret = getOrCreateLinkSecret(db.dataDir);
			if (
				!verifyAlertToken(
					secret,
					`${id}:${action.action}:${action.target}`,
					token,
				)
			) {
				return errorPage(403, "Invalid or expired link.");
			}

			updateIncident(db, id, { responseStatus: "confirmed" });
			const result = await executeRecommendedAction(action);
			if (result.ok) {
				updateIncident(db, id, {
					responseStatus: "executed",
					respondedAt: new Date().toISOString(),
				});
				return new Response(
					respondResultPage(
						action.action === "kill_process"
							? `Killed process ${action.target}.`
							: action.action === "kill_by_exe_path"
								? `Killed every process running ${action.target}.`
								: action.action === "quarantine_file"
									? `Quarantined ${action.target}.`
									: `Blocked ${action.target} at the firewall.`,
						true,
					),
					{ headers: { "content-type": "text/html" } },
				);
			}
			updateIncident(db, id, {
				responseStatus: "failed",
				responseError: result.error,
				respondedAt: new Date().toISOString(),
			});
			return new Response(respondResultPage(result.error, false), {
				headers: { "content-type": "text/html" },
			});
		}

		return new Response("Not found", { status: 404 });
	}

	const server = Bun.serve({
		hostname: config.web.host,
		port: config.web.port,
		async fetch(req) {
			const url = new URL(req.url);

			if (url.pathname === "/login" && req.method === "GET") {
				return new Response(loginPage(url.searchParams.get("error") === "1"), {
					headers: { "content-type": "text/html" },
				});
			}

			if (url.pathname === "/login" && req.method === "POST") {
				const form = await req.formData();
				const username = form.get("username")?.toString() ?? "";
				const password = form.get("password")?.toString() ?? "";
				if (
					!verifyUsername(username, dashboardUsername) ||
					!verifyPassword(password, passwordHash, passwordSalt)
				) {
					return new Response(null, {
						status: 303,
						headers: { location: "/login?error=1" },
					});
				}
				return new Response(null, {
					status: 303,
					headers: {
						location: "/",
						"set-cookie": sessionCookieHeader(sessionSecret),
					},
				});
			}

			if (url.pathname === "/logout" && req.method === "POST") {
				return new Response(null, {
					status: 303,
					headers: {
						location: "/login",
						"set-cookie": clearSessionCookieHeader(),
					},
				});
			}

			const publicRoute = isPublicRoute(url.pathname);
			if (!publicRoute && !isAuthenticated(req, sessionSecret)) {
				if (url.pathname.startsWith("/api/")) {
					return Response.json({ error: "not authenticated" }, { status: 401 });
				}
				return new Response(null, {
					status: 303,
					headers: { location: "/login" },
				});
			}

			const response = await routeRequest(req, url);
			// Sliding 30-day session: every authenticated request renews the cookie, so the
			// browser stays logged in as long as the dashboard keeps getting checked at least
			// once a month, per Nate's choice (2026-12-28) — not a fixed, uninterrupted window.
			if (!publicRoute) {
				response.headers.set("set-cookie", sessionCookieHeader(sessionSecret));
			}
			return response;
		},
	});

	// Dashboard auth, added 2026-12-28: a single shared password (see `hids
	// set-dashboard-password`), a signed session cookie, 30-day sliding expiry. Still plain HTTP
	// — Nate confirmed the dashboard stays LAN-only with no plan to port-forward or expose it
	// remotely, so sending the password over unencrypted HTTP on the home network was an
	// accepted tradeoff, not an oversight. Revisit (add TLS) before ever exposing this beyond
	// the LAN. The whitelist/respond confirm links keep their own separate, already-signed
	// one-time-use boundary and deliberately stay reachable without a login session.
	console.log(
		`[web] dashboard listening on http://${config.web.host}:${config.web.port}`,
	);
	return server;
}
