import {
	createHmac,
	randomBytes,
	scryptSync,
	timingSafeEqual,
} from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";

/**
 * Dashboard login — a single shared password (this is a single-user home dashboard, not a
 * multi-account system), a signed session cookie, and nothing else. Deliberately separate from
 * link-auth.ts: that module signs one-time, evidence-bound action-confirm links (whitelist,
 * kill/block/quarantine), which stay reachable without a login session by design, so a confirm
 * link still works from a phone that was never logged into the dashboard. This module gates
 * everything else.
 */

const SESSION_COOKIE_NAME = "hids_session";
export const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000;

function sessionSecretPath(dataDir: string): string {
	return `${dataDir}/session-secret`;
}

export function getOrCreateSessionSecret(dataDir: string): string {
	const path = sessionSecretPath(dataDir);
	if (existsSync(path)) return readFileSync(path, "utf-8").trim();
	const secret = randomBytes(32).toString("hex");
	writeFileSync(path, secret);
	return secret;
}

/** Stateless session token: the expiry timestamp plus an HMAC over it, so no server-side session
 * store is needed — verifying is just re-computing the HMAC and checking it hasn't passed. */
export function createSessionToken(secret: string): string {
	const expiresAt = Date.now() + SESSION_TTL_MS;
	const sig = createHmac("sha256", secret)
		.update(String(expiresAt))
		.digest("hex");
	return `${expiresAt}.${sig}`;
}

export function verifySessionToken(secret: string, token: string): boolean {
	const dot = token.indexOf(".");
	if (dot === -1) return false;
	const expiresAtRaw = token.slice(0, dot);
	const sig = token.slice(dot + 1);
	const expiresAt = Number(expiresAtRaw);
	if (!Number.isFinite(expiresAt) || expiresAt < Date.now()) return false;

	const expectedSig = createHmac("sha256", secret)
		.update(expiresAtRaw)
		.digest("hex");
	const expectedBuf = Buffer.from(expectedSig, "hex");
	const sigBuf = Buffer.from(sig, "hex");
	if (expectedBuf.length !== sigBuf.length) return false;
	return timingSafeEqual(expectedBuf, sigBuf);
}

export function sessionCookieHeader(secret: string): string {
	const token = createSessionToken(secret);
	const maxAgeSeconds = Math.floor(SESSION_TTL_MS / 1000);
	return `${SESSION_COOKIE_NAME}=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${maxAgeSeconds}`;
}

export function clearSessionCookieHeader(): string {
	return `${SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0`;
}

export function parseCookies(header: string | null): Record<string, string> {
	const out: Record<string, string> = {};
	if (!header) return out;
	for (const part of header.split(";")) {
		const eq = part.indexOf("=");
		if (eq === -1) continue;
		const key = part.slice(0, eq).trim();
		const value = part.slice(eq + 1).trim();
		if (key) out[key] = value;
	}
	return out;
}

/** True if the request carries a currently-valid session cookie. Does not renew it — callers
 * that want a sliding window re-issue the cookie header on their own response. */
export function isAuthenticated(req: Request, secret: string): boolean {
	const cookies = parseCookies(req.headers.get("cookie"));
	const token = cookies[SESSION_COOKIE_NAME];
	if (!token) return false;
	return verifySessionToken(secret, token);
}

const SCRYPT_KEY_LENGTH = 64;

/** Deliberately not using bcrypt/argon2 — scrypt is in node:crypto already, no new dependency,
 * and this is one password checked at most a handful of times a day; cost tuning for a
 * high-throughput auth service doesn't apply here. */
export function hashPassword(password: string): { hash: string; salt: string } {
	const salt = randomBytes(16).toString("hex");
	const hash = scryptSync(password, salt, SCRYPT_KEY_LENGTH).toString("hex");
	return { hash, salt };
}

export function verifyPassword(
	password: string,
	hash: string,
	salt: string,
): boolean {
	const candidate = scryptSync(password, salt, SCRYPT_KEY_LENGTH);
	const expected = Buffer.from(hash, "hex");
	if (candidate.length !== expected.length) return false;
	return timingSafeEqual(candidate, expected);
}

/** Not a secret the way the password is, but compared the same constant-time way anyway — no
 * reason to let a wrong-length guess return faster than a right-length one, for free. */
export function verifyUsername(candidate: string, expected: string): boolean {
	const candidateBuf = Buffer.from(candidate);
	const expectedBuf = Buffer.from(expected);
	if (candidateBuf.length !== expectedBuf.length) return false;
	return timingSafeEqual(candidateBuf, expectedBuf);
}
