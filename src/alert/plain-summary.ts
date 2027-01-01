import type { Alert } from "../state/history-db.ts";

/** One `Label: text` line at the top of an alert email. Text is untrusted — escape it for HTML. */
export interface PlainLine {
	label: string;
	text: string;
}

const NEEDS_A_LOOK = "Needs a look";
const PROBABLY_HARMLESS = "Probably harmless";
const MAX_FACT_LINES = 12;

/** The recorded facts about an alert: what ran, what started it, who it contacted. Taken straight
 * from `detail`, never from AI output, so they're there even when the AI review failed. */
export function plainFacts(detail: unknown): PlainLine[] {
	if (typeof detail !== "object" || detail === null) return [];
	const { launch, peerAddress } = detail as Record<string, unknown>;
	const lines: PlainLine[] = [];
	if (typeof launch === "object" && launch !== null) {
		const { command, startedBy, service } = launch as Record<string, unknown>;
		if (typeof command === "string") {
			lines.push({ label: "What ran", text: command });
		}
		if (Array.isArray(startedBy) && startedBy.length > 0) {
			lines.push({ label: "Started by", text: startedBy.join(" ← ") });
		}
		if (typeof service === "string") {
			lines.push({ label: "Ran under", text: service });
		}
	}
	if (typeof peerAddress === "string") {
		lines.push({ label: "Contacted", text: peerAddress });
	}
	return lines;
}

/** Top-of-email lines for a single alert. Everything that reaches this email is either critical or
 * judged alarming, so it always needs a look. */
export function plainAlertLines(
	finding: { summary: string; detail: unknown },
	ai: { summary?: string; nextStep?: string } = {},
): PlainLine[] {
	return [
		{ label: NEEDS_A_LOOK, text: ai.summary || finding.summary },
		...plainFacts(finding.detail),
		...(ai.nextStep ? [{ label: "What to do", text: ai.nextStep }] : []),
	];
}

export interface ParsedReport {
	/** Null when the report didn't state one — shown as needing a look, never as harmless. */
	verdict: "alarming" | "benign" | null;
	summary: string;
	/** The technical sections, without the verdict and summary shown above them. */
	body: string;
}

export function parseReport(report: string): ParsedReport {
	const start = report.indexOf("TIMELINE");
	const head = start === -1 ? "" : report.slice(0, start);
	const verdict = head.match(/^VERDICT:\s*(alarming|benign)\s*$/im)?.[1];
	const summary = head.match(/^SUMMARY\s*\n([\s\S]*)$/m)?.[1]?.trim() ?? "";
	return {
		verdict: (verdict?.toLowerCase() as ParsedReport["verdict"]) ?? null,
		summary,
		body: start === -1 ? report : report.slice(start),
	};
}

/** The one-line answer for a group of related alerts. Critical and login findings always need a
 * look: an AI verdict built from attacker-influenced text can't talk them down. */
export function reportLabel(
	verdict: ParsedReport["verdict"],
	alerts: Alert[],
): string {
	const alwaysLook = alerts.some(
		(a) => a.severity === "critical" || a.module === "auth",
	);
	return verdict === "benign" && !alwaysLook ? PROBABLY_HARMLESS : NEEDS_A_LOOK;
}

/** Facts for a group of alerts, with repeats removed (one process often causes several). */
export function plainReportFacts(alerts: Alert[]): PlainLine[] {
	const seen = new Set<string>();
	return alerts
		.flatMap((a) => plainFacts(a.detail))
		.filter(({ label, text }) => {
			const key = `${label}:${text}`;
			if (seen.has(key)) return false;
			seen.add(key);
			return true;
		})
		.slice(0, MAX_FACT_LINES);
}
