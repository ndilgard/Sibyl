import { describe, expect, test } from "bun:test";
import { executeRecommendedAction } from "./server.ts";

/**
 * Covers executeRecommendedAction directly rather than through Bun.serve — this project has no
 * existing HTTP-level test harness for server.ts's dashboard (see hidsimprovements.md #4: "the
 * dashboard server... [is] still untested"), and building one just for this route would be new
 * test infrastructure, not a test of this feature. The execution logic — the actually
 * security-relevant part (what happens once a confirm link is clicked) — is fully covered here.
 */
describe("executeRecommendedAction", () => {
	test("kills a real process it owns", async () => {
		const child = Bun.spawn(["sleep", "30"]);
		const result = await executeRecommendedAction({
			action: "kill_process",
			target: String(child.pid),
			rationale: "test",
		});
		expect(result.ok).toBe(true);
		await child.exited;
		expect(child.killed).toBe(true);
	});

	test("fails cleanly when the pid is no longer running", async () => {
		const child = Bun.spawn(["true"]);
		await child.exited;
		const result = await executeRecommendedAction({
			action: "kill_process",
			target: String(child.pid),
			rationale: "test",
		});
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.error).toContain("no longer running");
	});

	test("rejects a non-numeric target rather than trusting stored data blindly", async () => {
		const result = await executeRecommendedAction({
			action: "kill_process",
			target: "1234; rm -rf /",
			rationale: "test",
		});
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.error).toContain("not a valid pid");
	});

	test("surfaces EPERM plainly when the pid isn't owned by this process (pid 1)", async () => {
		const result = await executeRecommendedAction({
			action: "kill_process",
			target: "1",
			rationale: "test",
		});
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.error).toContain("permission denied");
	});

	test("rejects a non-ip target for block_ip, defense in depth", async () => {
		const result = await executeRecommendedAction({
			action: "block_ip",
			target: "not-an-ip; rm -rf /",
			rationale: "test",
		});
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.error).toContain("not a valid ip");
	});

	test("surfaces the sudoers-not-configured case plainly for block_ip", async () => {
		const result = await executeRecommendedAction({
			action: "block_ip",
			target: "203.0.113.5",
			rationale: "test",
		});
		expect(result.ok).toBe(false);
		if (!result.ok) {
			expect(result.error).toMatch(/sudoers entry|password/i);
		}
	});
});
