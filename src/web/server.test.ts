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

	test("falls back to the privileged script on EPERM, which surfaces the sudoers gap plainly (pid 1)", async () => {
		// pid 1 (init) is owned by root — this process (running as a regular user in CI/dev)
		// gets EPERM from the kernel on the direct process.kill() attempt, falling back to
		// hids-kill-pid.sh via sudo -n. Without that sudoers entry configured (the expected
		// state until Nate adds it), sudo itself refuses non-interactively — exercising exactly
		// the real current-world path, not a mock of it.
		const result = await executeRecommendedAction({
			action: "kill_process",
			target: "1",
			rationale: "test",
		});
		expect(result.ok).toBe(false);
		if (!result.ok) {
			expect(result.error).toMatch(
				/sudoers entry|password|refusing to kill pid 1/i,
			);
		}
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

/** hids-kill-pid.sh's own input validation, run directly (no sudo) — this sandbox has no
 * sudoers entry configured, so executeRecommendedAction's tests above can't reach past sudo's
 * own refusal to exercise what's inside the script. Mirrors the equivalent coverage
 * hids-block-ip.sh already gets informally via its header-comment smoke test, made a real test
 * here since the script now has more than one guard clause worth pinning down. */
describe("hids-kill-pid.sh", () => {
	const scriptPath = `${import.meta.dir}/../../hids-kill-pid.sh`;

	function run(arg: string) {
		const result = Bun.spawnSync(["bash", scriptPath, arg]);
		return {
			exitCode: result.exitCode,
			stderr: new TextDecoder().decode(result.stderr).trim(),
		};
	}

	test("refuses pid 1 outright", () => {
		const { exitCode, stderr } = run("1");
		expect(exitCode).not.toBe(0);
		expect(stderr).toContain("refusing to kill pid 1");
	});

	test("rejects a non-numeric argument", () => {
		const { exitCode, stderr } = run("1234; rm -rf /");
		expect(exitCode).not.toBe(0);
		expect(stderr).toContain("not a valid pid");
	});

	test("rejects a pid that isn't running", () => {
		const { exitCode, stderr } = run("999999");
		expect(exitCode).not.toBe(0);
		expect(stderr).toContain("is not running");
	});
});
