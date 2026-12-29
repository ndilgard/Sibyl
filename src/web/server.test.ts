import { describe, expect, mock, test } from "bun:test";
import { executeRecommendedAction } from "./server.ts";

/**
 * Covers executeRecommendedAction directly rather than through Bun.serve — this project has no
 * existing HTTP-level test harness for server.ts's dashboard (see hidsimprovements.md #4: "the
 * dashboard server... [is] still untested"), and building one just for this route would be new
 * test infrastructure, not a test of this feature. The execution logic — the actually
 * security-relevant part (what happens once a confirm link is clicked) — is fully covered here.
 *
 * Every call below passes a fake in place of the real `runPrivilegedScript` — never the default.
 * That default actually runs `sudo -n <script>`, and once Nate's real sudoers entries exist on
 * the machine running these tests, letting it run for real means `bun test` can actually kill a
 * process or change the firewall. This already happened once (2026-12-28): a test assuming
 * "sudoers not configured" stopped holding the moment the entries were added, and the suite
 * silently added a live iptables DROP rule for 203.0.113.5 as a side effect of a routine test
 * run. Never again — these tests must stay deterministic and side-effect-free regardless of
 * what's configured on whatever machine happens to run them.
 */
describe("executeRecommendedAction", () => {
	test("kills a real process it owns, no privileged script involved", async () => {
		const runScript = mock(() => {
			throw new Error("should not be called — the direct kill should succeed");
		});
		const child = Bun.spawn(["sleep", "30"]);
		const result = await executeRecommendedAction(
			{ action: "kill_process", target: String(child.pid), rationale: "test" },
			runScript,
		);
		expect(result.ok).toBe(true);
		await child.exited;
		expect(child.killed).toBe(true);
		expect(runScript).not.toHaveBeenCalled();
	});

	test("fails cleanly when the pid is no longer running", async () => {
		const runScript = mock(() => {
			throw new Error("should not be called");
		});
		const child = Bun.spawn(["true"]);
		await child.exited;
		const result = await executeRecommendedAction(
			{ action: "kill_process", target: String(child.pid), rationale: "test" },
			runScript,
		);
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.error).toContain("no longer running");
		expect(runScript).not.toHaveBeenCalled();
	});

	test("rejects a non-numeric target rather than trusting stored data blindly", async () => {
		const runScript = mock(() => {
			throw new Error("should not be called");
		});
		const result = await executeRecommendedAction(
			{ action: "kill_process", target: "1234; rm -rf /", rationale: "test" },
			runScript,
		);
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.error).toContain("not a valid pid");
		expect(runScript).not.toHaveBeenCalled();
	});

	test("falls back to the privileged script on EPERM, with its exact argument (pid 1)", async () => {
		// pid 1 (init) is owned by root — this process (running as a regular user) reliably
		// gets EPERM from the kernel on the direct process.kill() attempt. Confirms the fallback
		// fires and is called with the right script/arg, via a fake rather than a real sudo call.
		const runScript = mock(
			(scriptName: string, arg: string): { ok: false; error: string } => ({
				ok: false,
				error: `fake: ${scriptName} ${arg}`,
			}),
		);
		const result = await executeRecommendedAction(
			{ action: "kill_process", target: "1", rationale: "test" },
			runScript,
		);
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.error).toBe("fake: hids-kill-pid.sh 1");
		expect(runScript).toHaveBeenCalledTimes(1);
	});

	test("rejects a non-ip target for block_ip, defense in depth", async () => {
		const runScript = mock(() => {
			throw new Error("should not be called");
		});
		const result = await executeRecommendedAction(
			{ action: "block_ip", target: "not-an-ip; rm -rf /", rationale: "test" },
			runScript,
		);
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.error).toContain("not a valid ip");
		expect(runScript).not.toHaveBeenCalled();
	});

	test("routes a valid block_ip target to the privileged script with its exact argument", async () => {
		const runScript = mock(
			(scriptName: string, arg: string): { ok: false; error: string } => ({
				ok: false,
				error: `fake: ${scriptName} ${arg}`,
			}),
		);
		const result = await executeRecommendedAction(
			{ action: "block_ip", target: "203.0.113.5", rationale: "test" },
			runScript,
		);
		expect(result.ok).toBe(false);
		if (!result.ok)
			expect(result.error).toBe("fake: hids-block-ip.sh 203.0.113.5");
		expect(runScript).toHaveBeenCalledTimes(1);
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
