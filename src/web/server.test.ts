import { describe, expect, mock, test } from "bun:test";
import {
	existsSync,
	mkdtempSync,
	readdirSync,
	realpathSync,
	rmSync,
	statSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
	DashboardPasswordNotConfigured,
	executeRecommendedAction,
	loadDashboardPassword,
} from "./server.ts";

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

	test("rejects a non-absolute target for quarantine_file, defense in depth", async () => {
		const runScript = mock(() => {
			throw new Error("should not be called");
		});
		const result = await executeRecommendedAction(
			{ action: "quarantine_file", target: "relative/path", rationale: "test" },
			runScript,
		);
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.error).toContain("not an absolute path");
		expect(runScript).not.toHaveBeenCalled();
	});

	test("routes a valid quarantine_file target to the privileged script with its exact argument", async () => {
		const runScript = mock(
			(scriptName: string, arg: string): { ok: false; error: string } => ({
				ok: false,
				error: `fake: ${scriptName} ${arg}`,
			}),
		);
		const result = await executeRecommendedAction(
			{
				action: "quarantine_file",
				target: "/usr/bin/tampered",
				rationale: "test",
			},
			runScript,
		);
		expect(result.ok).toBe(false);
		if (!result.ok)
			expect(result.error).toBe(
				"fake: hids-quarantine-file.sh /usr/bin/tampered",
			);
		expect(runScript).toHaveBeenCalledTimes(1);
	});

	test("rejects a non-absolute target for kill_by_exe_path, defense in depth", async () => {
		const runScript = mock(() => {
			throw new Error("should not be called");
		});
		const result = await executeRecommendedAction(
			{
				action: "kill_by_exe_path",
				target: "relative/path",
				rationale: "test",
			},
			runScript,
		);
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.error).toContain("not an absolute path");
		expect(runScript).not.toHaveBeenCalled();
	});

	test("routes a valid kill_by_exe_path target to the privileged script with its exact argument", async () => {
		const runScript = mock(
			(scriptName: string, arg: string): { ok: false; error: string } => ({
				ok: false,
				error: `fake: ${scriptName} ${arg}`,
			}),
		);
		const result = await executeRecommendedAction(
			{ action: "kill_by_exe_path", target: "/tmp/malware", rationale: "test" },
			runScript,
		);
		expect(result.ok).toBe(false);
		if (!result.ok)
			expect(result.error).toBe("fake: hids-kill-by-path.sh /tmp/malware");
		expect(runScript).toHaveBeenCalledTimes(1);
	});
});

/** hids-quarantine-file.sh's own input validation and real chmod+move logic, run directly (no
 * sudo) via HIDS_QUARANTINE_DIR pointed at a throwaway temp dir — never the real production
 * location, and no root needed since the test creates files it owns. */
describe("hids-quarantine-file.sh", () => {
	const scriptPath = `${import.meta.dir}/../../hids-quarantine-file.sh`;

	function run(arg: string, quarantineDir: string) {
		const result = Bun.spawnSync(["bash", scriptPath, arg], {
			env: { ...process.env, HIDS_QUARANTINE_DIR: quarantineDir },
		});
		return {
			exitCode: result.exitCode,
			stdout: new TextDecoder().decode(result.stdout).trim(),
			stderr: new TextDecoder().decode(result.stderr).trim(),
		};
	}

	test("rejects a non-absolute argument", () => {
		const qdir = mkdtempSync(join(tmpdir(), "hids-quarantine-test-"));
		const { exitCode, stderr } = run("relative/path", qdir);
		expect(exitCode).not.toBe(0);
		expect(stderr).toContain("not an absolute path");
		rmSync(qdir, { recursive: true, force: true });
	});

	test("rejects a path that doesn't exist", () => {
		const qdir = mkdtempSync(join(tmpdir(), "hids-quarantine-test-"));
		const { exitCode, stderr } = run(`${qdir}/does-not-exist`, qdir);
		expect(exitCode).not.toBe(0);
		expect(stderr).toContain("not a regular file");
		rmSync(qdir, { recursive: true, force: true });
	});

	test("refuses a refuse-listed path even if it happens to exist", () => {
		const qdir = mkdtempSync(join(tmpdir(), "hids-quarantine-test-"));
		const { exitCode, stderr } = run("/usr/bin/bash", qdir);
		expect(exitCode).not.toBe(0);
		expect(stderr).toContain("refusing to quarantine");
		rmSync(qdir, { recursive: true, force: true });
	});

	test("chmod 000s and moves a real file out of place", () => {
		const srcDir = mkdtempSync(join(tmpdir(), "hids-quarantine-src-"));
		const qdir = mkdtempSync(join(tmpdir(), "hids-quarantine-test-"));
		const target = join(srcDir, "suspicious-binary");
		writeFileSync(target, "fake binary content");

		const { exitCode, stdout } = run(target, qdir);
		expect(exitCode).toBe(0);
		expect(stdout).toContain("Quarantined");
		expect(existsSync(target)).toBe(false);

		const moved = readdirSync(qdir);
		expect(moved.length).toBe(1);
		const movedPath = join(qdir, moved[0]!);
		expect((statSync(movedPath).mode & 0o777).toString(8)).toBe("0");

		rmSync(srcDir, { recursive: true, force: true });
		rmSync(qdir, { recursive: true, force: true });
	});
});

/** hids-kill-by-path.sh's own input validation and real /proc scan+kill logic, run directly (no
 * sudo) — works without root because it only needs to see/kill nate's own processes here, which
 * is exactly what the test spawns. */
describe("hids-kill-by-path.sh", () => {
	const scriptPath = `${import.meta.dir}/../../hids-kill-by-path.sh`;

	function run(arg: string) {
		const result = Bun.spawnSync(["bash", scriptPath, arg]);
		return {
			exitCode: result.exitCode,
			stdout: new TextDecoder().decode(result.stdout).trim(),
			stderr: new TextDecoder().decode(result.stderr).trim(),
		};
	}

	test("rejects a non-absolute argument", () => {
		const { exitCode, stderr } = run("relative/path");
		expect(exitCode).not.toBe(0);
		expect(stderr).toContain("not an absolute path");
	});

	test("refuses a refuse-listed path", () => {
		const { exitCode, stderr } = run("/usr/bin/bash");
		expect(exitCode).not.toBe(0);
		expect(stderr).toContain("refusing to mass-kill");
	});

	test("reports cleanly when nothing resolves to the given path", () => {
		const { exitCode, stderr } = run(
			"/tmp/definitely-not-a-real-binary-anywhere",
		);
		expect(exitCode).not.toBe(0);
		expect(stderr).toContain("no running process currently resolves to");
	});

	test("kills a real process it finds by exe path", async () => {
		const child = Bun.spawn(["sleep", "30"]);
		// Let the kernel finish setting up /proc/<pid>/exe before the script scans for it.
		await new Promise((r) => setTimeout(r, 50));
		const exePath = realpathSync(`/proc/${child.pid}/exe`);

		const { exitCode, stdout } = run(exePath);
		expect(exitCode).toBe(0);
		expect(stdout).toContain("Killed 1 process(es)");

		await child.exited;
		expect(child.killed).toBe(true);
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

describe("loadDashboardPassword", () => {
	test("throws DashboardPasswordNotConfigured when the file doesn't exist", () => {
		const path = `${tmpdir()}/hids-dashboard-env-does-not-exist-${Date.now()}`;
		expect(() => loadDashboardPassword(path)).toThrow(
			DashboardPasswordNotConfigured,
		);
	});

	test("throws when the file exists but is missing the username/hash/salt keys", () => {
		const dir = mkdtempSync(join(tmpdir(), "hids-dashboard-env-"));
		const path = join(dir, "dashboard.env");
		writeFileSync(path, "SOME_OTHER_KEY=value\n");
		expect(() => loadDashboardPassword(path)).toThrow(
			DashboardPasswordNotConfigured,
		);
		rmSync(dir, { recursive: true, force: true });
	});

	test("throws when username is present but hash/salt are missing", () => {
		const dir = mkdtempSync(join(tmpdir(), "hids-dashboard-env-"));
		const path = join(dir, "dashboard.env");
		writeFileSync(path, "DASHBOARD_USERNAME=nate\n");
		expect(() => loadDashboardPassword(path)).toThrow(
			DashboardPasswordNotConfigured,
		);
		rmSync(dir, { recursive: true, force: true });
	});

	test("reads a well-formed username/hash/salt triple", () => {
		const dir = mkdtempSync(join(tmpdir(), "hids-dashboard-env-"));
		const path = join(dir, "dashboard.env");
		writeFileSync(
			path,
			"DASHBOARD_USERNAME=nate\nDASHBOARD_PASSWORD_HASH=abc123\nDASHBOARD_PASSWORD_SALT=def456\n",
		);
		expect(loadDashboardPassword(path)).toEqual({
			username: "nate",
			hash: "abc123",
			salt: "def456",
		});
		rmSync(dir, { recursive: true, force: true });
	});
});
