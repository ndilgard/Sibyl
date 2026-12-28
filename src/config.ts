import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

export interface HidsConfig {
	dataDir: string;
	/** Secondary NAS location to fall back to when dataDir isn't reachable at startup (e.g. the
	 * primary OMV share's filesystem is down). This is an existing NAS-side mirror of dataDir, not
	 * a scratch directory — see daemon.ts's waitForDataDir() for the fallback order. Optional:
	 * leave unset to go straight from primary to the /tmp/hids-fallback last resort. */
	backupDataDir?: string;
	gmailEnvPath: string;
	web: { host: string; port: number };
	fim: {
		watchPaths: string[];
		reconcileIntervalMs: number;
		debounceMs: number;
		watchTrustedProcessBinaries: boolean;
	};
	process: {
		pollIntervalMs: number;
		suspiciousDirs: string[];
		/** Exact exe paths exempted from "deleted" findings — known-benign system/session
		 * binaries that a package update routinely replaces on disk while the old process keeps
		 * running. See checkSuspiciousExePath's doc comment for why this is safe. */
		deletedBinaryAllowlist: string[];
		/** A deleted-on-disk-binary finding is downgraded from `critical` instead of alerting
		 * instantly when the owning package was upgraded via apt within this many days — see
		 * applyConfigDefaults() for why 10 was chosen as the default. */
		packageUpgradeGraceDays: number;
	};
	auth: { reconnectBackoffMs: number };
	network: {
		pollIntervalMs: number;
		alertOnNewListener: boolean;
		alertOnOutbound: boolean;
		alertOnUdp: boolean;
		/** Exact exe paths exempted from "new destination" outbound alerts (Layer 2 in
		 * network.ts). A general-purpose browser is expected to contact a huge, constantly-changing
		 * set of destinations as a normal function of browsing the web — subnet-level grouping
		 * (toSubnetKey) already absorbs CDN edge-IP churn within a known provider, but it can't
		 * absorb genuinely new sites/services, which a browser encounters by design, all day long.
		 * That makes this specific alert zero-signal for browsers: 2026-12-20 audit found 85 of 89
		 * HIDS alerts in 24h were this exact rule firing on Firefox. Layer 1 (suspicious path /
		 * deleted binary) still applies to these exes regardless — this only suppresses Layer 2.
		 * Matched on the full resolved path (never a basename), same convention as
		 * deletedBinaryAllowlist. */
		outboundExemptExePaths: string[];
	};
	alert: { debounceMs: number; emailOnNewBinary: boolean };
	heartbeat: {
		enabled: boolean;
		url: string;
		intervalMs: number;
		/** Read-only API key for polling healthchecks.io's own view of this check (up/down/grace)
		 * onto the local dashboard. Optional — the ping itself (and its alerting) works without it;
		 * this only feeds the dashboard's remote-status card. */
		apiKey?: string;
	};
	agent: {
		enabled: boolean;
		model: string;
		intervalMs: number;
		apiKeyEnvPath: string;
	};
	signatureDb: {
		enabled: boolean;
		/** "recent" = trailing 48h window, wholesale-replaced each refresh (default — matches the
		 * atomic-cache storage convention with zero merge logic). "full" = abuse.ch's entire
		 * database (~100MB, 900k+ hashes) — full coverage, much bigger/slower to refresh. */
		feed: "recent" | "full";
		refreshIntervalMs: number;
		authKeyEnvPath: string;
	};
}

const CONFIG_PATH = join(import.meta.dir, "..", "config", "hids.config.json");
const EXAMPLE_CONFIG_PATH = join(
	import.meta.dir,
	"..",
	"config",
	"hids.config.json.example",
);

function expandHome(path: string): string {
	if (path.startsWith("~")) return join(homedir(), path.slice(1));
	return path;
}

/** Fills in fields that older config files on disk may not have. Split out from loadConfig() so
 * the defaulting rules can be unit-tested without touching disk. */
export function applyConfigDefaults(raw: HidsConfig): HidsConfig {
	raw.network.alertOnUdp ??= false; // default off — UDP "listeners" are mostly ephemeral app noise (WebRTC/QUIC/DNS)
	raw.network.outboundExemptExePaths ??= [
		// Browsers: contacting new destinations is their entire normal function, not a security
		// signal. See the field's doc comment in HidsConfig for the 2026-12-20 noise audit.
		"/usr/lib/firefox/firefox",
		"/opt/google/chrome/chrome",
	];
	raw.fim.watchTrustedProcessBinaries ??= true;
	raw.process.deletedBinaryAllowlist ??= [
		// GNOME session/input helpers — long-lived, never self-restart, so they ride out every
		// pacman update holding the old (deleted) binary until the next logout/login.
		"/usr/bin/gdm",
		"/usr/lib/gdm-session-worker",
		"/usr/lib/gdm-wayland-session",
		"/usr/lib/at-spi-bus-launcher",
		"/usr/lib/at-spi2-registryd",
		"/usr/bin/gjs-console",
		"/usr/bin/ibus-daemon",
		"/usr/lib/ibus/ibus-dconf",
		"/usr/lib/ibus/ibus-extension-gtk3",
		"/usr/lib/ibus/ibus-portal",
		"/usr/lib/ibus/ibus-engine-simple",
		"/usr/lib/ibus/ibus-x11",
		"/usr/bin/pipewire",
		"/usr/bin/easyeffects",
		"/usr/lib/firefox/crashhelper",
		"/usr/lib/glycin-loaders/2+/glycin-image-rs",
		"/usr/bin/cupsd",
		// GNOME Shell itself can't hot-swap while a session is running (no logout/login since the
		// 2026-12-02 package update), so the live process rides out the update from its deleted
		// inode exactly like the helpers above — confirmed benign via check_package_ownership in
		// incident-1796408989945-891694-2 (2026-12-04).
		"/usr/bin/gnome-shell",
		"/usr/lib/mutter-x11-frames",
	];
	// 10 days: comfortably covers "ran `apt upgrade` a few days ago, the still-running old process
	// finally got noticed/restarted this week" without so wide a window that it'd paper over an
	// upgrade from a month ago being used to explain away something unrelated.
	raw.process.packageUpgradeGraceDays ??= 10;
	raw.heartbeat ??= { enabled: false, url: "", intervalMs: 120000 };
	raw.agent ??= {
		enabled: false,
		model: "claude-sonnet-5",
		intervalMs: 300000,
		apiKeyEnvPath: "credentials/anthropic.env",
	};
	raw.signatureDb ??= {
		enabled: false,
		feed: "recent",
		refreshIntervalMs: 6 * 60 * 60 * 1000,
		authKeyEnvPath: "credentials/malwarebazaar.env",
	};
	return raw;
}

export function loadConfig(): HidsConfig {
	const path = existsSync(CONFIG_PATH) ? CONFIG_PATH : EXAMPLE_CONFIG_PATH;
	const raw = JSON.parse(readFileSync(path, "utf-8")) as HidsConfig;

	raw.dataDir = process.env.HIDS_DATA_DIR ?? raw.dataDir;
	raw.backupDataDir = process.env.HIDS_BACKUP_DATA_DIR ?? raw.backupDataDir;
	raw.gmailEnvPath = process.env.HIDS_GMAIL_ENV_PATH ?? raw.gmailEnvPath;
	raw.fim.watchPaths = raw.fim.watchPaths.map(expandHome);

	return applyConfigDefaults(raw);
}
