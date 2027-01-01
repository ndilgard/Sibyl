# HIDS Improvement Backlog

Ideas for what to build next, roughly in the order they were proposed. Not commitments — pull
from this list when there's appetite for the next round of work.

## 1. Self-protection (heartbeat / dead-man's-switch) — DONE

Closes the "who watches the watcher" gap. Right now, if the daemon crashed, got killed, or an
attacker with root disabled it outright, nothing would notice — every existing module only
detects *other* things going wrong on the host, not HIDS itself going quiet. The fix has to live
outside the host, since anything running only on this machine can be silenced the same way the
daemon itself can.

## 2. Real-time detection via eBPF

Process and network activity are currently caught by polling (10s / 30s intervals). Something
fast-lived — a process that starts, does something, and exits between two polls — could slip
through entirely. eBPF hooks on `exec`/`connect` syscalls would catch activity the instant it
happens instead of sampling for it. Heavier build: new toolchain, likely a small Rust or C
component alongside the existing TypeScript/Bun modules.

## 3. Daily health digest

A quiet, scheduled email confirming all four modules (FIM, process, auth, network) are alive and
scanning. Today, HIDS is silent by design unless something triggers an alert — which means a
silent failure in one module could go unnoticed for a long time with no signal either way.

## 4. Automated test suite — DONE

93 `bun:test` tests across 9 files (`4d5aeb9`), prioritized by regression history and real
security decisions: `network.ts` parsing (incl. a regression test reproducing the exact
`841710e` UDP column mis-indexing bug — verified it fails against the pre-fix code),
`auth.ts` classification/parsing, `whitelist-store.ts`'s alert-suppression predicate,
`link-auth.ts`/`suspicious-process.ts`, `history-db.ts`/`json-store.ts` round-trips via
temp dirs, `config.ts` defaulting, and an integration-style `fim.ts` test. Scoped to
parsing/detection logic only — live `fs.watch`, `journalctl -f`, `ss`/`systemctl`
shell-outs, email sending, the dashboard server, and heartbeat's `fetch()` are still
untested.

## 5. Dashboard alert search/filtering — DONE

Module/severity/text filters over Recent Alerts and Suppressed Events, re-rendered client-side
from already-fetched data (`86ac173`). Bulk select + whitelist/unwhitelist actions and the
Suppressed Events audit view (`2236d28`, `1abf59e`) came out of this same round of dashboard work.

## 6. Cross-module correlation + investigation report generator — DONE

Right now each module fires alerts independently and the triage agent reasons about them one at
a time. A related set of signals across modules — a FIM change followed seconds later by a new
network connection, say — has no mechanism to be recognized as one incident. This item is really
two things that turn out to be the same feature: build the correlation logic (group related
alerts across modules by time/process/file proximity), then have the triage agent turn a
correlated group into a single structured investigation report (timeline, evidence per module,
one narrative) instead of separate per-alert emails. Matches a pattern seen repeatedly in
detection-engineering job postings (case documentation, timeline reconstruction, evidence
indexing) — also the single most direct way to make Sibyl demonstrate end-to-end investigative
reasoning, not just alert-and-forward.

Steps 1-5 (2026-11-12): `src/state/identifiers.ts`, `src/state/correlate.ts` (union-find
grouping so an incident can chain through more than one shared identifier), and
`src/state/incident-store.ts` (append-only JSONL, mirrors `triage-store.ts`) all built and
tested, plus `src/agent/triage.ts` got `runIncidentReportConversation()` — turns a correlated
`Incident` + its alerts into a three-section (timeline/evidence/narrative) report using the same
tools and fail-safe contract as per-alert triage.

Steps 6-7 (`f732cc2`, 2026-11-15): `correlateAndReport()` wired into `createTriageModule`'s
`scanNow()` cycle — runs after the per-alert pass, skips alerts already folded into a recorded
incident, generates the report, builds and sends the Investigation Report email via
`buildIncidentReportEmail()`, marks the incident `emailed`. Fail-safe on report-generation
failure: records `status: "unreviewed"` with the error as the report text rather than dropping
the incident. Refined since with same-module flood grouping (`cea1608`) and readable alert
formatting (`81370f2`). The reviewed-checkbox + bulk-select dashboard work on
`incident-reviewed-checkbox` (2026-12-28) is the UI layer on top of this.

## 7. Human-confirmed response recommendations — DONE

HIDS is deliberately detection-only — autonomous containment (killing a process, isolating the
host) was already considered and rejected as high-risk, and would undercut the design's own
prompt-injection mitigation (fail-safe-to-"unreviewed", never act unilaterally on LLM output).
A safer middle ground: the triage agent drafts a specific recommended response ("kill PID 1234",
"block 1.2.3.4 at the firewall") alongside its analysis, and a human confirms it via the same
signed-link click-to-confirm pattern already used for whitelist-confirm. Gets the "automated
response" capability recruiters look for without ever letting the LLM take action on its own.

**Built 2026-12-28** (`incident-reviewed-checkbox` branch). The report-generation prompt now
asks for a trailing `RESPONSE: {...}` line; `extractRecommendedAction()` in triage.ts parses it
and enforces the real security boundary — a kill_process/block_ip target is only trusted if it
actually appears in the incident's own alert evidence (`collectIncidentTargets()`), never from
the model's say-so alone. Stored on `IncidentRecord` (`recommendedAction`/`responseStatus`/
`responseError`/`respondedAt`), surfaced in the report email via a signed one-time confirm link
(`buildRespondConfirmUrl()`, signed over `id:action:target` so a since-changed recommendation
can't be fired by a stale link), executed on confirm by `/api/respond-confirm` in server.ts
(mirrors whitelist-confirm's GET/POST shape exactly) via `executeRecommendedAction()`. Dashboard
shows the recommendation + outcome, now with its own confirm button alongside the email link
(2026-12-28 — Nate's explicit call to add the button on top of, not instead of, the email; GET
`/api/incidents` computes a respondToken on the fly for pending recommendations so the dashboard
can hit the identical `/api/respond-confirm` endpoint, same one-time/evidence-bound guarantees,
just a second way to reach it).

Privilege model, settled 2026-12-28: `hids.service` is meant to run unprivileged (`nate`) by
design — the daemon parses attacker-influenced data and runs an LLM with tool access, so it
stays as narrow as possible rather than running as root. (**Correction, same day:** both unit
files were actually missing `User=nate` the whole time — with no override, a system-scope unit
runs as root by default, so the daemon had really been running as full root since it was first
deployed, not unprivileged as this section originally claimed. Found while restarting the
dashboard for #11's password; fixed by adding `User=nate` to `systemd/hids.service` and
`systemd/hids-dashboard.service`. Checked first that nothing silently breaks: the system journal
is readable by `nate` without a group change — confirmed with a live read showing `sudo`-source
entries — and `process.ts`'s `/proc/<pid>/exe` scan already has a deliberate `catch` for
`EACCES` on other users' processes (skip, don't crash), so losing visibility into root-owned
processes is the originally-intended trade-off, not a new gap.)

**Third correction, same day:** `User=nate` on a system-scope unit (`/etc/systemd/system/`)
fixed the root problem but left two other things broken: README.md's install section had always
documented these as user-scope (`~/.config/systemd/user`, `systemctl --user enable --now`), and
`hids start`/`stop`/`restart` in `cli.ts` had always shelled out to `systemctl --user` — both
predating this incident, neither ever matching deployed reality (system-scope, `sudo cp` to
`/etc/systemd/system/`). Resolved by actually moving both units to true user-scope
(`~/.config/systemd/user/`, no `User=` line — invalid/ignored there since a user-manager unit
already runs as the session owner by construction), rewriting `systemd/deploy.sh` to install
there with plain `cp`/`systemctl --user` (no `sudo` anywhere in normal operation). README needed
no changes — it already described this correctly. `cli.ts`'s `systemctl --user` calls were also
already correct; `hids restart` was only ever broken because the deployed units didn't match
what it assumed.

Each privileged action instead
gets its own single-purpose, input-revalidating wrapper script with a sudoers line scoped to
that exact path:
- `kill_process` tries a plain unprivileged `process.kill()` first (works outright against any
  process `nate` owns — covers a real class of cases: a compromised user-level cron job, a
  malicious npm postinstall script, a browser exploit payload). On `EPERM` it falls back to
  `hids-kill-pid.sh` (repo root) — re-validates the pid itself, refuses pid 1 outright regardless
  of what the caller claims matched the evidence, then `kill -9`.
- `block_ip` always needs root — `hids-block-ip.sh` (repo root) re-validates the IP itself, then
  runs `iptables`.

Both sudoers entries added by Nate 2026-12-28 and confirmed working (`sudo -n -l | grep -i
hids`, plus a harmless `sudo -n` smoke test against each script). Fully live.

## 8. Scheduled hunt mode — SCOPED

Every existing module (and the correlation/triage layer above) is reactive — it only reasons
about things that already tripped a detection. A hunt mode would run on a schedule (e.g. nightly)
and have the triage agent proactively query historical data/baselines for anomalies that never
crossed an alert threshold on their own — the "go looking" complement to "wait for something to
trip."

**Decided 2026-12-24:** LLM-judged (not statistical anomaly scoring — smaller lift, reuses
existing tooling/fail-safe contract), and **no new history/time-series store needed** — a spike
confirmed the agent can reason over existing data (`alerts.jsonl`, current baselines, whitelist
rules) as long as it's pruned before reaching the model, not raw-dumped (41,911-entry network
baseline + 21,648 alerts blew the token budget on the first attempt; a pruned second attempt
succeeded and found 6 real findings, ~$0.075/run). Full design, spike results, and build order in
`~/.claude/plans/hids-scheduled-hunt-mode.md` — read that back before starting, don't re-derive.

Not started yet.

## 9. Whitelist prefix matching — SCOPED

`whitelist-store.ts` only does exact-value matching, which breaks for any whitelisted identifier
that changes by design on every update — confirmed recurring case: the Claude Code self-update
daemon's `exePath` embeds its version number, so the existing rule (pinned to `2.1.241`) silently
stopped working and 5 different version bumps (`2.1.241/310/311/312/316`) each re-triggered the
same alert this session. Firefox and p11-kit hit a related but distinct issue (needing a *new*
rule after an update, not a *structurally broken* one) and don't need this fix.

**Scoped 2026-11-01, not started. Deprioritized 2026-12-31:** the Claude Code case has produced no
critical alerts since August (per-pid dedup fixed it), only warnings. A prefix rule would also
whitelist anything dropped into the user-writable `~/.local/share/claude/versions/`. The original
plan file (`~/.claude/plans/hids-whitelist-prefix-matching.md`) no longer exists; the decision it
recorded was prefix matching, not glob. Re-plan before starting.

## 10. Additional response-action types — DONE

Extended #7: auth and fim findings previously had no response action at all (only process/
network findings produced a pid or IP to act on), and `kill_process` only ever killed one pid
even when malware respawns under a new one. Three additions, built 2026-12-28:

1. **`block_ip` for auth findings** (not a new action type — extends the existing one).
   `extractSourceIp()` in auth.ts now parses the source IP deterministically out of sshd's own
   "from <host> port <n>" log format at ingestion, validated through `isValidIp()` before
   storage into a structured `detail.sourceIp` field; `collectIncidentTargets()` picks it up.
   No new script, no new sudoers line — `hids-block-ip.sh` already handles any validated IP.
2. **`quarantine_file`** — fim tamper findings (target = `detail.path`). New
   `hids-quarantine-file.sh`: chmod 000 + move into a quarantine dir (`/var/lib/hids-quarantine`,
   overridable via `HIDS_QUARANTINE_DIR` for tests), with a hardcoded refuse-list for paths the
   host can't lose (`/usr/bin/bash`, `systemd`, etc. — same spirit as `hids-kill-pid.sh` refusing
   pid 1).
3. **`kill_by_exe_path`** — process findings where the binary itself is the concern (target =
   `detail.exePath`). New `hids-kill-by-path.sh`, scans every process's own exe symlink (not a
   trusted pid list) for a match and kills every one found, catching malware that respawns under
   a new pid. Always goes through the privileged script (no unprivileged fast path — needs to
   see other users' processes to find every match).

`collectIncidentTargets()`/`extractRecommendedAction()` in triage.ts, the report prompt, the
dashboard's response-line rendering, and `executeRecommendedAction()`'s routing in server.ts all
extended to cover both new action types, same evidence-matching security boundary as #7.
Full design doc: `~/.claude/plans/hids-additional-response-actions.md`.

Both sudoers lines added by Nate 2026-12-28 and confirmed end-to-end: `sudo -n -l | grep -i
hids` lists all four scripts (block-ip, kill-pid, quarantine-file, kill-by-path), and a harmless
`sudo -n` smoke test against each new script reached its own validation error rather than a
password prompt. All four response actions are fully live.

## 11. Dashboard authentication — DONE

The dashboard served LAN-reachable with zero auth from the start — anyone on the home network
could view alerts/incidents, and after #7/#10, click the kill/block/quarantine confirm buttons
too. Nate explicitly deferred this discussion until after the dashboard confirm button existed
(2026-12-28 — "Let's talk about dashboard login after that"), then picked it back up the same day.

**Built 2026-12-28.** A single username+password (still a single-user home dashboard, not a
multi-account system — the username exists so a password manager saves/fills it as a normal
credential pair, not for separate accounts) — `hids set-dashboard-password` prompts
interactively (username in plain text, password hidden, no new dependency) and writes the
username plus a scrypt hash+salt to a KEY=VALUE credentials file, chmod 600, same shape as the
existing Gmail/Anthropic credential files. server.ts refuses to start the dashboard at all if
that file is missing/malformed, rather than silently falling back to no auth — unlike email
(optional, degrades gracefully), auth is the whole point here. Username is checked with a
constant-time compare (`verifyUsername`) even though it isn't secret, same posture as the
password check.

GET/POST `/login` checks the password and sets an HttpOnly, SameSite=Strict session cookie — a
stateless HMAC-signed token (expiry + signature, no server-side session store). 30-day sliding
expiry, renewed on every authenticated request, per Nate's choice. POST `/logout` clears it.
Every other route now requires the cookie, **except** the whitelist/respond confirm links
(`/api/whitelist-confirm`, `/api/respond-confirm`), which keep their own separate, already-
signed, evidence-bound one-time-use boundary (link-auth.ts) and deliberately stay reachable
without a dashboard login — so a confirm link still works from a phone that was never logged
into the dashboard in a browser.

New `src/web/session-auth.ts` holds the password hashing (scrypt, `node:crypto`) and session
token signing, kept separate from `link-auth.ts`'s one-time action-link signing — different
purpose, different lifetime.

Still plain HTTP, no TLS — accepted tradeoff since the dashboard stays LAN-only, no plan to
port-forward (Nate confirmed 2026-12-28). Add TLS first if that ever changes.

Login page renamed from "HIDS dashboard" to "Sibyl" per Nate's feedback after first real login,
matching the dashboard's own "Sibyl Dashboard" heading.

Both `hids.service`/`hids-dashboard.service` were also found, same day, to actually be running
as root the whole time (missing `User=nate` in the system unit files — see the correction note
in #7 above) — fixed in the same pass, confirmed via `ps` showing `nate` instead of `root`.

**Done, live, and confirmed working end-to-end 2026-12-28:** Nate ran `hids
set-dashboard-password` (username + password), restarted `hids-dashboard.service`, and logged in
successfully through a real browser.

## 12. Recognize pacman updates in the deleted-binary check — BUILT 2026-12-31

The package-upgrade pre-filter only knew `dpkg`/`apt`, so on Arch it always failed safe to
`critical`. "Running from a deleted binary" was 348 of 408 unsuppressed criticals between
2026-11-01 and 2026-12-31. Now uses `pacman -Qqo` for ownership and `pacman -Qi`'s Install Date for
recency, and covers network findings as well as process ones. Also fixed: a malware signature match
could previously be downgraded to `warning` by a recent package update; it now always stays
`critical`.

## 13. Support the major Linux distro families — PROPOSED

Nate's idea, 2026-12-31: Sibyl should work on Debian/Ubuntu (`apt`/`dpkg`), Arch (`pacman`) and
Fedora/RHEL (`yum`/`dnf`, both on top of `rpm`), not just the machine it was built on. Not yet
scoped. Known gaps:

- **Package lookups:** `package-ownership.ts` covers `dpkg` and `pacman` but not `rpm` (needs
  `rpm -qf` for ownership and the package's install time for recency). `triage.ts` keeps its own
  separate list of ownership queries, which already includes `rpm`; merge the two.
- **Default allowlist:** `deletedBinaryAllowlist` in `config.ts` hardcodes Arch paths. Other distros
  put some of the same helpers elsewhere (e.g. `/usr/libexec`). Item #12 may make most of it
  unnecessary.
- **Firewall:** `hids-block-ip.sh` calls `iptables` directly; check how that interacts with
  `firewalld` and `nftables`.
- **External tools:** `ss`, `whois`, `journalctl` and `systemctl` are assumed present. Check at
  startup and name whatever is missing.
- **Testing:** CI only runs on Ubuntu. Add Arch and Fedora containers so support is proven.

## 14. Alerts that explain themselves — BUILT 2027-01-01

Prompted by two "python is connecting to AWS" alerts that turned out to be Nate's own hourly ticket
job calling Bright Data. The alerts didn't say what started Python, and the single-alert review and
the correlation report disagreed. Of 1,083 reviews since 2026-12-01, 715 had failed: 412 from an
empty API balance that nobody was told about, and about 280 from cut-off replies.

- Findings record the command, its parents and its service the moment they fire, secrets hidden.
- Reply limit raised from 800/1500 to 16,000 tokens (it includes the model's thinking), one retry,
  and an email when the API account stops working.
- The report sees the earlier reviews and must explain any disagreement; one email per event.
- Every email starts with a plain summary.
- `inspect_live_system_state` listed the oldest processes while claiming the newest; fixed.

## Other ideas raised in passing (not yet scoped)

- Rootkit / hidden-process detection (kernel module loading, process list discrepancies)
- Installed-package drift baseline (apt/dpkg) for supply-chain awareness
- Alert severity routing (critical → push notification in addition to email, not just warning-level email)
