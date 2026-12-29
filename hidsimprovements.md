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

## 7. Human-confirmed response recommendations — DONE (pending one manual step)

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
shows the recommendation + outcome read-only on the incident card; confirmation is email-link-
only, no dashboard button, per the original design.

Privilege gap confirmed during the build: `hids.service` runs unprivileged (`nate`, no `User=`
override). `kill_process` works today against processes `nate` owns; against a root-owned
process it fails `EPERM`, surfaced plainly rather than silently. `block_ip` needs root outright —
new `hids-block-ip.sh` (repo root) does the actual `iptables` call and re-validates its own
argument independently of the caller, but **needs a one-time sudoers entry only Nate can add**
(`visudo`): `nate ALL=(root) NOPASSWD: /home/nate/Claude_Code/Projects/HIDS/hids-block-ip.sh`.
Until that's added, `block_ip` confirmations fail with a clear "needs sudoers entry" message
rather than a silent/confusing one — this is expected, not a bug, until the sudoers line exists.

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

**Scoped 2026-11-01, not started.** Full design (prefix vs. glob decision, exact code change,
dashboard checkbox, test plan, migration of the dead Claude Code rule) in
`~/.claude/plans/hids-whitelist-prefix-matching.md` — read that back before starting, don't
re-derive.

## Other ideas raised in passing (not yet scoped)

- Rootkit / hidden-process detection (kernel module loading, process list discrepancies)
- Installed-package drift baseline (apt/dpkg) for supply-chain awareness
- Alert severity routing (critical → push notification in addition to email, not just warning-level email)
