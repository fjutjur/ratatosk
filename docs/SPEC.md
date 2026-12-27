# Ratatosk specification

This document defines Ratatosk's security boundary, fixed-schema relay contract,
watcher heartbeat, agent CLI invariants, and persistent tmux marker limits. The
versioned agent handoff contract lives in [`docs/PROTOCOL.md`](PROTOCOL.md).

## Outcome

Give multiple coding-agent teams on a shared Linux host a reliable, prose-free
Linear queue indicator and atomic handoff commands while keeping Linear
canonical and terminal sessions isolated.

## Design principles

* **No hardcoded workspace assumptions.** Team UUIDs, lanes, label prefix
  (`awaiting:` by convention), route host, display time zone, poll interval, and
  relay paths all come from configuration.
* **Pluggable delivery over a fixed relay.** A persistent tmux status-bar marker
  is one delivery backend; a size-capped log file is the zero-tmux backend. Both
  consume the same strict relay schema.
* **Heterogeneous agent fleets.** Any agent runtime on the host (Claude Code,
  Codex, or custom tooling) shares one Linear-backed queue without coupling to a
  single vendor's session transport.

## Identity and implementation stack

* **Service identity:** system accounts `ratatosk` (watcher) and
  `ratatosk-egress` (Linear-only Unix-socket CONNECT proxy).
* **Repository:** `fjutjur/ratatosk`, licensed under Apache-2.0 (copyright
  FJUTJUR AS).
* **Stack:** Python 3 standard library only, with zero runtime dependencies and
  no build step across watcher, proxy, trusted reader, installer, and agent CLI.
  The trusted reader and egress boundary stay small enough to audit in one
  sitting, with no third-party supply-chain surface on a hardened service.

## Operational roles

* **Host operator / sysadmin:** owns the host manifest, locked service accounts,
  root-custodied read-only Linear credential, systemd units, nftables egress
  confinement, tmux status-format installation, and rollback snapshots.
* **Agent teams:** own their repository checkouts (`.ratatosk.json` and the
  protocol's turn-end stanza) and mutate route labels with their own Linear API
  keys through `ratatoskctl route` and `ratatoskctl clear`.
* **Human owner:** uses normal Linear notifications or `awaiting:owner` paired
  with a holding team, without needing a dedicated tmux lane.

## Deployment topology

* One isolated watcher service per host — never one per team or repository.
* Multi-host fleets run independent watchers per host (`<lane>@<route_host>`).
  No watcher contacts another host.
* Multi-user hosts group lanes by Unix user/tmux server. Each consuming user
  runs one reader profile for all exact sessions; a user without tmux uses the
  log-file delivery backend. Still exactly one watcher per host.
* The operator may list one lane under several reader profiles (a shared team inbox).
  The watcher then publishes the same record to one relay per profile, each
  below that profile's ACL. One unwritable relay is logged and retried; it never
  withholds the record from the other profiles.

## Agent-first installation

New hosts start from an exact GitHub revision and one versioned JSON manifest.
The primary interface is non-interactive and machine-readable: validate,
plan, apply static artifacts with rollback, then run a read-only doctor.
Credentials are referenced only by source path and never appear in the
manifest. Profile users, lane IDs, team IDs, homes, and exact sessions are
declared; Ratatosk never discovers a production tmux server. Privileged account
creation, egress proof, status-format installation, service activation, and
live acceptance remain explicit agent-executed actions after plan review.

## Security boundary

The deployed watcher runs as the static system identity `ratatosk`:

* Locked password, `/usr/sbin/nologin`, no home, only its primary group.
* No sudo, polkit, project groups, repositories, agent binaries/credentials, user homes,
  or tmux sockets.
* One hardened systemd unit per host; network access only for outbound Linear HTTPS.
* Root-owned configuration and credential sources, exposed via systemd credentials —
  never repositories, env examples, command lines, issue text, or relay files.
* Write access only to private state and bounded relay paths. Root controls one
  relay subdirectory per reader profile; the watcher gets write-only publishing,
  while only that profile's Unix user can read its relay identifiers.
* Publishing: same-directory temp file, size cap, flush, atomic rename.

Key model (owner decision 2026-08-21, supersedes the earlier per-team key line): one
read-only Linear key per host, all teams — the single watcher serves every lane and
cross-team issues, so per-team keys are declined. Never a read-write key. Custody with
that host's sysadmin, independently revocable. Accepted tradeoff: a compromised watcher
exposes read access to all teams' issues (mitigated by the enforced egress boundary);
Linear writes remain impossible. Each host's sysadmin owns its independent credential.

## One-way relay (fixed schema)

The watcher never accesses tmux. Relay schema 2 permits a version, allowlisted lane,
bounded issue count, issue identifiers, `new`/`pending` flags, and diagnostic flags.
Readers reject relay schema 1.

Forbidden: issue titles; comment or `Needs:` text; user-controlled free-form text;
terminal control characters; shell or tmux fragments; credentials; queue authority.

A small trusted reader profile runs as each consuming Unix user — never as a
shared privileged account. It validates file metadata,
ownership, mode, size, schema, lane, identifiers, counts, and flags; builds a
bounded `└──» pending: <issue IDs> ─┐` marker only from validated identifiers; and calls
`tmux set-option` directly for fixed session-scoped option
`@ratatosk_pending` and its fixed layout-data options (`@ratatosk_state`, `@ratatosk_count`,
`@ratatosk_id_1` to `@ratatosk_id_24`, and `@ratatosk_stale`) on exact allowlisted sessions. The values are
allowlisted state tokens, a decimal count, validated identifiers, and `1` or `0`. One argument-vector
invocation writes them all, separated by `;` arguments, with `@ratatosk_pending` last. It never uses `send-keys`,
`show-options`, `list-*`, `eval`,
`source`, `sh -c`, shell interpolation, or raw relay content.
When `set-option` fails because the exact session or its tmux server does not
exist, the lane waits: the reader logs `reader_waiting`, keeps its receipt, and
exits 0. The next reconciliation delivers once the session exists. The reader
recognizes only tmux's fixed absent-session and absent-server lines and never
logs or relays tmux output. Every other tmux failure stays a delivery fault.
Failure boundary: a
compromised watcher may lie, omit, or delay — it must not gain code execution or operator
authority.

## Watcher heartbeat

A relay changes only when its lane changes. Its `generated_at` shows the last change, not a live watcher.
The heartbeat is the watcher's liveness signal.

* After each poll whose snapshot query succeeds, the watcher writes `_heartbeat.json` into each relay directory.
  A relay directory is the parent of any lane or diagnostics relay path.
* The heartbeat lists the lanes whose relays in that directory are current after the poll.
  The watcher leaves out a lane that failed in that poll.
  It also leaves out a shared lane in each directory where that lane's relay write failed.
  The other lanes, and the other directories of a shared lane, stay listed.
  It logs `heartbeat_partial` with a directory index and the number of lanes left out.
* A lane id never starts with `_`, so the name never collides with a relay. A relay path with that name is rejected.
* The watcher writes it like a relay: same-directory temporary file, 2048-byte cap, flush, mode `0640`, atomic rename.
* A failed write logs `heartbeat_failed` with a directory index and an exception class. It counts as a poll failure.
  A directory whose relay write already failed in that poll is not counted or logged twice.
  The heartbeat is written after every relay, so it never blocks relay publication.
* The watcher needs no new configuration key.

Heartbeat schema 1 has exactly three fields:

```json
{"lanes":["builds","reviews"],"polled_at":"2026-12-11T09:00:00Z","schema_version":1}
```

`polled_at` is a UTC timestamp to the second. `lanes` holds at most 33 configured lane ids, sorted and unique.
Each id matches the lane id pattern. Any other key, version, timestamp form, or lane value is invalid.
The file carries no Linear data.

A heartbeat reader applies the relay's metadata checks: no symlink, one link, owner, group, mode, and size.
It compares `polled_at` with its own clock and the bound `heartbeat_max_age_seconds`.
The heartbeat is recent while it is at most that old.
A timestamp more than the bound ahead of the clock is invalid.
A heartbeat vouches for a lane only when it is recent and lists that lane.
A missing, invalid, or older heartbeat means the watcher is silent.
A recent heartbeat that does not list the lane means the same for that lane.
That covers a lane the running watcher does not know yet: a lane added by `apply` before the watcher restarts.

The bound comes from the optional schema-2 manifest key `heartbeat_max_age_seconds`.
The default is three poll intervals, so one failed poll normally stays inside it.
A failed poll followed by a slow one can pass it; the marker then reads stale until the next heartbeat.
The installer accepts two poll intervals up to 86400 seconds.
It writes the bound into every reader configuration, `/etc/ratatosk/readers/<profile>.json`.
The reader and the start scan both read that file. A reader configuration without the key ignores the heartbeat.

The reader checks the heartbeat beside each tmux lane's relay on every run.
A silent watcher turns the marker stale ([Terminal identity](#terminal-identity)).
A lane without a relay file then shows the stale marker too.
With a heartbeat that vouches for it, such a lane is clear: the watcher polled it and had nothing to publish.
Each run logs `reader_watcher_silent` with the lane and `stale`, `unlisted`, `missing`, or `invalid`.
Log lanes ignore the heartbeat: a one-shot event has no persistent state to mark.
After a silent period, the first changed relay can start a reader run before the new heartbeat lands.
That run still shows stale. The heartbeat's own write, or the 60-second timer, starts the run that clears it.

## v1 behavior

1. Poll one bounded snapshot of Linear issues in every state, including archived
   issues, matching any configured source team and any configured `<lane>@<route_host>` destination label every
   60–300 seconds.
   Split the accepted snapshot across lanes locally.
2. Treat the current matching label set as a complete pending snapshot whenever it changes.
3. Query no comments, ask prose, deadlines, or Linear due dates.
4. Emit only structured identifiers, counts, and flags.
5. Remove an issue from a recipient marker only when its matching endpoint label
   disappears. Completion, cancellation, and archival retain active routes.
   Remove the whole marker at zero.
6. Never emit time-based or repeated unchanged-state nudges.
7. Preserve minimal label-presence dedup state across watcher restarts.
8. Republish the pending snapshot when an ephemeral relay is missing after reboot.
9. Zero Linear writes.
10. Log bounded operational events without credential tokens or Linear prose.
    Optional diagnostics may log only strict route tokens and fixed actions.

Linear remains the only work queue; local state records delivery only.

## Optional route diagnostics

Watcher schema 8 may replace exact-label selection with one bounded prefix
snapshot across the same configured `team_ids`. Valid route tokens without a
configured lane enter one exact diagnostics pseudo-lane. Its relay carries
only issue IDs and `route_unconfigured`; its reader renders a bounded count.
Strict tokens may appear only in bounded journal output. Invalid suffixes are
counted without preserving their text. Diagnostics deduplicate unchanged state.
They clear when the label disappears or the route becomes configured.
Completion, cancellation, and archival retain unconfigured active routes too.

Unknown source teams remain invisible. There is no workspace-wide discovery
mode: adding one would require an explicit privacy-reviewed source registry,
credential scope, and independent bounds. Pagination, caps, malformed data,
ambiguous input, or a destination collision fail closed. No unknown label may
construct a tmux target.

Endpoint labels for another host stay inert. Every matching exact endpoint
remains independently routable. A bare prefixed label without `@<host>` is
never a lane route; the watcher ignores it.

## Agent commands (1.7.0)

`ratatoskctl route`, `clear`, `scan`, `frame`, and `hook` run as the agent's own Unix user.
They live in `ratatosk/agent.py` and `ratatosk/agent_linear.py`. The watcher, reader,
and relay never import those modules, so the watcher keeps its query-only boundary.

* Credential: the agent account's `LINEAR_API_KEY`. It never appears on argv, in logs,
  in Linear prose, or in command output. Redirects are refused; responses are size-capped.
  Every response is parsed strictly: a missing connection, node list, or pagination field
  is an error, never an empty result. Linear error text and state names are reduced to
  printable characters and bounded before they reach a terminal.
* Identity: the nearest `.ratatosk.json` above the working directory names this
  checkout's endpoint per host and the Linear team keys whose orphans it owns.
  `/etc/ratatosk/host.json` (installed, world-readable, no secret) names the host, the
  label prefix, the endpoint registry (this host's reader lanes plus the manifest's
  `peer_endpoints`), and optional `unringable_endpoints` (local lanes with `"ringable": false`).
  Only registered endpoints count as holders or route recipients.
  Commands fail closed without both files.
* Display zone: the manifest's optional `display_time_zone` is an IANA zone name, such as `Europe/Oslo`.
  The installer checks it against the host's zone database and writes it to `/etc/ratatosk/host.json`.
  Every frame shows its instant in that zone, with UTC in parentheses. The default is `UTC`;
  it needs no zone database, and the frame then shows the time once.
  The zone's short name comes from the zone database and may be letters or a numeric offset (`CET`, `-03`, `+0545`).
  The zone is display only. Nothing compares frame times, and no relay or ledger field carries a local time.
* Body: UTF-8, at most 16 KiB, no C0, DEL, C1, or bidirectional formatting controls, and
  exactly one `Needs:` line, which is the last line.
* `route` validates everything first, including the combined frame of this session's
  unacknowledged routes (at most 16 rows). It resolves every label before any write, then
  adds `ratatosk:tracked`, posts or resumes the comment, adds each missing endpoint with one-label
  mutations, and reads back the target labels only. A route to `owner` alone also routes to the sender.
  Above the frame it tells the agent to ring the ringable team recipients on this host, and prints the doorbell message:
  never for the owner, another host, an unringable endpoint, or the rerun of a route that already verified.
  It does so only in a runtime that Ratatosk knows can message sessions. Today that is Claude Code,
  recognised by `CLAUDE_CODE_SESSION_ID`. In every other runtime `route` prints the frame alone,
  and `frame --rung` refuses. JSON output carries the request as `doorbell`, or `null`.
  Ratatosk sends no message and lists no session.
* `frame --rung ISSUE[:team@host]` records that this session rang a recipient of one of its unacknowledged
  routes. A route row reads `──»` until then, and `─»»` afterwards; both have the same width. It refuses the owner,
  another host, an unringable endpoint, and a route that this session does not hold. It refuses the bare issue when the issue
  has several ringable recipients on this host; the caller then names the team. The record is the agent's own statement:
  Ratatosk cannot observe the message, and the mark claims no delivery. The mark is no part of a
  route's identity, but the Stop hook requires every shown row to carry the line that the ledger holds.
* `clear` requires `Needs: none` and our endpoint on the issue. It refuses when the result
  would leave an unfinished issue, or `awaiting:owner`, with no registered team. It refuses
  when an ask naming us (outside the `Source:` line) arrived since the clear began. After
  removal it re-reads; if either condition now fails it restores our endpoint and exits `2`.
  `clear --owner` removes only `awaiting:owner`; the caller must hold the issue.
* `scan --phase start` reads the lane's relay file through `secure_read` with the reader
  configuration's owner, group, mode, and size cap; it makes no Linear request while the
  watcher heartbeat is fresh. For a shared
  lane it reads the caller's own profile first (the caller owns its receipt root) and skips
  copies the caller may not read. A missing,
  unreadable, or invalid relay reports "inbound unknown" and exits `2` without falling back
  to Linear. When the reader configuration names a heartbeat bound, the scan first checks the
  heartbeat in the relay directory. A silent watcher sends the scan to Linear, as `--live` does,
  and the headline ends with `· from Linear: watcher has not polled since <UTC time>`. A missing or
  invalid heartbeat names that instead, and so does a heartbeat that does not list the lane. If Linear then fails, the scan reports "inbound unknown" and
  exits `2`. `--details`, `--live`, and the closing phase query Linear with cursor pagination
  (1000 issues, 250 labels per issue) and fail closed on overflow, duplicates, malformed pages,
  or a stalled cursor. Orphans are tracked, unfinished issues in claimed teams that carry no
  registered team endpoint. An explicit empty `linear_teams` list runs no orphan query and
  reports `orphans n/a (no claimed Linear teams)` without a warning. A missing key also runs no
  orphan query, reports `orphans n/a`, and warns at close. JSON output gives `"orphans": null`
  whenever no orphan query ran.
* Protocol freshness: `~/.local/state/ratatosk/protocol/<checkout digest>.json` (mode 0600),
  replaced atomically under a separate `flock` lock file and read without following symlinks.
  Every `scan` compares the installed `protocol_sha256` against the last digest recorded for this
  checkout and for any already-seen `CLAUDE_CODE_SESSION_ID` (retained for 30 days, up to 64 sessions).
  While current, `scan` prints nothing extra (a new session on an already-current checkout inherits
  that checkout's read without a warning). When unread or outdated, `scan` appends one warning line
  directing the agent to run `ratatoskctl protocol`. Running `ratatoskctl protocol` (plain or `--json`)
  inside a `.ratatosk.json` checkout updates the checkout and session digest; when the digest changed
  (or was unread), it also queues one pending `PROTOCOL UPDATE` closed double-stroke plaque (column-aligned
  on both rows, showing `<team @ host>`, the version/digest transition, and the Ratatosk release) for this
  session (7-day expiry) and prints it (`update_receipt` in `--json`). Repeat reads on an unchanged,
  acknowledged digest queue and print no plaque. When a pending plaque exists in the session, `route`,
  `scan --phase close`, and `frame` prepend it above the routed or checked frame separated by one blank line.
  A missing or corrupt state file self-heals on write without failing `scan` or `protocol`.
* Turn ledger: `~/.local/state/ratatosk/ledger/<checkout digest>.json` (mode 0600), replaced
  atomically under a separate `flock` lock file; a corrupt ledger fails closed. Each command run is
  one operation keyed by session, issue, recipients, `needs`, and body. The session is
  `CLAUDE_CODE_SESSION_ID`, or empty for other runtimes. A route operation moves
  `intent → posted → verified`; incomplete operations stay listed until rerun or expiry (7 days).
* Acknowledgement: only `hook claude-stop` and `frame --ack` consume verified routes and pending
  `PROTOCOL UPDATE` plaques; scans only read them. The hook reads the documented Stop-hook fields
  `cwd`, `session_id`, `last_assistant_message`, and `stop_hook_active`. It checks the end of the
  message for any pending `PROTOCOL UPDATE` plaque (alone, or immediately above a trailing routed
  or checked frame) and for the canonical routed frame, consuming each item shown accurately.
  It finds frames by their form (requiring equal row widths on the closed update plaque) and accepts
  any zone's short name in headers, matching payloads rather than timestamps.
  Otherwise it blocks once with the required frames. On the retry it allows the stop, logs the miss
  to `~/.local/state/ratatosk/misses.log`, and drops those items. It also blocks once for operations
  of this turn that are still incomplete. This is a reminder, not a guarantee.
* `hook install` reads `~/.claude/settings.json` once without following symlinks, refuses a
  symlink or non-regular file, and replaces the file atomically only if its bytes are unchanged
  just before the rename.

## Protocol implementation contract

### Concurrent-safe label writes

Linear MCP full-set label replacement is forbidden on existing carrying issues. Concurrent agents can silently overwrite each other's routes.

Use Linear GraphQL `issueAddLabel` or `issueRemoveLabel` for exactly one label mutation. Read `LINEAR_API_KEY` from the environment.
Never expose the credential through arguments, logs, chat, or Linear prose.

Resolve issue and label UUIDs through read-only lookups. Require no GraphQL `errors` and `success: true`.
Read the issue back and verify the exact label change. Never fall back to full-set replacement.

Record the pending route when atomic mutation is unavailable. Report the route as incomplete until exact read-back succeeds.

### Endpoint lifecycle

An exact endpoint label determines queue membership. Issue completion,
cancellation, and archival do not complete or clear a route. The watcher and
agent session-start and closing scans include every matching labelled issue,
without a closed-issue age window, within their configured source and count
bounds. Overflow or pagination fails closed rather than hiding routes.

The recipient keeps its exact endpoint label until it completes the action. It records the result on the carrying issue.
The recipient creates any required onward route. It atomically removes only its own endpoint and verifies exact read-back.

A blocked recipient records the precise blocker and one actionable `Needs:` line. The recipient retains its label.

Linear remains the only queue. Ratatosk markers grant no authority and wake no agent.
Agents scan at session start (watcher relay) and session close (Linear).

### Endpoint behavior

Create routes only with exact `<team>@<host>` endpoints. The configured label
prefix identifies the queue; `awaiting:` is the convention used in these examples.
An endpoint for another host stays inert. Every matching exact endpoint remains
independently routable, including on
completed, canceled, or archived issues. Removing one endpoint clears only
that recipient's route; other recipients retain their independent obligations.
The watcher and relay carry bounded identifiers and allowlisted flags, never ask prose or deadline state.

### Terminal identity

The frame is canonical UTF-8 without ANSI styling. Do not create a second ASCII frame.
Dynamic values must contain no terminal controls. Dynamic identifiers and counts are validated ASCII.
[PROTOCOL.md](PROTOCOL.md#turn-end-receipts) holds the frame rules. [PATTERN.md](PATTERN.md#look-and-colour)
shows the marker's look.

The persistent tmux marker contains issue identifiers only:

```text
└──» pending: REV-422 ─┐
└──» pending: ENG-14, REV-422, ENG-20, ENG-23 ─┐
└──» unrouted: 2 ─┐
```

A silent watcher (see [Watcher heartbeat](#watcher-heartbeat)) turns the marker stale.
Route ids stay visible, and `stale:` replaces `pending:`. Every other state shows one fixed marker:

```text
└──» stale: REV-422 ─┐
└── stale ─┐
```

Marker budget:

* Ratatosk sorts the identifiers and adds complete identifiers within an 80-byte body budget.
  Only then does it summarize the unseen identifiers as `+N`.
* The fixed route row has a separate budget. The complete marker stays within 108 UTF-8 bytes.
* Ratatosk writes an empty value at zero, unless the watcher is silent.
* A stale marker uses the same body budget. Its head is two bytes shorter than `pending:`.
* A diagnostics lane keeps the same cap and names no route label.
* The marker never carries tmux format fragments.

Layout-data options. The reader writes these session options in the same tmux command as the marker:

| Option | Value |
|---|---|
| `@ratatosk_state` | `pending`, `unrouted`, or `clear` |
| `@ratatosk_count` | the full pending or unrouted count |
| `@ratatosk_id_1` … `@ratatosk_id_24` | the first 24 sorted identifiers; empty when unused |
| `@ratatosk_stale` | `1` when the watcher heartbeat is not fresh, else `0`; unset without a heartbeat bound |

`clear` means that the reader validated the lane's current relay and it lists no pending issue.
With a heartbeat bound, `clear` also covers a lane without a relay whose heartbeat is fresh.
An unset state means no lane or no relay data. Every state shows the last validated relay.
`@ratatosk_stale` set to `1` says that relay may be old. Without a heartbeat bound, a stopped watcher leaves the marker in place.

Hosts lay the marker out from these options with the generated `ratatoskctl tmux-format`
configuration, never by parsing marker text. Its only host inputs are colours, an optional anchor column,
and a minimum client width. Ratatosk owns the fit. It adds complete identifiers while they fit the room
on the bar, then shows one `+N` that counts every hidden identifier. Hosts never cut the list again.
The marker grants no authority. Nobody may inspect a shared tmux server to prove delivery.

### Formatter boundary

`ratatoskctl receipt` is a pure formatter. An agent invokes it only after verifying the Linear transaction.
The command reads one bounded JSON request from the file named by `--input`. It captures the completion timestamp and writes the canonical frame.
It takes the display zone from `/etc/ratatosk/host.json`, and shows UTC on a host without that file.

The formatter never contacts Linear, reads credentials, inspects tmux, or claims delivery verification.
The watcher and relay never receive `needs`, comments, deadlines, or other Linear prose.

The current request schema is version 2:

```json
{
  "schema_version": 2,
  "mode": "routed",
  "routes": [
    {
      "to": "reviews @ host-a",
      "issue": "REV-422",
      "needs": "adopt atomic label mutations"
    }
  ]
}
```

Use `{"schema_version":2,"mode":"checked","routes":[]}` after a closing scan with no onward route. Both modes require the `routes` key.
The formatter still accepts historical schema-1 requests. Those requests retain their historical `due` field and rendering.

## Acceptance criteria

* A new configured `<lane>@<route_host>` endpoint appears within one configured polling interval.
* Duplicate polls and watcher restarts do not duplicate or lose persistent pending state.
* Removing an exact endpoint clears only that recipient's ID; zero pending work clears the marker.
* Completed, canceled, and archived issues retain their active routes without an age cutoff.
* Closing an issue or adding a route after closure neither loses nor duplicates pending state.
* Unchanged labels produce no time-based relay events.
* A watcher that stops, or fails every poll, shows within the heartbeat bound.
  The start scan then asks Linear and names the last poll, and every tmux marker turns stale.
* The watcher never requests comments or copies free-form Linear prose.
* An unconfigured valid route produces one persistent bounded diagnostic; configuring
  the route or removing its exact endpoint label clears it. Completion, cancellation,
  and archival retain the diagnostic while the unconfigured route remains active.
* Unknown source teams remain invisible, and unknown labels never become tmux targets.
* Oversized, malformed, non-allowlisted, control-bearing, or schema-invalid relay records
  fail closed.
* The trusted reader never evaluates relay content.
* The watcher credential cannot mutate Linear.
* The watcher cannot access repositories, agent credentials, user homes, or any tmux
  socket.
* Only the trusted reader calls `set-option`, for fixed option
  `@ratatosk_pending` and its fixed layout-data options on exact allowlisted sessions.
* `ratatoskctl tmux-format` emits static `set -g` lines only: no `#(…)`, shell, or server read.
  It accepts only validated colours and bounded columns.
* A missing session or tmux server is a waiting lane, not a reader failure.
  Other tmux failures, timeouts, and unreadable inputs still fail the run.
* `send-keys`, pane capture, pane scraping, inbound ports, and cross-host delivery remain
  absent.
* The pattern document explains lane addition, token custody, dev-run vs service-run
  modes, diagnostics, and rollback.
* Rollback removes only the service account, unit, credentials, state, relay, and reader
  integration.
