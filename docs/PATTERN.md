# One watcher, bounded label lanes, trusted reader profiles

Ratatosk serves one host. A locked watcher polls one combined view of all
configured Linear label queues with one Read-only credential and writes fixed,
token-only relay files.
A trusted reader profile runs as one Unix user, validates every relay assigned
to that user, and updates exact tmux sessions or bounded log files. Linear
remains the queue; Ratatosk has no mutation operation.

```text
Linear HTTPS <- allowlisting proxy <- Unix socket <- watcher
                                                    |
                                              atomic relays
                                                    |
                                   reader profile for one Unix user
                                      |          |          |
                                   session A  session B  bounded log
```

## The configuration model

Three names have separate jobs:

- A **Linear source team** owns issues. The watcher config contains one bounded
  `team_ids` list for the installation.
- A **lane** is a destination inbox. With `label_prefix` equal to `awaiting:`,
  lane `reviews` and `route_host` equal to `host-a` watch
  `awaiting:reviews@host-a` across every configured source team.
- A **tmux session** is a delivery target. It may match the lane name by
  convention or differ through explicit reader configuration.

The source-team list is installation-wide because a cross-team ask stays on
the affected product issue. A label for one destination may therefore appear
on issues owned by several Linear teams. Without diagnostics, one request
selects issues matching any configured team and any exact configured label.
With diagnostics enabled, the same single request selects labels beginning
with the configured prefix, still inside only those teams. The watcher
validates the whole response before splitting it locally. A multi-label issue
enters every matching lane exactly once. Exact labels determine membership,
including on completed, canceled, and archived issues. No closure-age window
excludes an active route. Removing an endpoint clears only its own recipient.

Watcher schema 8 stores `team_ids`, `token_file`, `authorization_scheme`,
`route_host`, and the global `snapshot_issue_limit` once. The installer renders
it from the manifest. The snapshot cap is 1–250 unique issues
and cannot be smaller than a lane's issue limit. Pagination, global overflow,
or lane overflow rejects the complete response without changing lane state.
Each lane stores only its ID, relay paths, and bounds. Its `relay_paths` list
holds one relay per reader profile that shows the lane. Reader schema 2 groups
several lanes in one profile configuration.
One systemd reader instance serves one Unix user/tmux server. Use another
profile only for a different Unix identity or tmux trust boundary.
The absolute tmux binary, socket name or directory, and timeout appear once at
profile scope; each tmux lane adds only its exact session name.

The tmux backend writes the fixed session-scoped option
`@ratatosk_pending` and its fixed layout-data options (`@ratatosk_state`,
`@ratatosk_count`, `@ratatosk_id_1` to `@ratatosk_id_24`, `@ratatosk_stale`; see
[SPEC.md](SPEC.md#terminal-identity)). Because user options are session-scoped, the same
option can hold a different marker in every session. Reader configuration rejects two
lanes targeting the same tmux session and socket.

## Relay and delivery boundary

Relay schema 2 permits a version, lane, sequence, UTC timestamp, count, issue IDs,
and `new`/`pending`/validation flags. It forbids titles, comments, `Needs:` prose,
deadlines, terminal controls, commands, credentials, and queue authority.
The reader checks metadata and every bounded field before constructing display text.

The watcher queries only identifiers, team IDs, state types, and labels.
It never requests comments and never computes deadlines or nudges.

The relay changes only when its lane changes, so it cannot show a stopped watcher.
After each successful poll, the watcher also writes `_heartbeat.json` into every relay directory.
The file holds a schema version, one UTC timestamp, and the ids of the lanes it vouches for, nothing else.
A lane that failed in that poll, or that the running watcher does not know, is not listed and counts as silent.
The start scan treats a heartbeat older than `heartbeat_max_age_seconds` as a silent watcher and asks Linear.
The tmux reader then marks the marker stale; a lane without a relay shows the stale marker too.
The bound defaults to three poll intervals; [SPEC.md](SPEC.md#watcher-heartbeat) holds the schema and rules.

Every change publishes a complete pending snapshot while work remains. The
tmux reader idempotently reapplies that snapshot, so interrupted delivery is
safe. The log backend remains one-shot and records `delivery_ambiguous` rather
than replaying a possibly completed append.

The watcher never accesses tmux. The reader calls only an absolute tmux binary
with an argument vector equivalent to:

```text
set-option -t =reviews: @ratatosk_state <state> ; … ; set-option -t =reviews: @ratatosk_pending <bounded marker>
set-option -t =reviews: @ratatosk_pending <bounded marker>
```

The first line is the actual single invocation: one `set-option` per fixed
option, separated by `;` arguments that tmux itself splits. The second shows
the marker write that ends it.

It never uses a shell, `send-keys`, `show-options`, `list-*`, pane capture,
pane scraping, `eval`, or `source`.

## Filesystem and service boundary

Reference paths are:

| Path | Owner/mode | Purpose |
|---|---|---|
| `/usr/local/lib/ratatosk/ratatosk/` | `root:root`, directories `0755`, files `0644` | audited package |
| `/etc/ratatosk/watcher.json` | `root:ratatosk 0640` | watcher schema 8 |
| `/etc/ratatosk/readers/<profile>.json` | `root:root 0644` | one reader profile |
| `/etc/ratatosk/credentials/` | `root:root 0700` | systemd credential sources |
| `/var/lib/ratatosk/state.json` | `ratatosk:ratatosk 0600` | durable watcher state |
| `/run/ratatosk/relay/` | `root:ratatosk 0711` | non-listable profile parent |
| `/run/ratatosk/relay/<profile>/` | `root:ratatosk 0730` plus one reader ACL | write-only publisher boundary |
| `/home/operator/.local/state/ratatosk/` | `operator:operator 0700` | reader receipts or bounded logs |

Create `ratatosk` and `ratatosk-egress` as locked, no-login accounts with no
homes or supplementary groups. The watcher has no repository, user-home,
agent-credential, sudo, polkit, or tmux access. Systemd and nftables deny every
IP packet from the watcher. Its only network route is the bundled Linear-host
allowlisting proxy on a UID-authenticated Unix socket.

Each profile subdirectory grants its Unix user read/traverse access and gives
new relay files a read ACL. The watcher retains write/execute but not directory
read permission. Separate profile directories prevent one Unix user from
reading another profile's relay identifiers.

The system-manager reader base unit runs as UID/GID 65534 and has no writable
path. Its installed profile drop-in must replace the identity and add the
explicit receipt directory:

```ini
[Service]
User=operator
Group=operator
ReadWritePaths=
ReadWritePaths=/home/operator/.local/state/ratatosk
```

Never use `%h` here: the system manager expands it using the manager's home,
not the home for `User=`. A hardened user-manager unit is unsuitable because
its namespace erases the root-versus-watcher ownership evidence the reader
validates. The system reader intentionally omits `PrivateTmp` so it can reach
the Unix user's real tmux socket; it still allows only `AF_UNIX`.

The path instance watches the whole profile directory. One atomic relay rename
there starts one reader run, which reconciles every available configured lane.
Each heartbeat write also starts one run, so the reader runs at least once per poll.
An unpublished empty lane is skipped when the reader has no heartbeat bound.
With a bound, it shows clear or stale from the heartbeat. A lane whose tmux session or server does
not exist yet is waiting: the run logs `reader_waiting` and still succeeds. A
malformed lane or any other delivery fault fails independently and does not
prevent other sessions from updating. The timer reapplies all available
markers every 60 seconds, so a recreated session shows its marker within a minute.

## Persistent tmux presentation

Install the fixed option once in the Unix user's global status format:

```tmux
set -g status-left '#S '
set -g 'status-format[0]' '#[align=left]#{E:status-left}#[list=on align=left]#{W:#{E:window-status-format},#{E:window-status-current-format}}#[nolist align=absolute-centre]#[fg=black,bg=yellow,bold]#{@ratatosk_pending}#[default]#[align=right]#{E:status-right}'
```

Ratatosk renders `└──» pending: REV-471, OPS-2, API-4, ENG-13 ─┐`, and an empty
string at zero. A diagnostics lane renders `└──» unrouted: 2 ─┐` without
route labels. Do not add literal padding around the option. The styled centre
segment then disappears entirely when empty.
[SPEC.md](SPEC.md#terminal-identity) holds the marker's byte budgets and its option contract.

For host colours, an anchor column, or a clear state, generate the layout with
`ratatoskctl tmux-format` instead of parsing the marker (PROVISIONING.md section 6,
"Host layout").

If an active session has a session-local indexed format, replace it with the
same complete real format at session scope. Never unset only
`status-format[0]`: tmux leaves an empty session array that shadows the global
format and hides the entire status line.

### Look and colour

The marker and the turn-end frame share one restrained look. It borrows hard corners,
short labels, and directional operators from IRC status lines.
[PROTOCOL.md](PROTOCOL.md#turn-end-receipts) holds the frame rules.

- Fixed box-drawing glyphs carry the structure, and `──»` marks a routed destination.
- `Ratatosk` is in title case. States and field names are lowercase.
- Dynamic values carry no terminal controls. They are safe to copy into Markdown or logs.
- The surrounding terminal chooses the colour. The payload never carries escape sequences.
- The look has no mascots, leetspeak, faux warnings, oversized art, or decorative noise.
- Issue identifiers and operational facts come before personality copy.

The marker describes state without repeating the project name:

```text
└──» pending: REV-422 ─┐
└──» pending: ENG-14, REV-422, ENG-20, ENG-23 ─┐
└──» unrouted: 2 ─┐
```

When the watcher has not polled within the heartbeat bound, the marker turns stale.
The last known identifiers stay, and `stale:` replaces `pending:`.
Without identifiers, the marker is one fixed word:

```text
└──» stale: REV-422 ─┐
└── stale ─┐
```

The session is the implied destination. The route operator shows work entering
its queue, while `pending:` matches the frame's field grammar.

The standard tmux example presents the marker as one bold amber segment. That
colour is optional. The marker remains readable without styling.

The generated layout takes the host's colours. With an anchor column, the corner
stays on that column. Identifiers fill the right side first. When the right side
is full, the list continues to the left of the corner. The left side holds at
most one identifier for every three on the right. Then `+N` closes the right side:

```text
[─ UI-754, UI-760 ──┴──» pending: API-25, ENG-53, ENG-56, ENG-57, OPS-27, OPS-35, OPS-40 +1 ─┐
```

Arrows point only with the flow, left to right. The left end is closed with a
`[─` cap, which echoes the `[ ]` value brackets of IRC-style status lines; the
right end keeps `─┐`, which turns down and onward. The cap and lines take the
frame colour. The order is the marker's sorted order. The right side starts it
at the corner; the left side continues it outward and still reads left to right.
The relay carries no ask age by design, so the layout cannot order by age. The
corner is `┴` while the left side is in use and `└` otherwise. Clients narrower
than the minimum width, and the layout without an anchor, centre the marker and
never grow left.

The clear state uses no route arrow. It recedes: the generated layout draws it
entirely in the frame colour and never bold, so only pending work draws the eye:

```text
└── no pending routes ─┐
```

## Add a lane

1. Create the destination label `<label_prefix><lane>@<route_host>`.
2. Confirm the issue-owning Linear team already appears in the installation's
   `team_ids`; add it once if necessary.
3. Add the lane ID, unique relay path below its reader profile directory, and
   bounds to the single watcher config.
4. Add the same lane and relay path to that profile's reader config. Choose one
   exact tmux session or pre-created bounded log. The session may differ from
   the lane name.
5. Apply the reviewed manifest and restart the single watcher. The existing
   profile path and timer need no new service instance.
   Until the restart, the heartbeat does not list the new lane: its marker reads `stale`
   and its start scan asks Linear.
6. Install the complete session-scoped status format from PROVISIONING.md section 6
   on the exact new tmux session. A surviving session-local format can hide the
   marker even when the reader writes it successfully. Use only the documented
   write-only command; never inspect the shared server.
7. Verify route appearance and exact endpoint removal, including a completed
   carrying issue. The consumer adds `.ratatosk.json`, adopts the protocol's
   turn-end stanza, and runs `ratatoskctl scan` at session start and close.
   The scan has no issue-state or closure-age filter and fails closed rather
   than reporting a partial queue as complete.

Adding a Unix user is different: create one relay profile directory and ACL,
one reader configuration, one explicit identity/write-path drop-in, and enable
that profile's path and timer. Never add another watcher on the same host.

## Share a lane with several Unix users

A lane is one team inbox. The operator may show it to several Unix users by
listing the same lane ID under each user's reader profile in the manifest.

- **The manifest grants visibility.** Listing a lane under a profile shows that
  lane's pending issue identifiers to that Unix user. Review it like an access
  change. A tmux session named after an unlisted lane stays empty.
- **Each user gets a private copy.** The watcher publishes one identical relay per
  profile, below that profile's ACL-protected directory. There is never one
  shared relay file. Each user keeps its own receipt and exact session or log.
- **The inbox stays one queue.** Linear holds one label. Any agent working as
  that endpoint may answer or clear a route. A clear disappears for every viewer.
  Linear permissions still decide what each person can read or change.
- **Failures stay local.** When one profile's relay cannot be written, the
  watcher logs `relay_publish_failed`, keeps publishing to the other profiles,
  and retries the owed record on every poll.

Every profile lists the lane with the same `issue_limit`, and a profile lists a
lane at most once. `validate`, `plan`, and
`doctor` report `shared_lanes`, which maps each shared lane to its Unix users.
`ratatoskctl scan` reads the caller's own copy first and skips copies that the
caller may not read.

## Diagnose an unconfigured route

Watcher schema 8 holds the optional `diagnostics` object. It names a pseudo-lane,
unique relay path, and issue cap. Add the same ID and relay path to one reader
profile, with a distinct exact tmux session or a pre-created bounded log. The
agent-first manifest represents this as top-level `diagnostics` with an exact
reader `profile` and `delivery`. Set it to `null` to disable discovery.

When a configured source team contains an issue in any state with a prefixed label
whose strict route token has no lane, Ratatosk publishes a persistent
`route_unconfigured` diagnostic. The relay contains only safe issue IDs; the
tmux marker contains only the count. Bounded journal output lists strict route
tokens and the fixed remediation action. Invalid suffixes are counted but
never logged or relayed. Repeated unchanged warnings deduplicate without
time-based nudges.

To clear the diagnostic, add the missing normal watcher lane and matching
reader entry, ensure its exact session or log exists, then restart the watcher.
The next complete snapshot routes the issue normally and clears the diagnostic.
Removing the label also clears it. Completion, cancellation, and archival
do not clear an active route. Prefix discovery is
still capped by `snapshot_issue_limit`; pagination or overflow fails closed.

Ratatosk does not search teams outside `team_ids`. Discovering unknown source
teams would widen issue visibility and credential scope, so normal mode has no
such option. An operator who needs it must first define a separate explicit,
privacy-reviewed team registry and bounds; this implementation does not enable
workspace-wide discovery.

## Run, diagnose, and roll back

Development needs no installation:

```console
$ python3 -m unittest discover -s tests -v
$ RATATOSK_TMUX_INTEGRATION=1 python3 -m unittest \
    tests.test_reader.IsolatedTmuxIntegrationTest.test_real_status_uses_only_isolated_socket
```

The real-tmux test uses only `tmux -L ratatosk-test`. Diagnose deployments with
systemd status, bounded journal events, file metadata, process state, and
network checks. Never inspect a shared tmux server. Logs contain lane tokens,
counts, sequences, event names, exception classes, and safe numeric Linear
rate-limit telemetry—not Linear prose.
An `unrouted_routes` event may contain only strict route tokens, bounded
counts, and the fixed `configure_lane_and_reader_destination` action.

Rollback disables reader profiles and the watcher, then the firewall, proxy
service, and proxy socket. Remove only Ratatosk units, configs, credential
sources, its nftables table, service state, relay profile directories, receipt
integration, and the two locked accounts. Ratatosk rollback never changes
Linear or unrelated tmux state.
