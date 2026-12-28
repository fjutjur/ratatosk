# Ratatosk

```text
┌─ Ratatosk
├──» Linear carries work
├──» Ratatosk carries signal
└──» tmux shows what's waiting ─┐
```

[Release v2.4.0](../../releases/tag/v2.4.0) · [Protocol](docs/PROTOCOL.md) · [Off-host agents](docs/OUTSIDE.md) · [Installing](docs/INSTALLING.md) · [Security](SECURITY.md)

Ratatosk connects Linear issue labels to `tmux` status bars on a Linux server.

It is built for running several CLI coding agents (Claude Code, Codex, OpenCode)
in separate `tmux` sessions on a VPS, one session per project or role. Each
session gets an inbox label in Linear such as `awaiting:reviews@host-a`. Agents
on the server hand issues across sessions with `ratatoskctl`, and cloud or
sandboxed agents without SSH access can route work into the same queues directly
through Linear ([`docs/OUTSIDE.md`](docs/OUTSIDE.md)). Waiting issue IDs show up
in the recipient session's `tmux` status line:

![Agent statusline anchored into Ratatosk's pending marker on the tmux bar](docs/ratatosk.png)

```text
┌─ session: api ───────────────────────────────────────────────────────────┐
│ $ ratatoskctl route --issue REV-422 --to "reviews @ host-a" \            │
│     --needs "review the identity" --body ask.md                          │
│ ┌─ Ratatosk routed ∙ 2026-08-25 08:17:33 CEST (06:17:33 UTC)             │
│ └──» reviews @ host-a | issue: REV-422 | needs: review the identity ─┐   │
└──────────────────────────────────────────────────────────────────────────┘
                                     │
                                     ▼  (next watcher poll)
┌─ session: reviews ───────────────────────────────────────────────────────┐
│                                                                          │
│  reviews  1:claude*        └──» pending: REV-422 ─┐        host-a 08:18  │
└──────────────────────────────────────────────────────────────────────────┘
```

Prompts stay manual. You (or a cron job) start or prompt an agent when you want
it to work; the agent checks its queue with `ratatoskctl scan`, reads the issue
in Linear, and removes its label when finished:

```console
$ ratatoskctl scan
Ratatosk start scan · reviews @ host-a: 1 inbound (REV-422) · from watcher relay ...

$ ratatoskctl clear --issue REV-422 --body result.md
```

Once the last issue is cleared, the status bar segment disappears.

─── Architecture ──────────────────────────────────────────────────── ── ─ ─

```text
  cloud / off-host agents (Linear API / MCP, without SSH; docs/OUTSIDE.md)
                   │
                   │  ┌── route / clear / scan (host agents, own API key)
                   ▼  ▼
  Linear API ──» proxy ──» watcher ──» relay.json ──» reader ──» tmux bar
  api.linear.app           1 / host    IDs + counts   1 / user   @ratatosk_pending
  (port 443)               read-only   per lane
```

- A **lane** is a destination inbox mapped to a Linear label (`awaiting:reviews@host-a`)
  across your configured Linear teams. Issues stay in the lane until the label
  is removed, including completed or archived issues.
- **Off-host agents** (cloud sandboxes, web/chat agents, CI bots) join the same
  workflow by creating or commenting on an issue in Linear and attaching the
  recipient's lane label plus `ratatosk:tracked`; the host team picks it up on
  its status bar and clears the label when done ([`docs/OUTSIDE.md`](docs/OUTSIDE.md)).
- The **watcher** polls one GraphQL snapshot using one read-only Linear API key
  per host, scoped to your configured Linear teams, and writes atomic JSON relay
  files. `systemd`, `nftables`, and a bundled Unix-socket proxy restrict its
  network access to `api.linear.app`.
- Each **relay file** is size-capped JSON holding issue IDs, counts, and a
  watcher heartbeat timestamp. Issue titles and comments stay in Linear. If the
  heartbeat ages out, the `tmux` marker switches to `stale` and `scan` queries
  Linear directly.
- The **reader** runs under the target Unix account, checks relay ownership and
  schema, and sets `@ratatosk_pending` on the configured `tmux` session (or
  appends to a bounded log file when used without `tmux`).

Written in Python 3 using the standard library only.

─── Try offline ───────────────────────────────────────────────────── ── ─ ─

From a clone, preview a receipt frame, print the bundled agent protocol, and
run the test suite locally:

```console
$ ./ratatoskctl receipt --input examples/receipt.example.json
$ ./ratatoskctl protocol
$ python3 -m unittest discover -s tests -v
```

─── Install ───────────────────────────────────────────────────────── ── ─ ─

Needs a `systemd` Linux host, Python 3, `nftables`, `tmux` (3.6a+ recommended on
shared servers), a Linear workspace, and a read-only Linear API key file for
the host watcher. Service activation requires root.

Copy [`examples/install-host.example.json`](examples/install-host.example.json)
outside the repo, fill in your host name, Linear team UUIDs, credential file
path, Unix users, and lanes, then validate, plan, and stage the files:

```console
$ ./ratatoskctl validate --config /secure/path/ratatosk-host.json --json
$ ./ratatoskctl plan --config /secure/path/ratatosk-host.json --root / --json
# ./ratatoskctl apply --config /secure/path/ratatosk-host.json --root / \
    --rollback-dir /var/backups/ratatosk/001 --non-interactive --json
# ./ratatoskctl doctor --config /secure/path/ratatosk-host.json --root / --json
```

Follow [`docs/PROVISIONING.md`](docs/PROVISIONING.md) to verify the egress
firewall, install the `tmux` status format, and enable the units. In each team
checkout, add `.ratatosk.json` and the five-line routing rule from
[`docs/PROTOCOL.md`](docs/PROTOCOL.md) to `CLAUDE.md` or `AGENTS.md`.

─── Documentation ─────────────────────────────────────────────────── ── ─ ─

- [`docs/PROTOCOL.md`](docs/PROTOCOL.md) — agent commands (`route`, `clear`, `scan`, `frame`), receipts, session workflow
- [`docs/OUTSIDE.md`](docs/OUTSIDE.md) — off-host and cloud sandbox agents routing work to a host team
- [`docs/INSTALLING.md`](docs/INSTALLING.md) — manifest fields, `validate`/`plan`/`apply`/`doctor`, upgrades
- [`docs/PROVISIONING.md`](docs/PROVISIONING.md) — root activation checklist, egress test, `tmux` layout, rollback
- [`docs/PATTERN.md`](docs/PATTERN.md) — multi-user shared lanes, unrouted diagnostics, marker styling
- [`docs/SPEC.md`](docs/SPEC.md) — security model, relay contract, marker byte budgets
- [`docs/relay-v2.schema.json`](docs/relay-v2.schema.json) — relay JSON Schema
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — invariants, test suite, patch rules
- [`SECURITY.md`](SECURITY.md) — reporting security bugs (`fjutjur@fjutjur.io`)

─── License ───────────────────────────────────────────────────────── ── ─ ─

Apache License 2.0 ([LICENSE](LICENSE)). Copyright 2026 FJUTJUR AS ([NOTICE](NOTICE)).

```text
                                                    └── no pending routes ─┐
```
