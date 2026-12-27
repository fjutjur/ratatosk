# Agent-first installation

Ratatosk's primary installer interface is declarative and non-interactive.
An agent or operator supplies one versioned host manifest, validates it, reviews
an exact plan, applies static artifacts with a rollback snapshot, and runs a
read-only doctor. Human prompts are not part of the installation contract.

The supported target is a systemd-based Linux host. Other init systems and
operating systems fail closed rather than receiving a partial installation.

Every release includes the versioned Ratatosk Protocol and installs it at
`/usr/local/share/doc/ratatosk/PROTOCOL.md`. Agents read the installed protocol
with `ratatoskctl protocol` and format standalone receipts with
`ratatoskctl receipt --input <bounded-json-file>`. A routed request template
lives at `examples/receipt.example.json` and installs beside the protocol.

## 1. Prepare a host manifest from a released commit

Clone or fetch the repository and check out an exact reviewed tag or commit. Do
not copy `/etc/ratatosk` from another host.

Copy `examples/install-host.example.json` outside the repository and replace
its example team IDs, credential source path, reader profiles, Unix accounts,
homes, lanes, exact delivery targets, and `route_host`. The manifest holds a
credential source path, never a credential value. Ratatosk accepts manifest
schema 2 only.

Key optional manifest settings:

- `display_time_zone`: an IANA time zone name shown beside UTC in receipt frame
  headers (for example `"Europe/Oslo"`). Omit it or set `"UTC"` to show UTC
  only. Hosts in one fleet may use different display zones.
- `heartbeat_max_age_seconds`: maximum age of `_heartbeat.json` before readers
  mark tmux indicators `stale` and start scans query Linear directly. Defaults
  to three poll intervals (accepts two poll intervals up to `86400` seconds).
- `ringable` (per lane, default `true`): set `false` on a lane whose session
  runs under a separate Unix account or requires a human prompt. The installer
  records those endpoints under `unringable_endpoints` in
  `/etc/ratatosk/host.json`; `ratatoskctl route` omits them from ring prompts
  and `frame --rung` refuses them. Shared lanes must carry the same `ringable`
  value in every profile.
- `diagnostics`: binds unconfigured-route warnings to one declared reader
  profile and one exact delivery target. Omit it or set `null` to keep prefix
  discovery disabled. Diagnostics never query Linear teams outside `team_ids`.

Sizing note: `snapshot_issue_limit` accepts `1` through `250` (one Linear
GraphQL page) and counts every issue in `team_ids` carrying a matching label,
including completed, canceled, and archived issues. Allow roughly 400 bytes per
issue in `response_max_bytes` (its minimum of `65536` covers ~160 issues).
Per-lane `issue_limit` accepts `1` through `50`. Overflow fails closed.

## 2. Validate and plan

```console
$ ./ratatoskctl validate --config /secure/path/ratatosk-host.json --json
$ ./ratatoskctl plan --config /secure/path/ratatosk-host.json --root / --json
```

Both commands are read-only. JSON output schema 1 reports the manifest digest,
Ratatosk and protocol versions, protocol digest and installed path, exact file
set, modes, intended ownership, creates, updates, unchanged files, retired
files, missing service accounts, and explicit activation commands.

Review the plan against local host policy. Create only the two locked service
accounts named in `pre_apply_actions` (`ratatosk` and `ratatosk-egress`).
Reader-profile Unix accounts must already exist; Ratatosk never invents or
discovers them.

## 3. Apply static artifacts

Choose a new absolute rollback directory that does not already exist:

```console
# ./ratatoskctl apply \
    --config /secure/path/ratatosk-host.json \
    --root / \
    --rollback-dir /var/backups/ratatosk/INSTALL-ID \
    --non-interactive \
    --json
```

Production apply requires root and the fixed service accounts. It preflights
every target, rejects symlinks and non-regular files, backs up every replaced
file with its original UID, GID, mode, and SHA-256 in `rollback.json`, and
writes capped files via atomic rename. Any present `retired_files` are copied
into the rollback directory, listed under `removed_files`, and unlinked. Apply
is idempotent when re-run with a fresh rollback directory.

Apply never starts or enables services, reads the credential source, contacts
Linear, or touches tmux.

Apply replaces files one at a time. If an interrupted run leaves mixed files,
run `apply` again with a fresh rollback directory; the first rollback directory
still holds the original pre-upgrade files.

For an unprivileged staging test, pass an empty temporary directory as `--root`.
Intended production ownership stays in the plan while staged files stay owned by
the caller.

## 4. Run the doctor

```console
# ./ratatoskctl doctor \
    --config /secure/path/ratatosk-host.json --root / --json
```

Doctor compares every installed artifact, mode, and production owner against the
manifest, and fails if any retired file remains. On `/` it also verifies the
service and reader accounts and checks only the credential source's metadata
(one root-owned regular link at mode `0400` below non-writable, non-symlinked
root-owned directories). Doctor never reads the credential and never invokes
tmux.

Exit codes:

- `0`: operation succeeded;
- `1`: doctor completed and found a failed check;
- `2`: arguments, manifest, preconditions, or filesystem safety failed.

## 5. Execute privileged activation explicitly

The plan's `activation_actions` are ordered argument arrays, never shell text.
Run them only after verifying the provisioning checklist in
[`docs/PROVISIONING.md`](PROVISIONING.md):

1. apply tmpfiles and per-profile ACL rules;
2. validate units and reload systemd;
3. start only the proxy socket, proxy, and firewall;
4. prove credential-free egress denial and proxy socket recovery;
5. install and verify the root-custodied read-only Linear credential;
6. enable the declared reader profile paths and timers;
7. install the fixed tmux status format with write-only `set-option` commands;
8. enable and restart `ratatosk.service` last.

No installation or verification step may list, show, capture, scrape, or inspect
a shared tmux server. Real-tmux tests use only `tmux -L ratatosk-test`.

## 6. Accept the new host

Create one test Linear issue carrying every configured `<lane>@<route_host>`
label and confirm its marker appears in each session within one poll interval.
Remove the labels and confirm every marker clears. Gather evidence from Linear,
systemd journals, file metadata, processes, and nftables state — never by
inspecting a shared tmux server. When diagnostics are enabled, also test one
unconfigured prefixed label, then confirm the diagnostic clears when the label
is removed or configured.

## Protocol, handbooks, and upgrades

Ratatosk installs `PROTOCOL.md` at `/usr/local/share/doc/ratatosk/PROTOCOL.md`.
`plan`, `apply`, and `doctor` report its version and SHA-256 digest, and doctor
verifies that both installed copies match the release.

Ratatosk never edits team handbooks automatically. Each team places the
five-line turn-end stanza from [`docs/PROTOCOL.md`](PROTOCOL.md#turn-end-stanza)
verbatim in every instruction file its agent runtime loads automatically (such
as `CLAUDE.md` and `AGENTS.md` — each file carries the stanza directly, even
when one imports another via `@`), plus a `.ratatosk.json` at the repository
root. A public repository with no host-specific files keeps `.ratatosk.json` and
local instruction files untracked in `.git/info/exclude`.

### Upgrading an existing 2.x host

1. Fetch the target release commit or tag and review release changes.
2. Run `validate`, inspect `plan`, run `apply` with a fresh rollback directory,
   and confirm `doctor` exits `0`.
3. If `watcher.json` or watcher runtime code changed, restart
   `ratatosk.service`. If `egress-proxy.json` or proxy code changed, restart
   `ratatosk-egress-proxy.service`. Reader units are oneshot and pick up new
   code on their next path or timer trigger.
4. If the host uses a generated `ratatoskctl tmux-format` file and layout output
   changed, regenerate and reload it (`PROVISIONING.md` section 6).
5. Documentation- or protocol-only updates require no service restart. On their
   next `ratatoskctl scan`, agent checkouts detect the new `protocol_sha256`,
   run `ratatoskctl protocol`, and emit one `PROTOCOL UPDATE` plaque.
