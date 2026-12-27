# Ratatosk provisioning checklist

This is the privileged installation boundary. Replace the worked profile,
user, home, lane, and session values with exact local values. Never normalize
the capitalization of an existing Unix user, hostname, or tmux session.
Complete every applicable check before the watcher's first start.

For a new host, first use `INSTALLING.md`, the versioned host manifest, and
`ratatoskctl` to validate, plan, apply static artifacts, and run the read-only
doctor. This checklist remains the explicit privileged activation and
acceptance boundary. `ratatoskctl apply` never starts services or touches tmux.

## 1. Install the fixed artifacts

Create or retain these locked accounts:

- `ratatosk`: no login, no home, primary group only.
- `ratatosk-egress`: no login, no home, primary group only.

Install the checked-out Ratatosk package as root-owned files below
`/usr/local/lib/ratatosk`, documentation below `/usr/local/share/doc/ratatosk`,
and all repository `deploy/systemd/` units in `/etc/systemd/system`. Install:

- `deploy/nftables/ratatosk-egress.nft` as
  `/etc/ratatosk/ratatosk-egress.nft`, `root:root 0644`.
- `examples/egress-proxy.example.json` as
  `/etc/ratatosk/egress-proxy.json`, `root:root 0644`, after local edits.
- `deploy/tmpfiles/ratatosk.conf` in `/etc/tmpfiles.d/`.

Install `/etc/ratatosk/watcher.json` as `root:ratatosk 0640`. Install each
reader profile as `/etc/ratatosk/readers/<profile>.json`, `root:root 0644`.
These files contain IDs and paths, never credentials.

## 2. Create one relay directory per reader profile

Apply the base tmpfiles rule. Then create one profile directory and ACL for
each consuming Unix account. The worked `operator` profile is:

```console
# install -d -o root -g ratatosk -m 0711 /run/ratatosk/relay
# install -d -o root -g ratatosk -m 0730 /run/ratatosk/relay/operator
# setfacl -m u:operator:r-x,d:u:operator:r--,d:m::r-- /run/ratatosk/relay/operator
# install -d -o operator -g operator -m 0700 /home/operator/.local/state/ratatosk
```

The parent `/run/ratatosk/relay` is `root:ratatosk 0711`. The profile directory
gives `ratatosk` write/execute through its group but no directory read. The
named reader gets read/traverse and inherited read access to atomically
published `0640` files. Never grant one profile access to another profile.

Every watcher and reader entry assigned to this profile uses paths such as:

```text
/run/ratatosk/relay/operator/reviews.json
/home/operator/.local/state/ratatosk/reviews.json
```

## 3. Prove egress denial before exposing the credential

Start only the activation socket, proxy, and firewall:

```console
# systemctl daemon-reload
# systemctl start ratatosk-egress-proxy.socket \
    ratatosk-egress-proxy.service ratatosk-egress-firewall.service
# nft list chain inet ratatosk_egress output
# runuser -u ratatosk -- /usr/bin/env PYTHONPATH=/usr/local/lib/ratatosk \
    /usr/bin/python3 -m ratatosk.egress_check \
    --config /etc/ratatosk/egress-proxy.json --expected-user ratatosk
ratatosk egress check: PASS
```

The nftables chain must reject every IP packet from UID `ratatosk`, without an
exception. The active check must prove direct public HTTPS denial, reject a
non-Linear CONNECT, and reach only the configured Linear host through the Unix
socket.

Kill the proxy and prove socket activation recovers it:

```console
# systemctl kill --kill-whom=main --signal=KILL ratatosk-egress-proxy.service
# timeout 15 sh -c \
    'until systemctl is-active --quiet ratatosk-egress-proxy.service; do sleep 1; done'
# systemctl is-active ratatosk-egress-proxy.socket
# runuser -u ratatosk -- /usr/bin/env PYTHONPATH=/usr/local/lib/ratatosk \
    /usr/bin/python3 -m ratatosk.egress_check \
    --config /etc/ratatosk/egress-proxy.json --expected-user ratatosk
ratatosk egress check: PASS
```

Treat any unexpected status, timeout, direct-connect success, missing firewall
rule, or socket failure as a blocker. Do not install or expose a Linear
credential until both checks pass.

## 4. Install one Read-only Linear credential

Use one host credential covering the configured `team_ids`. Never use a key
that can write. Install the source as
`/etc/ratatosk/credentials/linear-readonly`, `root:root 0400`, and install the
sample `LoadCredential=linear-readonly:...` drop-in without its `.example`
suffix. Set watcher `token_file` to:

```text
/run/credentials/ratatosk.service/linear-readonly
```

Ratatosk validates the runtime credential metadata. On ACL-capable systemd
257, `$CREDENTIALS_DIRECTORY` must be `root:root 0550` with only the watcher
UID's named `r-x` ACL. Its direct-child credential must be `root:root 0440`, one
regular link, with only that UID's named `r--` ACL. Group and other grant
nothing. Any extra ACL principal fails closed.

Verify the watcher cannot read `/opt`, user homes, agent credentials, or tmux
sockets. Verify its systemd unit binds to the firewall and requires the proxy
socket—not the proxy process.

## 5. Install one reader instance per Unix user/tmux server

The vendor service runs as UID/GID 65534 and has no writable path. Install the
worked drop-in as:

```text
/etc/systemd/system/ratatosk-reader@operator.service.d/10-profile.conf
```

Its complete contents are:

```ini
[Service]
User=operator
Group=operator
ReadWritePaths=
ReadWritePaths=/home/operator/.local/state/ratatosk
```

The empty `ReadWritePaths=` assignment clears any older installed list during
migration. The explicit absolute path is required because the system manager
expands `%h` using the manager's home, not the home for `User=`. Never leave an
installed file with an `.example` suffix.

Enable one profile path and timer, not one pair per lane:

```console
# systemctl daemon-reload
# systemctl enable --now ratatosk-reader@operator.path ratatosk-reader@operator.timer
```

The path watches `/run/ratatosk/relay/operator`. Any changed relay triggers one run
that reconciles every available lane in `/etc/ratatosk/readers/operator.json`. The
timer repeats that reconciliation every 60 seconds.

A lane whose tmux session or server does not exist yet is waiting, not failed.
The reader logs `reader_waiting lane=<lane> reason=no_session` or
`reason=no_server`, keeps the pending state, and exits 0. The marker appears
on the first run after the session starts. A tmux socket directory that a host
cleaner removed while no server ran also counts as `no_server`; the user's next
tmux server recreates it. Unreadable configuration or relays,
permission errors, timeouts, and every other tmux failure still fail the unit.

## 6. Install the tmux format once

Add this fixed segment to the Unix user's persistent tmux configuration while
preserving its established left side, window list, and right side:

```tmux
set -g status-left '#[fg=#2E3440,bg=#81A1C1,bold] #S '
set -g 'status-format[0]' '#[align=left]#{E:status-left}#[list=on align=left]#{W:#{E:window-status-format},#{E:window-status-current-format}}#[nolist align=absolute-centre]#[fg=#2E3440,bg=#EBCB8B,bold]#{@ratatosk_pending}#[default]#[align=right]#{E:status-right}'
```

For every configured active session, apply the same complete real format at
session scope through an exact write-only command. Example:

```tmux
set-option -t =reviews: 'status-format[0]' '#[align=left]#{E:status-left}#[list=on align=left]#{W:#{E:window-status-format},#{E:window-status-current-format}}#[nolist align=absolute-centre]#[fg=#2E3440,bg=#EBCB8B,bold]#{@ratatosk_pending}#[default]#[align=right]#{E:status-right}'
```

Never unset only `status-format[0]`; an empty session array can shadow the
global format and hide the status line. Never read, list, show, capture, or
scrape a shared tmux server. The reader itself may only execute:

```text
set-option -t =<exact-session>: @ratatosk_pending <bounded marker>
```

It writes that marker last in one command sequence that first sets the fixed
layout-data options `@ratatosk_state`, `@ratatosk_count`, `@ratatosk_id_1`
to `@ratatosk_id_24`, and, with a heartbeat bound, `@ratatosk_stale` on the same exact session. tmux splits the sequence at
`;` arguments; no shell is involved.

A long-running tmux server does not reread its configuration file. A session
created later inherits the server's live global format, not the file. After
installing or changing the persistent format, also apply the complete line to
the running server's global scope with the same write-only `set-option -g`.
Session-scoped copies disappear when a session is recreated.

### Host layout (optional)

The fixed segment above needs nothing more. A host that wants its own colours,
a fixed anchor column, or a visible clear state generates the layout instead of
parsing the marker:

```console
$ ratatoskctl tmux-format --anchor-column 100 --min-width 160 \
    --frame-fg '#767676' --label-fg '#FFFFFF' --id-fg '#DB61A2' --bg '#1A1A1A' \
    > ~/.config/ratatosk/tmux-layout.conf
```

The output contains only `set -g` lines: helper options named `@ratatosk_f_*`,
the top-level `@ratatosk_layout`, and a complete `status-format[0]` that keeps
the established left side, window list, and right side. Source the file from
the persistent tmux configuration, and load it once into the running server with
`source-file`. Replace any session-scoped `status-format[0]` with the generated
line, as above. With `--options-only`, the output omits `status-format[0]`;
place `#{E:@ratatosk_layout}` after the window list in an `align=left` context.
Regenerate the file after each Ratatosk upgrade.

The layout reads only Ratatosk's options and the bar's own widths. Ratatosk
cuts the list to the room on the bar and shows the single `+N`. Hosts never
cut, count, or parse it again. Without `--anchor-column`, the marker is centred.
With it, the corner glyph sits on that 0-based screen column, the list grows
right, then left, as [PATTERN.md](PATTERN.md#look-and-colour) describes. Clients narrower than
`--min-width` fall back to the centred layout. Colours accept `#RRGGBB`,
`colourN`, or a tmux colour name; nothing else reaches the format.

A pane tool that draws toward the anchor, such as a statusline tail ending in
`┐` on the anchor column, takes the anchor column from host configuration. It
learns its width from its own terminal (`TIOCGWINSZ`, for example
`stty size </dev/tty`), never from the server. The no-read rule above has no
geometry exception. It also covers a privileged process that reaches the user's
server through an inherited `TMUX` value. Such a tool needs no Ratatosk state:
on configured sessions with relay data the bar always shows a pending, unrouted,
or clear marker. With a heartbeat bound it may show a stale marker instead.

### tmux version

The reader's waiting classification matches tmux's fixed error lines for an
absent session or server. The isolated integration passes with tmux 3.3a (the
Enterprise Linux 10 package, which reports `next-3.4`), 3.6a, and 3.8.
Before a server moves to another version, run the integration from "Start and
accept" with that binary first on `PATH`; it uses only socket `ratatosk-test`.
If a version words these lines differently, markers still reach existing
sessions, but a missing session fails the unit instead of waiting.

Keep the reader profile's `tmux.binary` at the same version as the running
server. tmux refuses a client whose internal protocol version differs from the
server's, and every delivery then fails the unit. Versions that share a
protocol version interoperate: a 3.8 client and a 3.6a server deliver in both
directions. The integration still runs only matched pairs. Package updates can
silently replace a locally built binary. Pin the tmux package against updates,
for example with `excludepkgs=tmux` in `/etc/dnf/dnf.conf`.

Use tmux 3.6a or later on a shared server. Do not run a shared server on tmux
3.3a as shipped by some enterprise distributions. Its `capture-pane` can abort
the server with `SIGABRT` and end every session on it. Ratatosk never captures
panes, but other tools on the same server may. If your distribution packages tmux
3.3a, build 3.6a or newer (for example under `/usr/local/tmux`) and point the
manifest's `tmux.binary` at it.

## 7. Start and accept

Validate JSON, run the full unit suite, and run the isolated integration before
starting the watcher:

```console
$ PYTHONDONTWRITEBYTECODE=1 RATATOSK_TMUX_INTEGRATION=1 \
    python3 -m unittest discover -s tests -v
```

Then start or restart the single watcher. Confirm one bounded
`poll_snapshot_ok requests=1` event per cycle, bounded `poll_ok` events for
every lane, and one healthy reader profile. Acceptance requires:

1. One controlled issue carrying every exact `<lane>@<route_host>` destination label makes every exact
   session marker appear within the configured polling interval.
2. Removing those labels clears every marker.
3. Duplicate polls, watcher restart, reader timer reconciliation, malformed
   relay denial, ACL denial, egress denial, and rollback checks pass.
4. Evidence comes from Linear, journals, metadata, processes, and network
   state—not shared tmux inspection.
5. If diagnostics are enabled, one controlled unknown destination produces
   `└──» unrouted: 1 ─┐` only at its exact destination. Adding its lane or
   removing the label clears the marker. No unknown source team is queried.

## Rollback

Stop reader profile paths and timers, then the watcher, firewall, proxy
service, and proxy socket. Restore the pre-install snapshot or remove only the
Ratatosk package, units, configs, credential source, nftables table, state,
relay profile directories, receipts/logs, and locked accounts created by the
installation. Never change Linear or unrelated tmux state during rollback.
The installer inventory includes both installed `PROTOCOL.md` copies. Restore
them with the matching prior code, or remove them when rolling back the first
installation. `rollback.json` lists each retired file that `apply` removed under
`removed_files`; the rollback directory holds its prior bytes.

A rollback to a release before 2.0.0 leaves `@ratatosk_stale` as the newer reader last set it.
The older reader never writes that option. A host with a generated layout regenerates the layout
with the restored release's `ratatoskctl tmux-format`; otherwise the bar can keep showing `stale`.
