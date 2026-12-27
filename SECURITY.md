# Security

Ratatosk treats all Linear prose, GraphQL responses, and relay files as
untrusted input. Any defect that lets Linear content or a compromised watcher
execute commands, inject terminal control sequences, read or scrape tmux state,
bypass the Linear-only egress boundary, or expose a credential is treated as a
security bug.

## Supported versions

Security fixes apply to the latest `2.x` release on `master`. Upgrade to the
current release before verifying a suspected issue.

## Reporting a vulnerability

Send reports privately to `fjutjur@fjutjur.io` (or through GitHub Private
Vulnerability Reporting when enabled on the repository). Do not open a public
issue or pull request for an unfixed security problem.

Include:

- the Ratatosk version (`./ratatoskctl protocol --json`) or exact commit SHA;
- Linux distribution, Python version, systemd version, and tmux version;
- which trust boundary is crossed (watcher egress, relay file publication,
  trusted reader validation, tmux option delivery, installer/doctor filesystem
  checks, or `ratatoskctl` agent commands);
- minimal steps, manifest, or fixture payload that reproduce the issue without
  contacting a production Linear workspace or shared tmux server.

Do not test against systems, Linear workspaces, or tmux servers you do not
control. Every boundary can be exercised locally with fixtures and an isolated
`tmux -L ratatosk-test` socket.

## Security model in scope

- **Watcher confinement:** `ratatosk.service` has no IP egress (`AF_UNIX` only
  plus `nftables` UID rejection) and reaches `api.linear.app:443` exclusively
  through the UID-authenticated `ratatosk-egress-proxy` socket with a read-only
  credential.
- **Relay and reader boundary:** relay files carry bounded identifiers, counts,
  and allowlisted flags only. Readers reject symlinks, hardlinks, unexpected
  owners or modes, oversized files, and non-matching tokens before invoking
  `tmux set-option` via an argument vector with no shell.
- **Installer and state files:** `apply`, `doctor`, turn ledgers, and hook
  installers refuse symlinks and non-regular files and replace files atomically.
- **Agent CLI (`route`, `clear`, `scan`, `frame`, `hook`):** reads
  `LINEAR_API_KEY` from the caller's environment only, refuses HTTP redirects,
  caps response sizes, and strips control and bidirectional formatting
  characters from error and state output.
