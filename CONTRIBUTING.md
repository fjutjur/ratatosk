# Contributing

Ratatosk is intentionally small and auditable. Changes must preserve its runtime
and security boundaries.

## Core invariants

- **Python 3 standard library only.** Do not add third-party runtime or test
  dependencies, virtual environments, package managers, or build steps.
- **Read-only watcher.** `ratatosk/watcher.py` and `ratatosk/linear.py` execute
  Linear GraphQL queries only and must never import `ratatosk/agent.py` or
  `ratatosk/agent_linear.py`.
- **Untrusted Linear and relay bytes.** Never relay issue titles, comments,
  `Needs:` prose, terminal control characters, tmux format fragments, or
  credentials. Fail closed on unexpected keys, types, sizes, ownership, modes,
  symlinks, pagination, or overflow.
- **Write-only tmux boundary.** The watcher never touches tmux. The reader only
  calls `set-option` via an explicit argument vector for `@ratatosk_pending` and
  its fixed `@ratatosk_*` layout options on configured exact sessions. Never use
  `send-keys`, pane capture, `show-options`, `list-*`, `eval`, `source`, or
  shell interpolation.
- **Configurable assumptions.** Never hardcode workspace IDs, team names, host
  names, Unix users, label prefixes, or time zones as built-in defaults.

## Running the tests

Run the unit suite before every commit:

```console
$ PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
```

To run the optional real-tmux integration tests as well (which create and clean
up sessions strictly on the isolated socket `tmux -L ratatosk-test`, never on
the default tmux server):

```console
$ PYTHONDONTWRITEBYTECODE=1 RATATOSK_TMUX_INTEGRATION=1 \
    python3 -m unittest discover -s tests -v
```

All Linear responses in tests must use local fixtures or mocks; tests must never
contact `api.linear.app` or hold real credentials.

## Pull requests and commits

- Keep each patch focused on one concern and include regression tests under
  `tests/`.
- Write plain, factual commit messages and documentation without slogans, host
  names, or private workspace identifiers.
- Contributions are submitted under the [Apache License 2.0](LICENSE).
