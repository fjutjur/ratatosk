"""Poll configured Linear lanes and publish bounded token-only relay events."""

from __future__ import annotations

import argparse
import logging
import os
import re
import signal
import stat
import threading
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .common import (
    ConfigError,
    DataError,
    RatatoskError,
    atomic_write,
    canonical_json_bytes,
    secure_read,
    strict_json_bytes,
)
from .config import (
    HEARTBEAT_NAME,
    DiagnosticsConfig,
    LaneConfig,
    WatcherConfig,
    load_watcher_config,
)
from .heartbeat import HEARTBEAT_MAX_BYTES, make_heartbeat
from .linear import (
    ISSUE_IDENTIFIER_RE,
    LinearClient,
    LinearError,
    RateLimitTelemetry,
    parse_snapshot_response,
)
from .relay import (
    MAX_RELAY_ISSUES,
    VALIDATION_FLAGS,
    IssueEvent,
    make_relay_record,
    validate_relay,
)


LOGGER = logging.getLogger("ratatosk.watcher")
STATE_SCHEMA_VERSION = 3
LEGACY_STATE_SCHEMA_VERSIONS = frozenset({1, 2})
# State schemas 1 and 2 kept ask dates and these flags. Loading one drops them.
LEGACY_STATE_VALIDATION_FLAGS = frozenset(
    {
        "needs_missing",
        "needs_ambiguous",
        "ask_date_missing",
        "ask_date_invalid",
        "ask_date_ambiguous",
        "route_unconfigured",
    }
)


def _failure_reason(exc: BaseException) -> str:
    """Return a bounded journal token for a failed poll.

    Only LinearError text qualifies: Ratatosk builds it from fixed strings and
    validated configuration, never from a Linear response or a filesystem path.
    """
    if not isinstance(exc, LinearError):
        return "unspecified"
    token = re.sub(r"[^a-z0-9]+", "_", str(exc).lower()).strip("_")
    return token[:64] or "unspecified"


class RelayPublishError(RatatoskError):
    """No relay of a shared lane accepted the record."""


def _read_private_state(path: Path, max_bytes: int) -> object:
    if not path.exists():
        return {"schema_version": STATE_SCHEMA_VERSION, "lanes": {}}
    raw = secure_read(
        path,
        max_bytes=max_bytes,
        expected_uid=os.geteuid(),
        expected_gid=os.getegid(),
        expected_mode=0o600,
    )
    return strict_json_bytes(raw, max_bytes=max_bytes)


def _state_date(value: object, *, optional: bool = False) -> str | None:
    if value is None and optional:
        return None
    if not isinstance(value, str) or len(value) != 10:
        raise DataError("state date is invalid")
    try:
        parsed = date.fromisoformat(value)
    except ValueError as exc:
        raise DataError("state date is invalid") from exc
    if parsed.isoformat() != value:
        raise DataError("state date is not canonical")
    return value


def _new_lane_state() -> dict[str, Any]:
    return {
        "issues": {},
        "pending_record": None,
        "sequence": 0,
        "snapshot_initialized": True,
    }


def _relay_channels(
    config: WatcherConfig,
) -> tuple[LaneConfig | DiagnosticsConfig, ...]:
    if config.diagnostics is None:
        return config.lanes
    return (*config.lanes, config.diagnostics)


def _heartbeat_directories(
    config: WatcherConfig,
) -> tuple[tuple[Path, tuple[tuple[str, Path], ...]], ...]:
    """Map each relay directory, sorted, to the (lane id, relay path) pairs published into it."""
    directories: dict[Path, list[tuple[str, Path]]] = {}
    for lane in _relay_channels(config):
        for path in lane.relay_paths:
            if path.name == HEARTBEAT_NAME:
                raise ConfigError(f"lane {lane.id} relay path uses the heartbeat file name")
            directories.setdefault(path.parent, []).append((lane.id, path))
    return tuple((path, tuple(relays)) for path, relays in sorted(directories.items()))


def _relay_needs_snapshot(path: Path, max_bytes: int) -> bool:
    """Detect a missing/unsafe ephemeral relay without reading its contents."""
    try:
        metadata = os.stat(path, follow_symlinks=False)
    except FileNotFoundError:
        return True
    except OSError as exc:
        raise DataError("relay metadata could not be inspected") from exc
    return not (
        stat.S_ISREG(metadata.st_mode)
        and metadata.st_nlink == 1
        and metadata.st_uid == os.geteuid()
        and stat.S_IMODE(metadata.st_mode) == 0o640
        and 1 <= metadata.st_size <= max_bytes
    )


def _any_relay_needs_snapshot(paths: tuple[Path, ...], max_bytes: int) -> bool:
    if len(paths) == 1:
        return _relay_needs_snapshot(paths[0], max_bytes)
    for path in paths:
        try:
            if _relay_needs_snapshot(path, max_bytes):
                return True
        except DataError:
            # Publication to this relay fails and is logged; a snapshot keeps it complete.
            return True
    return False


def validate_state(raw: object, config: WatcherConfig) -> dict[str, Any]:
    if not isinstance(raw, dict) or set(raw) != {"schema_version", "lanes"}:
        raise DataError("state root is invalid")
    version = raw["schema_version"]
    if version not in {*LEGACY_STATE_SCHEMA_VERSIONS, STATE_SCHEMA_VERSION} or isinstance(
        version, bool
    ):
        raise DataError("state schema version is unsupported")
    lanes_raw = raw["lanes"]
    if not isinstance(lanes_raw, dict):
        raise DataError("state lanes are invalid")
    allowed = {lane.id: lane for lane in _relay_channels(config)}
    if not set(lanes_raw).issubset(allowed):
        raise DataError("state contains an unconfigured lane")
    lanes: dict[str, Any] = {}
    for lane_id, lane_config in allowed.items():
        lane_raw = lanes_raw.get(lane_id, _new_lane_state())
        expected_keys = {"issues", "pending_record", "sequence"}
        if version != 1 or lane_id not in lanes_raw:
            expected_keys.add("snapshot_initialized")
        if not isinstance(lane_raw, dict) or set(lane_raw) != expected_keys:
            raise DataError("lane state is invalid")
        snapshot_initialized = lane_raw.get("snapshot_initialized", False)
        if not isinstance(snapshot_initialized, bool):
            raise DataError("lane snapshot state is invalid")
        sequence = lane_raw["sequence"]
        if (
            not isinstance(sequence, int)
            or isinstance(sequence, bool)
            or not 0 <= sequence <= (2**63 - 1)
        ):
            raise DataError("lane state sequence is invalid")
        issues_raw = lane_raw["issues"]
        if not isinstance(issues_raw, dict) or len(issues_raw) > lane_config.issue_limit:
            raise DataError("lane state issue count is invalid")
        issues: dict[str, Any] = {}
        for identifier, issue_raw in issues_raw.items():
            if not isinstance(identifier, str) or ISSUE_IDENTIFIER_RE.fullmatch(identifier) is None:
                raise DataError("state issue identifier is invalid")
            if not isinstance(issue_raw, dict):
                raise DataError("state issue is invalid")
            if version in LEGACY_STATE_SCHEMA_VERSIONS:
                if set(issue_raw) != {
                    "ask_date",
                    "last_nudge_date",
                    "validation_flags",
                }:
                    raise DataError("state issue is invalid")
                ask_date = _state_date(issue_raw["ask_date"], optional=True)
                last_nudge = _state_date(issue_raw["last_nudge_date"], optional=True)
                legacy_flags = issue_raw["validation_flags"]
                if (
                    not isinstance(legacy_flags, list)
                    or any(
                        not isinstance(flag, str) or flag not in LEGACY_STATE_VALIDATION_FLAGS
                        for flag in legacy_flags
                    )
                    or legacy_flags != sorted(set(legacy_flags))
                ):
                    raise DataError("state validation flags are invalid")
                if "route_unconfigured" in legacy_flags and legacy_flags != [
                    "route_unconfigured"
                ]:
                    raise DataError("state unconfigured-route flag must be exclusive")
                if bool(legacy_flags) == (ask_date is not None):
                    raise DataError("state ask-date invariants failed")
                if last_nudge is not None:
                    unrouted = legacy_flags == ["route_unconfigured"]
                    if not unrouted and (
                        ask_date is None
                        or date.fromisoformat(last_nudge) <= date.fromisoformat(ask_date)
                    ):
                        raise DataError("state nudge date is invalid")
                flags = ["route_unconfigured"] if legacy_flags == [
                    "route_unconfigured"
                ] else []
            else:
                if set(issue_raw) != {"validation_flags"}:
                    raise DataError("state issue is invalid")
                flags = issue_raw["validation_flags"]
            if (
                not isinstance(flags, list)
                or any(not isinstance(flag, str) or flag not in VALIDATION_FLAGS for flag in flags)
                or flags != sorted(set(flags))
            ):
                raise DataError("state validation flags are invalid")
            if "route_unconfigured" in flags and flags != ["route_unconfigured"]:
                raise DataError("state unconfigured-route flag must be exclusive")
            issues[identifier] = {"validation_flags": list(flags)}
        pending = lane_raw["pending_record"]
        if pending is not None and version in LEGACY_STATE_SCHEMA_VERSIONS:
            # A legacy state owes a relay-schema-1 record, which no reader accepts.
            # Drop it: the lane publishes one full snapshot while it holds an issue.
            if not isinstance(pending, dict):
                raise DataError("legacy pending relay is invalid")
            pending = None
            snapshot_initialized = False
        if pending is not None:
            pending = validate_relay(pending, allowed_lane=lane_id)
            # Convert immutable validation products back to JSON-shaped values.
            pending = {
                **pending,
                "issues": [
                    {**issue, "validation_flags": list(issue["validation_flags"])}
                    for issue in pending["issues"]
                ],
            }
            if pending["sequence"] != sequence:
                raise DataError("pending relay sequence does not match state")
        lanes[lane_id] = {
            "issues": issues,
            "pending_record": pending,
            "sequence": sequence,
            "snapshot_initialized": snapshot_initialized,
        }
    return {"schema_version": STATE_SCHEMA_VERSION, "lanes": lanes}


def plan_transition(
    lane_id: str,
    lane_state: dict[str, Any],
    current: dict[str, Any],
    now: datetime,
    *,
    force_snapshot: bool = False,
    validation_flags: tuple[str, ...] = (),
) -> tuple[dict[str, object] | None, dict[str, Any]]:
    """Produce one bounded pending snapshot and the next minimal dedup state."""
    previous = lane_state["issues"]
    next_issues: dict[str, Any] = {}
    events: list[IssueEvent] = []
    current_events: list[IssueEvent] = []

    for identifier in sorted(current):
        old = previous.get(identifier)
        changed = old is None or (
            bool(validation_flags)
            and tuple(old["validation_flags"]) != validation_flags
        )
        current_event = IssueEvent(
            identifier=identifier,
            new=old is None,
            pending=True,
            validation_flags=validation_flags,
        )
        current_events.append(current_event)
        if changed:
            events.append(current_event)
        next_issues[identifier] = {"validation_flags": list(validation_flags)}

    for identifier in sorted(set(previous) - set(current)):
        old = previous[identifier]
        events.append(
            IssueEvent(
                identifier=identifier,
                new=False,
                pending=False,
                validation_flags=tuple(old["validation_flags"]),
            )
        )

    if len(events) > MAX_RELAY_ISSUES:
        raise DataError("transition exceeds the relay issue cap")
    next_state = {
        "issues": next_issues,
        "pending_record": None,
        "sequence": lane_state["sequence"],
        "snapshot_initialized": True,
    }
    snapshot_required = (
        force_snapshot or not lane_state["snapshot_initialized"]
    ) and bool(current_events)
    if not events and not snapshot_required:
        return None, next_state
    if lane_state["sequence"] >= (2**63 - 1):
        raise DataError("lane sequence is exhausted")
    sequence = lane_state["sequence"] + 1
    # Every new relay is a complete pending snapshot when work remains. A
    # clear-to-zero transition retains its removal events because a relay
    # requires at least one issue entry.
    record = make_relay_record(
        lane_id,
        sequence,
        now,
        current_events if current_events else events,
    )
    next_state["sequence"] = sequence
    next_state["pending_record"] = record
    return record, next_state


class Watcher:
    def __init__(
        self,
        config: WatcherConfig,
        *,
        client: LinearClient | None = None,
        now: Callable[[], datetime] | None = None,
    ) -> None:
        self.config = config
        self.client = client or LinearClient(
            config.linear_endpoint,
            proxy_socket=config.proxy_socket,
            team_ids=config.team_ids,
            token_file=config.token_file,
            authorization_scheme=config.authorization_scheme,
            timeout_seconds=config.request_timeout_seconds,
            response_max_bytes=config.response_max_bytes,
        )
        self.now = now or (lambda: datetime.now(timezone.utc))
        self.heartbeat_directories = _heartbeat_directories(config)
        # Relay paths whose write failed in the current poll; their heartbeat omits the lane.
        self._failed_relays: set[Path] = set()
        self.state = validate_state(
            _read_private_state(config.state_path, config.state_max_bytes),
            config,
        )

    def _save_state(self) -> None:
        raw = canonical_json_bytes(self.state)
        atomic_write(self.config.state_path, raw, mode=0o600, max_bytes=self.config.state_max_bytes)

    def _publish(self, lane: LaneConfig | DiagnosticsConfig, record: object) -> int:
        """Write one record to every relay of the lane and return the failed relay count.

        A shared lane has one relay per reader profile. One unwritable relay must not
        hide the record from the other profiles, so each failure is logged and the
        caller keeps the pending record for recovery. A total failure raises.
        """
        validated = validate_relay(record, allowed_lane=lane.id)
        serializable = {
            **validated,
            "issues": [
                {**issue, "validation_flags": list(issue["validation_flags"])}
                for issue in validated["issues"]
            ],
        }
        raw = canonical_json_bytes(serializable)
        # Relays live below an ephemeral write/execute-only publisher boundary.
        # The durable pending intent is fsynced before publication, so the relay
        # itself needs a file fsync and atomic rename but no parent-directory fsync.
        paths = lane.relay_paths
        if len(paths) == 1:
            atomic_write(
                paths[0],
                raw,
                mode=0o640,
                max_bytes=self.config.relay_max_bytes,
                fsync_parent=False,
            )
            return 0
        failed = 0
        for index, path in enumerate(paths, start=1):
            try:
                atomic_write(
                    path,
                    raw,
                    mode=0o640,
                    max_bytes=self.config.relay_max_bytes,
                    fsync_parent=False,
                )
            except (RatatoskError, OSError) as exc:
                failed += 1
                self._failed_relays.add(path)
                LOGGER.error(
                    "relay_publish_failed lane=%s relay=%d/%d class=%s",
                    lane.id,
                    index,
                    len(paths),
                    type(exc).__name__,
                )
        if failed == len(paths):
            raise RelayPublishError(f"lane {lane.id} has no writable relay")
        return failed

    def _recover_pending(self, lane: LaneConfig | DiagnosticsConfig) -> None:
        lane_state = self.state["lanes"][lane.id]
        pending = lane_state["pending_record"]
        if pending is None:
            return
        if self._publish(lane, pending):
            # The other relays are current; the failed ones stay owed this record.
            return
        lane_state["pending_record"] = None
        self._save_state()
        LOGGER.info(
            "relay_recovered lane=%s sequence=%d issue_count=%d",
            lane.id,
            pending["sequence"],
            pending["issue_count"],
        )

    def _fetch_snapshot(
        self,
    ) -> tuple[dict[str, dict[str, Any]], RateLimitTelemetry]:
        response = self.client.query_snapshot(
            self.config.lanes,
            self.config.label_prefix,
            self.config.snapshot_issue_limit,
            discover_unrouted=self.config.diagnostics is not None,
            route_host=self.config.route_host,
        )
        current = parse_snapshot_response(
            response.payload,
            self.config.lanes,
            self.config.label_prefix,
            self.config.team_ids,
            self.config.snapshot_issue_limit,
            self.config.diagnostics,
            route_host=self.config.route_host,
        )
        return current, response.telemetry

    def _apply_channel(
        self,
        lane: LaneConfig | DiagnosticsConfig,
        current: dict[str, Any],
    ) -> int:
        now = self.now()
        if now.tzinfo is None:
            raise DataError("watcher clock returned a naive timestamp")
        previous_state = self.state["lanes"][lane.id]
        owed = previous_state["pending_record"]
        record, next_state = plan_transition(
            lane.id,
            previous_state,
            current,
            now,
            # A partially published record is still the complete current state, and
            # recovery republishes it to every relay, so it needs no forced snapshot.
            force_snapshot=owed is None
            and _any_relay_needs_snapshot(
                lane.relay_paths,
                self.config.relay_max_bytes,
            ),
            validation_flags=("route_unconfigured",)
            if isinstance(lane, DiagnosticsConfig)
            else (),
        )
        if record is None:
            next_state["pending_record"] = owed
        self.state["lanes"][lane.id] = next_state
        if record is None:
            if next_state != previous_state:
                self._save_state()
            return 0
        # Persist intent before publication. Recovery republishes the same sequence;
        # the reader's receipt state makes that retry idempotent.
        self._save_state()
        if not self._publish(lane, record):
            next_state["pending_record"] = None
            self._save_state()
        if isinstance(lane, DiagnosticsConfig):
            if current:
                self._log_unrouted(current)
            else:
                LOGGER.info("unrouted_routes cleared=yes")
        return record["issue_count"]  # type: ignore[return-value]

    def _log_unrouted(self, current: dict[str, Any]) -> None:
        tokens = sorted(
            {
                token
                for issue in current.values()
                for token in issue.unrouted_tokens
            }
        )
        visible = tokens[:32]
        token_list = ",".join(visible) if visible else "-"
        invalid_count = sum(issue.has_invalid_route_label for issue in current.values())
        LOGGER.warning(
            "unrouted_routes issue_count=%d tokens=%s omitted_tokens=%d "
            "invalid_label_issues=%d action=configure_lane_and_reader_destination",
            len(current),
            token_list,
            len(tokens) - len(visible),
            invalid_count,
        )

    def poll_lane(self, lane: LaneConfig | DiagnosticsConfig) -> int:
        """Poll one combined snapshot and apply only one lane for diagnostics."""
        self._recover_pending(lane)
        current, _telemetry = self._fetch_snapshot()
        return self._apply_channel(lane, current[lane.id])

    def _write_heartbeats(self, failed_lanes: set[str]) -> int:
        """Write each relay directory's heartbeat and return the failure count.

        A heartbeat lists the lanes whose relays in its directory are current after this
        poll. A lane that failed, or whose write into that directory failed, is left out,
        so its readers see it unvouched while the other lanes stay fresh. Runs after
        publication and never blocks it.
        """
        now = self.now()
        if now.tzinfo is None:
            LOGGER.error("heartbeat_failed directory=all class=ValueError")
            return 1
        failures = 0
        total = len(self.heartbeat_directories)
        for index, (directory, relays) in enumerate(self.heartbeat_directories, start=1):
            published = {lane_id for lane_id, _path in relays}
            unvouched = failed_lanes | {
                lane_id for lane_id, path in relays if path in self._failed_relays
            }
            vouched = published - unvouched
            if vouched != published:
                LOGGER.warning(
                    "heartbeat_partial directory=%d/%d omitted_lanes=%d",
                    index,
                    total,
                    len(published) - len(vouched),
                )
            try:
                atomic_write(
                    directory / HEARTBEAT_NAME,
                    make_heartbeat(now, vouched),
                    mode=0o640,
                    max_bytes=HEARTBEAT_MAX_BYTES,
                    fsync_parent=False,
                )
            except (RatatoskError, OSError) as exc:
                if vouched != published:
                    # A relay failure in this directory is already counted and logged;
                    # an unwritable directory fails the heartbeat for the same reason.
                    continue
                failures += 1
                LOGGER.error(
                    "heartbeat_failed directory=%d/%d class=%s",
                    index,
                    total,
                    type(exc).__name__,
                )
        return failures

    def poll_once(self) -> int:
        failures = 0
        failed_lanes: set[str] = set()
        self._failed_relays.clear()
        available: list[LaneConfig | DiagnosticsConfig] = []
        for lane in _relay_channels(self.config):
            try:
                self._recover_pending(lane)
                available.append(lane)
            except (RatatoskError, OSError) as exc:
                failures += 1
                failed_lanes.add(lane.id)
                LOGGER.error("recovery_failed lane=%s class=%s", lane.id, type(exc).__name__)
        try:
            current, telemetry = self._fetch_snapshot()
        except (RatatoskError, OSError) as exc:
            LOGGER.error(
                "poll_failed scope=snapshot class=%s reason=%s",
                type(exc).__name__,
                _failure_reason(exc),
            )
            return failures + 1
        LOGGER.info(
            "poll_snapshot_ok requests=1 lanes=%d request_remaining=%d complexity=%d "
            "complexity_remaining=%d",
            len(self.config.lanes),
            telemetry.requests_remaining
            if telemetry.requests_remaining is not None
            else -1,
            telemetry.complexity if telemetry.complexity is not None else -1,
            telemetry.complexity_remaining
            if telemetry.complexity_remaining is not None
            else -1,
        )
        for lane in available:
            try:
                emitted = self._apply_channel(lane, current[lane.id])
                LOGGER.info("poll_ok lane=%s emitted=%d", lane.id, emitted)
                if self.state["lanes"][lane.id]["pending_record"] is not None:
                    # A shared lane still owes its record to at least one relay. The
                    # failed relays are recorded; without one, distrust the whole lane.
                    failures += 1
                    if not any(path in self._failed_relays for path in lane.relay_paths):
                        failed_lanes.add(lane.id)
            except (RatatoskError, OSError) as exc:
                failures += 1
                failed_lanes.add(lane.id)
                LOGGER.error(
                    "poll_failed lane=%s class=%s reason=%s",
                    lane.id,
                    type(exc).__name__,
                    _failure_reason(exc),
                )
        return failures + self._write_heartbeats(failed_lanes)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Poll Linear baton lanes into bounded relay files")
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument(
        "--once",
        action="store_true",
        help="poll one combined snapshot, apply each lane, and exit",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s %(message)s")
    try:
        config = load_watcher_config(args.config)
        watcher = Watcher(config)
    except (RatatoskError, OSError) as exc:
        LOGGER.error("startup_failed class=%s", type(exc).__name__)
        return 2
    if args.once:
        return 1 if watcher.poll_once() else 0

    stopped = threading.Event()

    def stop(_signum: int, _frame: object) -> None:
        stopped.set()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    while not stopped.is_set():
        watcher.poll_once()
        stopped.wait(config.poll_interval_seconds)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
