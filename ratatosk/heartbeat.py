"""Watcher liveness: one fixed, bounded heartbeat file per relay directory.

A relay changes only when its lane changes, so its timestamp proves nothing about the
watcher. After each poll whose snapshot query succeeded, the watcher writes this file
into every relay directory. It names the lanes whose relays in that directory are
current after that poll. The reader and the start scan compare its timestamp with their
own clock and a configured bound, and look for their lane in the list.

The file carries a schema version, one UTC timestamp, and configured lane ids, nothing else.
"""

from __future__ import annotations

import os
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .common import DataError, canonical_json_bytes, is_plain_int, require_exact_keys, secure_read, strict_json_bytes
from .config import HEARTBEAT_NAME, LANE_RE
from .relay import UTC_TIMESTAMP_RE, utc_timestamp


HEARTBEAT_SCHEMA_VERSION = 1
# One directory holds at most the 32 route lanes and the diagnostics lane.
HEARTBEAT_MAX_LANES = 33
# 33 quoted ids of at most 32 bytes, their commas, and the fixed fields take 1222 bytes.
HEARTBEAT_MAX_BYTES = 2048
# The default bound spans this many poll intervals, so one failed poll normally stays
# inside it. A failed poll followed by a slow one can pass it; the next heartbeat heals that.
DEFAULT_POLLS = 3


def default_max_age(poll_interval_seconds: int) -> int:
    """Return the default staleness bound for a watcher poll interval."""
    return DEFAULT_POLLS * poll_interval_seconds


def heartbeat_path(relay_path: Path) -> Path:
    """Return the heartbeat that vouches for a relay: the fixed name in the same directory."""
    return relay_path.parent / HEARTBEAT_NAME


def make_heartbeat(now: datetime, lanes: Iterable[str]) -> bytes:
    """Serialise one heartbeat: the poll time and the lanes it vouches for."""
    value = {
        "lanes": sorted(set(lanes)),
        "polled_at": utc_timestamp(now),
        "schema_version": HEARTBEAT_SCHEMA_VERSION,
    }
    validate_heartbeat(value)
    return canonical_json_bytes(value)


def validate_heartbeat(value: object) -> tuple[datetime, frozenset[str]]:
    """Accept exactly the fixed schema; return the aware UTC timestamp and the lane ids."""
    root = require_exact_keys(value, {"schema_version", "polled_at", "lanes"}, "heartbeat")
    version = root["schema_version"]
    if not is_plain_int(version) or version != HEARTBEAT_SCHEMA_VERSION:
        raise DataError("heartbeat schema version is unsupported")
    polled_at = root["polled_at"]
    if not isinstance(polled_at, str) or UTC_TIMESTAMP_RE.fullmatch(polled_at) is None:
        raise DataError("heartbeat timestamp is invalid")
    try:
        parsed = datetime.strptime(polled_at, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise DataError("heartbeat timestamp is invalid") from exc
    lanes = root["lanes"]
    if (
        not isinstance(lanes, list)
        or len(lanes) > HEARTBEAT_MAX_LANES
        or any(not isinstance(lane, str) or LANE_RE.fullmatch(lane) is None for lane in lanes)
        or lanes != sorted(set(lanes))
    ):
        raise DataError("heartbeat lanes are invalid")
    return parsed.replace(tzinfo=timezone.utc), frozenset(lanes)


@dataclass(frozen=True)
class Liveness:
    """What the heartbeat says about the watcher and one lane.

    ``state`` is ``fresh``, ``stale`` (older than the bound), ``unlisted`` (recent, but it
    does not vouch for the lane), ``missing``, or ``invalid``. Only ``fresh`` vouches.
    ``polled_at`` is set for ``fresh``, ``stale`` and ``unlisted``.
    """

    state: str
    polled_at: datetime | None = None

    @property
    def fresh(self) -> bool:
        return self.state == "fresh"

    def note(self) -> str:
        """One bounded phrase built from fixed text and the validated timestamp."""
        if self.state in {"fresh", "stale", "unlisted"}:
            assert self.polled_at is not None
            when = self.polled_at.strftime("%Y-%m-%d %H:%M:%S UTC")
            if self.fresh:
                return f"watcher polled at {when}"
            if self.state == "unlisted":
                return f"watcher poll at {when} did not cover this lane"
            return f"watcher has not polled since {when}"
        if self.state == "missing":
            return "watcher has written no heartbeat"
        return "watcher heartbeat is invalid"


def check_heartbeat(
    directory: Path,
    *,
    lane_id: str,
    expected_uid: int,
    expected_gid: int,
    expected_mode: int,
    max_age_seconds: int,
    now: datetime,
) -> Liveness:
    """Read a relay directory's heartbeat with the relay metadata checks and judge it.

    ``PermissionError`` from the first lookup propagates: the caller may not enter this
    directory, which the start scan treats as another profile's relay.
    A timestamp more than the bound ahead of ``now`` is invalid, not fresh.
    A recent heartbeat that does not list ``lane_id`` is ``unlisted``: the running watcher
    does not know the lane, or the lane's relay in this directory is not current.
    """
    if now.tzinfo is None:
        raise ValueError("heartbeat clock must be timezone-aware")
    path = directory / HEARTBEAT_NAME
    try:
        os.lstat(path)
    except FileNotFoundError:
        return Liveness("missing")
    except PermissionError:
        raise
    except OSError:
        return Liveness("invalid")
    try:
        raw = secure_read(
            path,
            max_bytes=HEARTBEAT_MAX_BYTES,
            expected_uid=expected_uid,
            expected_gid=expected_gid,
            expected_mode=expected_mode,
        )
        polled_at, lanes = validate_heartbeat(
            strict_json_bytes(raw, max_bytes=HEARTBEAT_MAX_BYTES)
        )
    except DataError:
        return Liveness("invalid")
    age = now.astimezone(timezone.utc) - polled_at
    bound = timedelta(seconds=max_age_seconds)
    if age < -bound:
        return Liveness("invalid")
    if age > bound:
        return Liveness("stale", polled_at)
    if lane_id not in lanes:
        return Liveness("unlisted", polled_at)
    return Liveness("fresh", polled_at)
