"""Strict configuration models for Ratatosk's two privilege domains."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .common import (
    SNAPSHOT_ISSUE_MAX,
    ConfigError,
    DataError,
    is_plain_int,
    load_trusted_config,
    require_exact_keys,
)


# Schema 8 reads endpoint labels only. One lane publishes identical relays to one or
# more reader profiles. The installer renders this file; no host writes it by hand.
WATCHER_SCHEMA_VERSION = 8
MAX_LANE_RELAYS = 16
READER_SCHEMA_VERSION = 2
LANE_RE = re.compile(r"[a-z0-9](?:[a-z0-9_-]{0,30}[a-z0-9])?\Z")
ROUTE_HOST_RE = re.compile(r"[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?\Z")
UUID_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-5][0-9a-fA-F]{3}-"
    r"[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}\Z"
)
ACCOUNT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}\Z")
SESSION_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9_.-]{0,62}[A-Za-z0-9])?\Z")
SOCKET_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9_.-]{0,62}[A-Za-z0-9])?\Z")
# The watcher's liveness file in each relay directory. A lane id never starts
# with "_" (LANE_RE), so no generated relay name collides with it.
HEARTBEAT_NAME = "_heartbeat.json"
# The reader's staleness bound: two polls at the shortest interval, up to one day.
HEARTBEAT_MAX_AGE_MIN = 120
HEARTBEAT_MAX_AGE_MAX = 86400


@dataclass(frozen=True)
class LaneConfig:
    id: str
    relay_paths: tuple[Path, ...]
    issue_limit: int


@dataclass(frozen=True)
class DiagnosticsConfig:
    id: str
    relay_path: Path
    issue_limit: int

    @property
    def relay_paths(self) -> tuple[Path, ...]:
        return (self.relay_path,)


@dataclass(frozen=True)
class WatcherConfig:
    linear_endpoint: str
    proxy_socket: Path
    team_ids: tuple[str, ...]
    token_file: Path
    authorization_scheme: str
    label_prefix: str
    route_host: str
    snapshot_issue_limit: int
    poll_interval_seconds: int
    request_timeout_seconds: int
    response_max_bytes: int
    state_path: Path
    state_max_bytes: int
    relay_max_bytes: int
    lanes: tuple[LaneConfig, ...]
    diagnostics: DiagnosticsConfig | None = None


@dataclass(frozen=True)
class TmuxDelivery:
    binary: Path
    session: str
    socket_name: str | None
    socket_directory: Path | None
    timeout_seconds: int


@dataclass(frozen=True)
class LogDelivery:
    path: Path
    expected_owner: str
    expected_group: str
    expected_mode: int
    max_bytes: int


@dataclass(frozen=True)
class ReaderLaneConfig:
    id: str
    relay_path: Path
    expected_owner: str
    expected_group: str
    expected_mode: int
    receipt_path: Path
    delivery: TmuxDelivery | LogDelivery


@dataclass(frozen=True)
class ReaderConfig:
    relay_max_bytes: int
    receipt_max_bytes: int
    lanes: dict[str, ReaderLaneConfig]
    # None: the configuration names no bound, and the reader ignores the heartbeat.
    heartbeat_max_age_seconds: int | None = None


def config_object(value: object, expected: set[str], where: str) -> dict[str, Any]:
    try:
        return require_exact_keys(value, expected, where)
    except DataError as exc:
        raise ConfigError(str(exc)) from exc


def bounded_integer(value: object, low: int, high: int, where: str) -> int:
    if not is_plain_int(value) or not low <= value <= high:
        raise ConfigError(f"{where} is outside allowed bounds")
    return value


def matched_text(value: object, pattern: re.Pattern[str], where: str) -> str:
    if not isinstance(value, str) or pattern.fullmatch(value) is None:
        raise ConfigError(f"{where} is invalid")
    return value


def validate_label_prefix(value: object) -> str:
    if not isinstance(value, str) or not 1 <= len(value.encode("utf-8")) <= 64:
        raise ConfigError("label prefix is invalid")
    if any(unicodedata.category(character).startswith("C") for character in value):
        raise ConfigError("label prefix contains a control character")
    return value


def validate_linear_endpoint(value: object) -> str:
    if not isinstance(value, str):
        raise ConfigError("linear endpoint is invalid")
    parsed = urlsplit(value)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or not parsed.path
    ):
        raise ConfigError("linear endpoint must be a credential-free HTTPS URL")
    return value


def absolute_path(value: object, where: str) -> Path:
    if not isinstance(value, str) or not value or "\x00" in value:
        raise ConfigError(f"{where} is invalid")
    path = Path(value)
    if not path.is_absolute() or ".." in path.parts:
        raise ConfigError(f"{where} must be an absolute normalized path")
    return path


def _mode(value: object, where: str) -> int:
    if not isinstance(value, str) or re.fullmatch(r"0[0-7]{3}", value) is None:
        raise ConfigError(f"{where} is not an octal mode")
    mode = int(value, 8)
    if mode & 0o027:
        raise ConfigError(f"{where} permits unsafe group/other access")
    return mode


def validate_team_ids(value: object, source: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not 1 <= len(value) <= 32:
        raise ConfigError(f"{source} team ids must contain 1 to 32 entries")
    team_ids = tuple(
        matched_text(item, UUID_RE, f"team id {index}")
        for index, item in enumerate(value)
    )
    if len(set(team_ids)) != len(team_ids):
        raise ConfigError(f"{source} team ids must be unique")
    return team_ids


def load_watcher_config(path: Path) -> WatcherConfig:
    value = load_trusted_config(path)
    if not isinstance(value, dict):
        raise ConfigError("watcher config must be an object")
    version = value.get("schema_version")
    if not is_plain_int(version) or version != WATCHER_SCHEMA_VERSION:
        raise ConfigError("watcher config schema version is unsupported")
    raw = config_object(
        value,
        {
            "schema_version",
            "linear_endpoint",
            "proxy_socket",
            "team_ids",
            "token_file",
            "authorization_scheme",
            "label_prefix",
            "route_host",
            "snapshot_issue_limit",
            "poll_interval_seconds",
            "request_timeout_seconds",
            "response_max_bytes",
            "state_path",
            "state_max_bytes",
            "relay_max_bytes",
            "lanes",
            "diagnostics",
        },
        "watcher config",
    )

    endpoint = validate_linear_endpoint(raw["linear_endpoint"])

    prefix = validate_label_prefix(raw["label_prefix"])
    route_host = matched_text(raw["route_host"], ROUTE_HOST_RE, "route host")
    team_ids = validate_team_ids(raw["team_ids"], "watcher")
    token_file = absolute_path(raw["token_file"], "credential file")
    authorization_scheme = raw["authorization_scheme"]
    if authorization_scheme not in {"api_key", "bearer"}:
        raise ConfigError("authorization scheme is invalid")
    lanes_raw = raw["lanes"]
    if not isinstance(lanes_raw, list) or not 1 <= len(lanes_raw) <= 32:
        raise ConfigError("watcher lanes must contain 1 to 32 entries")
    lanes: list[LaneConfig] = []
    ids: set[str] = set()
    relay_paths: set[Path] = set()
    for index, item in enumerate(lanes_raw):
        lane_raw = config_object(
            item,
            {"id", "relay_paths", "issue_limit"},
            f"lane {index}",
        )
        lane_id = matched_text(lane_raw["id"], LANE_RE, f"lane {index} id")
        label = f"{prefix}{lane_id}@{route_host}"
        if len(label.encode("utf-8")) > 128:
            raise ConfigError("composed lane label exceeds its cap")
        if lane_id in ids:
            raise ConfigError("lane ids must be unique")
        ids.add(lane_id)
        relay_values = lane_raw["relay_paths"]
        if not isinstance(relay_values, list) or not 1 <= len(relay_values) <= MAX_LANE_RELAYS:
            raise ConfigError(
                f"lane {lane_id} relay paths must contain 1 to {MAX_LANE_RELAYS} entries"
            )
        lane_relays: list[Path] = []
        for relay_value in relay_values:
            relay_path = absolute_path(relay_value, f"lane {lane_id} relay path")
            if relay_path in relay_paths:
                raise ConfigError("relay paths must be unique")
            relay_paths.add(relay_path)
            lane_relays.append(relay_path)
        lanes.append(
            LaneConfig(
                id=lane_id,
                relay_paths=tuple(lane_relays),
                issue_limit=bounded_integer(lane_raw["issue_limit"], 1, 50, "issue limit"),
            )
        )

    snapshot_issue_limit = bounded_integer(
        raw["snapshot_issue_limit"],
        1,
        SNAPSHOT_ISSUE_MAX,
        "snapshot issue limit",
    )
    if any(lane.issue_limit > snapshot_issue_limit for lane in lanes):
        raise ConfigError("lane issue limit exceeds the snapshot issue limit")

    diagnostics: DiagnosticsConfig | None = None
    diagnostics_value = raw["diagnostics"]
    if diagnostics_value is not None:
        diagnostics_raw = config_object(
            diagnostics_value,
            {"id", "relay_path", "issue_limit"},
            "diagnostics",
        )
        diagnostics_id = matched_text(diagnostics_raw["id"], LANE_RE, "diagnostics id")
        diagnostics_path = absolute_path(
            diagnostics_raw["relay_path"],
            "diagnostics relay path",
        )
        diagnostics_limit = bounded_integer(
            diagnostics_raw["issue_limit"],
            1,
            50,
            "diagnostics issue limit",
        )
        if diagnostics_id in ids:
            raise ConfigError("diagnostics id collides with a route lane")
        if diagnostics_path in relay_paths:
            raise ConfigError("diagnostics relay path collides with a route lane")
        if diagnostics_limit > snapshot_issue_limit:
            raise ConfigError("diagnostics issue limit exceeds the snapshot issue limit")
        diagnostics = DiagnosticsConfig(
            id=diagnostics_id,
            relay_path=diagnostics_path,
            issue_limit=diagnostics_limit,
        )

    return WatcherConfig(
        linear_endpoint=endpoint,
        proxy_socket=absolute_path(raw["proxy_socket"], "proxy socket"),
        team_ids=team_ids,
        token_file=token_file,
        authorization_scheme=authorization_scheme,
        label_prefix=prefix,
        route_host=route_host,
        snapshot_issue_limit=snapshot_issue_limit,
        poll_interval_seconds=bounded_integer(
            raw["poll_interval_seconds"], 60, 300, "poll interval"
        ),
        request_timeout_seconds=bounded_integer(
            raw["request_timeout_seconds"], 1, 30, "request timeout"
        ),
        response_max_bytes=bounded_integer(
            raw["response_max_bytes"], 65536, 4 * 1024 * 1024, "response cap"
        ),
        state_path=absolute_path(raw["state_path"], "state path"),
        state_max_bytes=bounded_integer(
            raw["state_max_bytes"], 4096, 1024 * 1024, "state cap"
        ),
        relay_max_bytes=bounded_integer(
            raw["relay_max_bytes"], 1024, 65536, "relay cap"
        ),
        lanes=tuple(lanes),
        diagnostics=diagnostics,
    )


def _tmux_connection(
    raw: object,
) -> tuple[Path, str | None, Path | None, int] | None:
    if raw is None:
        return None
    item = config_object(
        raw,
        {"binary", "socket_name", "socket_directory", "timeout_seconds"},
        "reader tmux connection",
    )
    binary = absolute_path(item["binary"], "tmux binary")
    if binary.name != "tmux":
        raise ConfigError("tmux delivery binary must be named tmux")
    socket_name = item["socket_name"]
    if socket_name is not None:
        socket_name = matched_text(socket_name, SOCKET_RE, "tmux socket name")
    socket_directory = item["socket_directory"]
    if socket_directory is not None:
        socket_directory = absolute_path(socket_directory, "tmux socket directory")
    return (
        binary,
        socket_name,
        socket_directory,
        bounded_integer(item["timeout_seconds"], 1, 15, "tmux timeout"),
    )


def _delivery(
    raw: object,
    lane_id: str,
    tmux_connection: tuple[Path, str | None, Path | None, int] | None,
) -> TmuxDelivery | LogDelivery:
    if not isinstance(raw, dict) or not isinstance(raw.get("type"), str):
        raise ConfigError(f"lane {lane_id} delivery is invalid")
    if raw["type"] == "tmux":
        item = config_object(raw, {"type", "session"}, f"lane {lane_id} tmux delivery")
        if tmux_connection is None:
            raise ConfigError(f"lane {lane_id} requires a tmux connection")
        binary, socket_name, socket_directory, timeout_seconds = tmux_connection
        session = matched_text(item["session"], SESSION_RE, f"lane {lane_id} session")
        return TmuxDelivery(
            binary=binary,
            session=session,
            socket_name=socket_name,
            socket_directory=socket_directory,
            timeout_seconds=timeout_seconds,
        )
    if raw["type"] == "log":
        item = config_object(
            raw,
            {"type", "path", "expected_owner", "expected_group", "expected_mode", "max_bytes"},
            f"lane {lane_id} log delivery",
        )
        return LogDelivery(
            path=absolute_path(item["path"], f"lane {lane_id} log path"),
            expected_owner=matched_text(item["expected_owner"], ACCOUNT_RE, "log owner"),
            expected_group=matched_text(item["expected_group"], ACCOUNT_RE, "log group"),
            expected_mode=_mode(item["expected_mode"], "log mode"),
            max_bytes=bounded_integer(item["max_bytes"], 4096, 16 * 1024 * 1024, "log cap"),
        )
    raise ConfigError(f"lane {lane_id} delivery type is not allowlisted")


def load_reader_config(path: Path) -> ReaderConfig:
    value = load_trusted_config(path)
    expected = {"schema_version", "relay_max_bytes", "receipt_max_bytes", "tmux", "lanes"}
    if isinstance(value, dict) and "heartbeat_max_age_seconds" in value:
        # Optional: without it the reader and the start scan ignore the watcher heartbeat.
        expected.add("heartbeat_max_age_seconds")
    raw = config_object(value, expected, "reader config")
    if not is_plain_int(raw["schema_version"]) or raw["schema_version"] != READER_SCHEMA_VERSION:
        raise ConfigError("reader config schema version is unsupported")
    lanes_raw = raw["lanes"]
    if not isinstance(lanes_raw, dict) or not 1 <= len(lanes_raw) <= 32:
        raise ConfigError("reader lanes must contain 1 to 32 entries")
    lanes: dict[str, ReaderLaneConfig] = {}
    relay_paths: set[Path] = set()
    receipt_paths: set[Path] = set()
    log_paths: set[Path] = set()
    tmux_targets: set[tuple[Path, str | None, Path | None, str]] = set()
    tmux_connection = _tmux_connection(raw["tmux"])
    for lane_id, item in lanes_raw.items():
        lane_id = matched_text(lane_id, LANE_RE, "reader lane id")
        lane_raw = config_object(
            item,
            {
                "relay_path",
                "expected_owner",
                "expected_group",
                "expected_mode",
                "receipt_path",
                "delivery",
            },
            f"reader lane {lane_id}",
        )
        relay_path = absolute_path(lane_raw["relay_path"], f"lane {lane_id} relay path")
        if relay_path.name == HEARTBEAT_NAME:
            raise ConfigError(f"lane {lane_id} relay path uses the heartbeat file name")
        receipt_path = absolute_path(lane_raw["receipt_path"], f"lane {lane_id} receipt path")
        if relay_path in relay_paths or receipt_path in receipt_paths:
            raise ConfigError("reader relay and receipt paths must be unique")
        relay_paths.add(relay_path)
        receipt_paths.add(receipt_path)
        delivery = _delivery(lane_raw["delivery"], lane_id, tmux_connection)
        if isinstance(delivery, LogDelivery):
            if delivery.path in log_paths:
                raise ConfigError("log delivery paths must be unique")
            log_paths.add(delivery.path)
        else:
            target = (
                delivery.binary,
                delivery.socket_name,
                delivery.socket_directory,
                delivery.session,
            )
            if target in tmux_targets:
                raise ConfigError("tmux delivery targets must be unique")
            tmux_targets.add(target)
        lanes[lane_id] = ReaderLaneConfig(
            id=lane_id,
            relay_path=relay_path,
            expected_owner=matched_text(lane_raw["expected_owner"], ACCOUNT_RE, "relay owner"),
            expected_group=matched_text(lane_raw["expected_group"], ACCOUNT_RE, "relay group"),
            expected_mode=_mode(lane_raw["expected_mode"], "relay mode"),
            receipt_path=receipt_path,
            delivery=delivery,
        )
    heartbeat_max_age: int | None = None
    if "heartbeat_max_age_seconds" in raw:
        heartbeat_max_age = bounded_integer(
            raw["heartbeat_max_age_seconds"],
            HEARTBEAT_MAX_AGE_MIN,
            HEARTBEAT_MAX_AGE_MAX,
            "heartbeat max age",
        )
    return ReaderConfig(
        relay_max_bytes=bounded_integer(raw["relay_max_bytes"], 1024, 65536, "relay cap"),
        receipt_max_bytes=bounded_integer(raw["receipt_max_bytes"], 256, 4096, "receipt cap"),
        lanes=lanes,
        heartbeat_max_age_seconds=heartbeat_max_age,
    )
