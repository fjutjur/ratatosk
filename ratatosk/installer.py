"""Agent-first, non-interactive Ratatosk installation planning."""

from __future__ import annotations

import argparse
import grp
import hashlib
import os
import pwd
import re
import stat
import sys
import tempfile
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from .common import ConfigError, DataError, RatatoskError, atomic_write, canonical_json_bytes
from .common import SNAPSHOT_ISSUE_MAX, load_trusted_config
from .config import (
    ACCOUNT_RE,
    HEARTBEAT_MAX_AGE_MAX,
    WATCHER_SCHEMA_VERSION,
    LANE_RE,
    ROUTE_HOST_RE,
    SESSION_RE,
    SOCKET_RE,
    UUID_RE,
    absolute_path,
    bounded_integer,
    config_object,
    load_reader_config,
    load_watcher_config,
    matched_text,
    validate_label_prefix,
    validate_linear_endpoint,
)
from .egress_proxy import HOST_RE
from .heartbeat import default_max_age
from .protocol import (
    DISPLAY_ZONE_DEFAULT,
    RECEIPT_INPUT_MAX_BYTES,
    display_zone,
    protocol_result,
    receipt_result,
    release_identity,
)


MANIFEST_SCHEMA_VERSION = 2
# The last release that reads install-manifest schema 1 and shared labels. A host on
# either one upgrades to it first.
MIGRATION_RELEASE = "1.9.2"
OUTPUT_SCHEMA_VERSION = 1
MAX_MANIFEST_BYTES = 262144
MAX_EXISTING_ARTIFACT_BYTES = 4 * 1024 * 1024
PLATFORM = "systemd-linux"
SERVICE_USER = "ratatosk"
SERVICE_GROUP = "ratatosk"
EGRESS_USER = "ratatosk-egress"
SYSTEM_ROOT = Path("/")
MODE_RE = re.compile(r"0[0-7]{3}\Z")
INSTALL_PATH_RE = re.compile(r"/(?:[A-Za-z0-9_.@+-]+/)*[A-Za-z0-9_.@+-]+\Z")
PEER_ENDPOINT_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}@[a-z0-9][a-z0-9._-]{0,63}\Z")
DOC_FILES = (
    "INSTALLING.md",
    "PATTERN.md",
    "PROTOCOL.md",
    "PROVISIONING.md",
    "SPEC.md",
    "install-manifest-v2.schema.json",
    "relay-v2.schema.json",
)
# Files that an earlier release installed and this release no longer ships. An apply
# copies each one that is still present into the rollback directory, then removes it.
RETIRED_FILES = tuple(
    Path(f"{directory}/{name}")
    for directory in ("/usr/local/lib/ratatosk/docs", "/usr/local/share/doc/ratatosk")
    for name in ("IDENTITY.md", "install-manifest-v1.schema.json", "relay-v1.schema.json")
)


@dataclass(frozen=True)
class InstallLane:
    id: str
    issue_limit: int
    delivery: dict[str, object]
    ringable: bool = True


@dataclass(frozen=True)
class ReaderProfile:
    id: str
    user: str
    group: str
    home: Path
    tmux: dict[str, object] | None
    lanes: tuple[InstallLane, ...]


@dataclass(frozen=True)
class InstallDiagnostics:
    id: str
    profile_id: str
    issue_limit: int
    delivery: dict[str, object]


@dataclass(frozen=True)
class InstallManifest:
    credential_source_path: Path
    linear_endpoint: str
    authorization_scheme: str
    team_ids: tuple[str, ...]
    label_prefix: str
    route_host: str
    snapshot_issue_limit: int
    poll_interval_seconds: int
    request_timeout_seconds: int
    response_max_bytes: int
    state_max_bytes: int
    relay_max_bytes: int
    receipt_max_bytes: int
    reader_profiles: tuple[ReaderProfile, ...]
    diagnostics: InstallDiagnostics | None
    peer_endpoints: tuple[str, ...] = ()
    display_time_zone: str = DISPLAY_ZONE_DEFAULT
    # How old the watcher heartbeat may grow before readers and start scans call it stale.
    heartbeat_max_age_seconds: int | None = None


@dataclass(frozen=True)
class Artifact:
    path: Path
    content: bytes
    mode: int
    owner: str
    group: str


def _absolute_path(value: object, where: str) -> Path:
    path = absolute_path(value, where)
    if (
        str(path) != value
        or path == SYSTEM_ROOT
        or INSTALL_PATH_RE.fullmatch(value) is None
    ):
        raise ConfigError(f"{where} must be an absolute normalized non-root path")
    return path


def _mode(value: object, where: str) -> str:
    if not isinstance(value, str) or MODE_RE.fullmatch(value) is None:
        raise ConfigError(f"{where} is not an octal mode")
    mode = int(value, 8)
    if mode & 0o027:
        raise ConfigError(f"{where} permits unsafe group or other access")
    return value


def _parse_tmux(value: object, profile_id: str) -> dict[str, object] | None:
    if value is None:
        return None
    raw = config_object(
        value,
        {"binary", "socket_name", "socket_directory", "timeout_seconds"},
        f"reader profile {profile_id} tmux",
    )
    binary = _absolute_path(raw["binary"], f"reader profile {profile_id} tmux binary")
    if binary.name != "tmux":
        raise ConfigError("tmux delivery binary must be named tmux")
    socket_name = raw["socket_name"]
    if socket_name is not None:
        socket_name = matched_text(socket_name, SOCKET_RE, "tmux socket name")
    socket_directory = raw["socket_directory"]
    if socket_directory is not None:
        socket_directory = str(_absolute_path(socket_directory, "tmux socket directory"))
    return {
        "binary": str(binary),
        "socket_name": socket_name,
        "socket_directory": socket_directory,
        "timeout_seconds": bounded_integer(raw["timeout_seconds"], 1, 15, "tmux timeout"),
    }


def _parse_delivery(
    value: object,
    lane_id: str,
    tmux: dict[str, object] | None,
) -> dict[str, object]:
    if not isinstance(value, dict) or not isinstance(value.get("type"), str):
        raise ConfigError(f"lane {lane_id} delivery is invalid")
    if value["type"] == "tmux":
        raw = config_object(value, {"type", "session"}, f"lane {lane_id} tmux delivery")
        if tmux is None:
            raise ConfigError(f"lane {lane_id} requires a tmux connection")
        return {
            "type": "tmux",
            "session": matched_text(raw["session"], SESSION_RE, f"lane {lane_id} session"),
        }
    if value["type"] == "log":
        raw = config_object(
            value,
            {"type", "path", "expected_mode", "max_bytes"},
            f"lane {lane_id} log delivery",
        )
        return {
            "type": "log",
            "path": str(_absolute_path(raw["path"], f"lane {lane_id} log path")),
            "expected_mode": _mode(raw["expected_mode"], f"lane {lane_id} log mode"),
            "max_bytes": bounded_integer(raw["max_bytes"], 4096, 16 * 1024 * 1024, "log cap"),
        }
    raise ConfigError(f"lane {lane_id} delivery type is not allowlisted")


def _peer_endpoints(value: object, route_host: str) -> tuple[str, ...]:
    if not isinstance(value, list) or len(value) > 128:
        raise ConfigError("peer endpoints must be a list of at most 128 entries")
    peers: list[str] = []
    for item in value:
        if not isinstance(item, str) or PEER_ENDPOINT_RE.fullmatch(item) is None:
            raise ConfigError("peer endpoint must look like team@host")
        if item.split("@", 1)[1] == route_host:
            raise ConfigError("peer endpoints name other hosts; local endpoints come from reader lanes")
        if item in peers:
            raise ConfigError("peer endpoints must be unique")
        peers.append(item)
    return tuple(sorted(peers))


def host_endpoints(manifest: InstallManifest) -> list[str]:
    """Return the live endpoint registry: local reader lanes plus configured peers."""
    local = [
        f"{lane.id}@{manifest.route_host}"
        for profile in manifest.reader_profiles
        for lane in profile.lanes
    ]
    return sorted({*local, *manifest.peer_endpoints})


def host_unringable_endpoints(manifest: InstallManifest) -> list[str]:
    """Return local endpoints configured not to receive runtime session messages."""
    return sorted(
        {
            f"{lane.id}@{manifest.route_host}"
            for profile in manifest.reader_profiles
            for lane in profile.lanes
            if not lane.ringable
        }
    )


def lane_viewers(manifest: InstallManifest) -> dict[str, list[str]]:
    """Map each lane to the Unix users whose reader profiles carry it.

    Listing a lane under a profile shows its pending issue identifiers to that user.
    """
    viewers: dict[str, list[str]] = {}
    for profile in manifest.reader_profiles:
        for lane in profile.lanes:
            viewers.setdefault(lane.id, []).append(profile.user)
    return {lane_id: users for lane_id, users in sorted(viewers.items())}


def shared_lanes(manifest: InstallManifest) -> dict[str, list[str]]:
    """Return only the lanes that more than one reader profile carries."""
    return {lane_id: users for lane_id, users in lane_viewers(manifest).items() if len(users) > 1}


def _heartbeat_max_age(raw: dict[str, object], poll_interval_seconds: int) -> int:
    """Return the configured staleness bound, or the default of three poll intervals.

    The floor is two intervals: a shorter bound would call a healthy watcher stale
    between two successful polls. An explicit null is invalid, not the default.
    """
    if "heartbeat_max_age_seconds" not in raw:
        return default_max_age(poll_interval_seconds)
    return bounded_integer(
        raw["heartbeat_max_age_seconds"],
        2 * poll_interval_seconds,
        HEARTBEAT_MAX_AGE_MAX,
        "heartbeat max age",
    )


def load_install_manifest(path: Path) -> InstallManifest:
    value = load_trusted_config(path, max_bytes=MAX_MANIFEST_BYTES)
    from .common import is_plain_int

    version = value.get("schema_version") if isinstance(value, dict) else None
    if is_plain_int(version) and version == 1:
        raise ConfigError(
            "install manifest schema 1 is retired; upgrade the host to "
            f"Ratatosk {MIGRATION_RELEASE} and manifest schema 2 first"
        )
    if not is_plain_int(version) or version != MANIFEST_SCHEMA_VERSION:
        raise ConfigError("install manifest schema version is unsupported")
    if "accept_legacy_labels" in value:
        if value["accept_legacy_labels"] is False:
            raise ConfigError("accept_legacy_labels is retired; remove the key from the manifest")
        raise ConfigError(
            "accept_legacy_labels is retired, and this manifest still reads shared labels; "
            f"migrate the host to endpoint labels with Ratatosk {MIGRATION_RELEASE} first"
        )
    # Three keys are optional. Normalize each omitted one before exact parsing:
    # diagnostics off, no peer endpoints (a single-host fleet), and UTC in frames.
    value = {
        "diagnostics": None,
        "peer_endpoints": [],
        "display_time_zone": DISPLAY_ZONE_DEFAULT,
        **value,
    }
    raw = config_object(
        value,
        {
            "schema_version",
            "platform",
            "credential_source_path",
            "linear_endpoint",
            "authorization_scheme",
            "team_ids",
            "label_prefix",
            "route_host",
            "peer_endpoints",
            "display_time_zone",
            "snapshot_issue_limit",
            "poll_interval_seconds",
            "request_timeout_seconds",
            "response_max_bytes",
            "state_max_bytes",
            "relay_max_bytes",
            "receipt_max_bytes",
            "reader_profiles",
            "diagnostics",
        }
        # Optional; an omitted bound defaults to three poll intervals.
        | ({"heartbeat_max_age_seconds"} & set(value)),
        "install manifest",
    )
    if raw["platform"] != PLATFORM:
        raise ConfigError("install platform is unsupported")

    label_prefix = validate_label_prefix(raw["label_prefix"])
    try:
        display_zone(raw["display_time_zone"])
    except DataError as exc:
        raise ConfigError(str(exc)) from None
    display_time_zone = raw["display_time_zone"]
    route_host = matched_text(raw["route_host"], ROUTE_HOST_RE, "route host")
    peer_endpoints = _peer_endpoints(raw["peer_endpoints"], route_host)

    endpoint = validate_linear_endpoint(raw["linear_endpoint"])
    parsed = urlsplit(endpoint)
    try:
        endpoint_port = parsed.port
    except ValueError as exc:
        raise ConfigError("Linear endpoint port is invalid") from exc
    if (
        endpoint_port not in {None, 443}
        or HOST_RE.fullmatch(parsed.hostname) is None
    ):
        raise ConfigError("linear endpoint must use a valid HTTPS host on port 443")

    team_values = raw["team_ids"]
    if not isinstance(team_values, list) or not 1 <= len(team_values) <= 32:
        raise ConfigError("install team ids must contain 1 to 32 entries")
    team_ids = tuple(
        matched_text(item, UUID_RE, f"team id {index}")
        for index, item in enumerate(team_values)
    )
    if len(set(team_ids)) != len(team_ids):
        raise ConfigError("install team ids must be unique")

    profile_values = raw["reader_profiles"]
    if not isinstance(profile_values, list) or not 1 <= len(profile_values) <= 16:
        raise ConfigError("reader profiles must contain 1 to 16 entries")
    profiles: list[ReaderProfile] = []
    profile_ids: set[str] = set()
    users: set[str] = set()
    # A lane may appear under several profiles (a shared team inbox), once per profile.
    lane_limits: dict[str, int] = {}
    lane_ringable: dict[str, bool] = {}
    tmux_targets: set[tuple[str, str, str | None, str | None, str]] = set()
    for profile_index, value in enumerate(profile_values):
        profile_raw = config_object(
            value,
            {"id", "user", "group", "home", "tmux", "lanes"},
            f"reader profile {profile_index}",
        )
        profile_id = matched_text(
            profile_raw["id"], LANE_RE, f"reader profile {profile_index} id"
        )
        user = matched_text(
            profile_raw["user"], ACCOUNT_RE, f"reader profile {profile_id} user"
        )
        group = matched_text(
            profile_raw["group"], ACCOUNT_RE, f"reader profile {profile_id} group"
        )
        home = _absolute_path(profile_raw["home"], f"reader profile {profile_id} home")
        if profile_id in profile_ids or user in users:
            raise ConfigError("reader profile ids and users must be unique")
        profile_ids.add(profile_id)
        users.add(user)
        tmux = _parse_tmux(profile_raw["tmux"], profile_id)
        lane_values = profile_raw["lanes"]
        if not isinstance(lane_values, list) or not 1 <= len(lane_values) <= 32:
            raise ConfigError(f"reader profile {profile_id} lanes are invalid")
        lanes: list[InstallLane] = []
        profile_lane_ids: set[str] = set()
        for lane_index, lane_value in enumerate(lane_values):
            lane_keys = {"id", "issue_limit", "delivery"} | (
                {"ringable"} & set(lane_value) if isinstance(lane_value, dict) else set()
            )
            lane_raw = config_object(
                lane_value,
                lane_keys,
                f"reader profile {profile_id} lane {lane_index}",
            )
            lane_id = matched_text(lane_raw["id"], LANE_RE, f"lane {lane_index} id")
            ringable = lane_raw.get("ringable", True)
            if not isinstance(ringable, bool):
                raise ConfigError(f"lane {lane_id} ringable must be a boolean")
            composed_label = f"{label_prefix}{lane_id}@{route_host}"
            if len(composed_label.encode("utf-8")) > 128:
                raise ConfigError("composed lane label exceeds its cap")
            if lane_id in profile_lane_ids:
                raise ConfigError(f"reader profile {profile_id} lists lane {lane_id} twice")
            profile_lane_ids.add(lane_id)
            delivery = _parse_delivery(lane_raw["delivery"], lane_id, tmux)
            if delivery["type"] == "log" and Path(str(delivery["path"])).parent != (
                home / ".local/state/ratatosk"
            ):
                raise ConfigError("log delivery path is outside the reader writable root")
            if delivery["type"] == "tmux":
                assert tmux is not None
                target = (
                    user,
                    str(tmux["binary"]),
                    tmux["socket_name"] if isinstance(tmux["socket_name"], str) else None,
                    tmux["socket_directory"]
                    if isinstance(tmux["socket_directory"], str)
                    else None,
                    str(delivery["session"]),
                )
                if target in tmux_targets:
                    raise ConfigError("tmux delivery targets must be unique")
                tmux_targets.add(target)
            issue_limit = bounded_integer(lane_raw["issue_limit"], 1, 50, "issue limit")
            if lane_limits.setdefault(lane_id, issue_limit) != issue_limit:
                raise ConfigError(f"shared lane {lane_id} issue limits must match")
            if lane_ringable.setdefault(lane_id, ringable) != ringable:
                raise ConfigError(f"shared lane {lane_id} ringable settings must match")
            lanes.append(
                InstallLane(
                    id=lane_id,
                    issue_limit=issue_limit,
                    delivery=delivery,
                    ringable=ringable,
                )
            )
        profiles.append(
            ReaderProfile(
                id=profile_id,
                user=user,
                group=group,
                home=home,
                tmux=tmux,
                lanes=tuple(lanes),
            )
        )

    snapshot_limit = bounded_integer(
        raw["snapshot_issue_limit"], 1, SNAPSHOT_ISSUE_MAX, "snapshot issue limit"
    )
    if any(lane.issue_limit > snapshot_limit for profile in profiles for lane in profile.lanes):
        raise ConfigError("lane issue limit exceeds the snapshot issue limit")

    diagnostics: InstallDiagnostics | None = None
    if raw["diagnostics"] is not None:
        diagnostics_raw = config_object(
            raw["diagnostics"],
            {"id", "profile", "issue_limit", "delivery"},
            "diagnostics",
        )
        diagnostics_id = matched_text(diagnostics_raw["id"], LANE_RE, "diagnostics id")
        profile_id = matched_text(
            diagnostics_raw["profile"], LANE_RE, "diagnostics profile"
        )
        matching_profiles = [profile for profile in profiles if profile.id == profile_id]
        if not matching_profiles:
            raise ConfigError("diagnostics profile is not configured")
        profile = matching_profiles[0]
        if diagnostics_id in lane_limits:
            raise ConfigError("diagnostics id collides with a route lane")
        if len(profile.lanes) >= 32:
            raise ConfigError("diagnostics exceeds the reader profile lane cap")
        delivery = _parse_delivery(diagnostics_raw["delivery"], diagnostics_id, profile.tmux)
        if delivery["type"] == "log" and Path(str(delivery["path"])).parent != (
            profile.home / ".local/state/ratatosk"
        ):
            raise ConfigError("diagnostics log path is outside the reader writable root")
        if delivery["type"] == "tmux":
            assert profile.tmux is not None
            target = (
                profile.user,
                str(profile.tmux["binary"]),
                profile.tmux["socket_name"]
                if isinstance(profile.tmux["socket_name"], str)
                else None,
                profile.tmux["socket_directory"]
                if isinstance(profile.tmux["socket_directory"], str)
                else None,
                str(delivery["session"]),
            )
            if target in tmux_targets:
                raise ConfigError("tmux delivery targets must be unique")
        diagnostics_limit = bounded_integer(
            diagnostics_raw["issue_limit"],
            1,
            50,
            "diagnostics issue limit",
        )
        if diagnostics_limit > snapshot_limit:
            raise ConfigError("diagnostics issue limit exceeds the snapshot issue limit")
        diagnostics = InstallDiagnostics(
            id=diagnostics_id,
            profile_id=profile_id,
            issue_limit=diagnostics_limit,
            delivery=delivery,
        )

    authorization_scheme = raw["authorization_scheme"]
    if authorization_scheme not in {"api_key", "bearer"}:
        raise ConfigError("authorization scheme is invalid")
    poll_interval_seconds = bounded_integer(raw["poll_interval_seconds"], 60, 300, "poll interval")
    manifest = InstallManifest(
        credential_source_path=_absolute_path(
            raw["credential_source_path"], "credential source path"
        ),
        linear_endpoint=endpoint,
        authorization_scheme=authorization_scheme,
        team_ids=team_ids,
        label_prefix=label_prefix,
        route_host=route_host,
        snapshot_issue_limit=snapshot_limit,
        poll_interval_seconds=poll_interval_seconds,
        request_timeout_seconds=bounded_integer(
            raw["request_timeout_seconds"], 1, 30, "request timeout"
        ),
        response_max_bytes=bounded_integer(
            raw["response_max_bytes"], 65536, 4 * 1024 * 1024, "response cap"
        ),
        state_max_bytes=bounded_integer(
            raw["state_max_bytes"], 4096, 1024 * 1024, "state cap"
        ),
        relay_max_bytes=bounded_integer(
            raw["relay_max_bytes"], 1024, 65536, "relay cap"
        ),
        receipt_max_bytes=bounded_integer(
            raw["receipt_max_bytes"], 256, 4096, "receipt cap"
        ),
        reader_profiles=tuple(profiles),
        diagnostics=diagnostics,
        peer_endpoints=peer_endpoints,
        display_time_zone=display_time_zone,
        heartbeat_max_age_seconds=_heartbeat_max_age(raw, poll_interval_seconds),
    )
    _validate_rendered_configs(manifest)
    return manifest


def _watcher_config(manifest: InstallManifest) -> dict[str, object]:
    # One watcher lane per lane ID, with one relay per reader profile that carries it.
    grouped: dict[str, dict[str, object]] = {}
    for profile in manifest.reader_profiles:
        for lane in profile.lanes:
            entry = grouped.setdefault(
                lane.id,
                {"id": lane.id, "relay_paths": [], "issue_limit": lane.issue_limit},
            )
            relay_paths = entry["relay_paths"]
            assert isinstance(relay_paths, list)
            relay_paths.append(f"/run/ratatosk/relay/{profile.id}/{lane.id}.json")
    diagnostics: dict[str, object] | None = None
    if manifest.diagnostics is not None:
        diagnostics = {
            "id": manifest.diagnostics.id,
            "relay_path": (
                f"/run/ratatosk/relay/{manifest.diagnostics.profile_id}/"
                f"{manifest.diagnostics.id}.json"
            ),
            "issue_limit": manifest.diagnostics.issue_limit,
        }
    return {
        "schema_version": WATCHER_SCHEMA_VERSION,
        "linear_endpoint": manifest.linear_endpoint,
        "proxy_socket": "/run/ratatosk-egress/proxy.sock",
        "team_ids": list(manifest.team_ids),
        "token_file": "/run/credentials/ratatosk.service/linear-readonly",
        "authorization_scheme": manifest.authorization_scheme,
        "label_prefix": manifest.label_prefix,
        "route_host": manifest.route_host,
        "snapshot_issue_limit": manifest.snapshot_issue_limit,
        "poll_interval_seconds": manifest.poll_interval_seconds,
        "request_timeout_seconds": manifest.request_timeout_seconds,
        "response_max_bytes": manifest.response_max_bytes,
        "state_path": "/var/lib/ratatosk/state.json",
        "state_max_bytes": manifest.state_max_bytes,
        "relay_max_bytes": manifest.relay_max_bytes,
        "lanes": list(grouped.values()),
        "diagnostics": diagnostics,
    }


def _reader_lane_config(
    profile: ReaderProfile,
    lane_id: str,
    source_delivery: dict[str, object],
) -> dict[str, object]:
    delivery = dict(source_delivery)
    if delivery["type"] == "log":
        delivery.update(expected_owner=profile.user, expected_group=profile.group)
    return {
        "relay_path": f"/run/ratatosk/relay/{profile.id}/{lane_id}.json",
        "expected_owner": SERVICE_USER,
        "expected_group": SERVICE_GROUP,
        "expected_mode": "0640",
        "receipt_path": str(profile.home / ".local/state/ratatosk" / f"{lane_id}.json"),
        "delivery": delivery,
    }


def _reader_config(manifest: InstallManifest, profile: ReaderProfile) -> dict[str, object]:
    lanes = {
        lane.id: _reader_lane_config(profile, lane.id, lane.delivery)
        for lane in profile.lanes
    }
    if manifest.diagnostics is not None and manifest.diagnostics.profile_id == profile.id:
        diagnostics = manifest.diagnostics
        lanes[diagnostics.id] = _reader_lane_config(
            profile,
            diagnostics.id,
            diagnostics.delivery,
        )
    config: dict[str, object] = {
        "schema_version": 2,
        "relay_max_bytes": manifest.relay_max_bytes,
        "receipt_max_bytes": manifest.receipt_max_bytes,
        "tmux": profile.tmux,
        "lanes": lanes,
    }
    if manifest.heartbeat_max_age_seconds is not None:
        # The reader and the start scan both read this file, so the bound lives here.
        config["heartbeat_max_age_seconds"] = manifest.heartbeat_max_age_seconds
    return config


def _proxy_config(manifest: InstallManifest) -> dict[str, object]:
    hostname = urlsplit(manifest.linear_endpoint).hostname
    assert hostname is not None
    return {
        "schema_version": 2,
        "socket_path": "/run/ratatosk-egress/proxy.sock",
        "expected_client_user": SERVICE_USER,
        "allowed_host": hostname.lower(),
        "allowed_port": 443,
        "connect_timeout_seconds": 15,
        "idle_timeout_seconds": 30,
        "max_header_bytes": 8192,
        "max_client_hello_bytes": 32768,
        "max_tunnel_bytes": 8388608,
    }


def _validate_rendered_configs(manifest: InstallManifest) -> None:
    with tempfile.TemporaryDirectory(prefix="ratatosk-manifest-") as temporary:
        base = Path(temporary)
        watcher_path = base / "watcher.json"
        watcher_path.write_bytes(canonical_json_bytes(_watcher_config(manifest)))
        watcher_path.chmod(0o600)
        load_watcher_config(watcher_path)
        for profile in manifest.reader_profiles:
            reader_path = base / f"reader-{profile.id}.json"
            reader_path.write_bytes(canonical_json_bytes(_reader_config(manifest, profile)))
            reader_path.chmod(0o600)
            load_reader_config(reader_path)


def _source_root() -> Path:
    root = Path(__file__).resolve().parents[1]
    required = (root / "deploy/systemd/ratatosk.service", root / "ratatoskctl")
    if any(not item.is_file() for item in required):
        raise ConfigError("Ratatosk source artifacts are unavailable")
    return root


def _artifact(
    path: str,
    content: bytes,
    mode: int,
    owner: str = "root",
    group: str = "root",
) -> Artifact:
    return Artifact(path=Path(path), content=content, mode=mode, owner=owner, group=group)


def render_artifacts(manifest: InstallManifest) -> tuple[Artifact, ...]:
    root = _source_root()
    artifacts: list[Artifact] = []

    source_relatives = [
        *(path.relative_to(root) for path in sorted((root / "ratatosk").glob("*.py"))),
        *(
            path.relative_to(root)
            for path in sorted((root / "deploy/systemd").glob("*"))
            if path.is_file()
        ),
        *(
            path.relative_to(root)
            for path in sorted((root / "deploy/nftables").glob("*"))
            if path.is_file()
        ),
        *(
            path.relative_to(root)
            for path in sorted((root / "deploy/tmpfiles").glob("*"))
            if path.is_file()
        ),
        *(Path("docs") / name for name in DOC_FILES),
        Path("examples/install-host.example.json"),
        Path("examples/receipt.example.json"),
        Path("LICENSE"),
        Path("NOTICE"),
        Path("README.md"),
        Path("ratatoskctl"),
    ]
    for relative in source_relatives:
        source = root / relative
        mode = 0o755 if relative == Path("ratatoskctl") else 0o644
        artifacts.append(
            _artifact(f"/usr/local/lib/ratatosk/{relative.as_posix()}", source.read_bytes(), mode)
        )

    for entry_point in ("/usr/local/sbin/ratatoskctl", "/usr/local/bin/ratatoskctl"):
        artifacts.append(_artifact(entry_point, (root / "ratatoskctl").read_bytes(), 0o755))
    artifacts.append(
        _artifact(
            "/etc/ratatosk/host.json",
            canonical_json_bytes(
                {
                    "schema_version": 1,
                    "host": manifest.route_host,
                    "label_prefix": manifest.label_prefix,
                    "endpoints": host_endpoints(manifest),
                    "unringable_endpoints": host_unringable_endpoints(manifest),
                    "display_time_zone": manifest.display_time_zone,
                }
            ),
            0o644,
        )
    )
    for name in DOC_FILES:
        artifacts.append(
            _artifact(
                f"/usr/local/share/doc/ratatosk/{name}",
                (root / "docs" / name).read_bytes(),
                0o644,
            )
        )
    artifacts.extend(
        (
            _artifact(
                "/usr/local/share/doc/ratatosk/README.md",
                (root / "README.md").read_bytes(),
                0o644,
            ),
            _artifact(
                "/usr/local/share/doc/ratatosk/LICENSE",
                (root / "LICENSE").read_bytes(),
                0o644,
            ),
            _artifact(
                "/usr/local/share/doc/ratatosk/NOTICE",
                (root / "NOTICE").read_bytes(),
                0o644,
            ),
            _artifact(
                "/usr/local/share/doc/ratatosk/install-host.example.json",
                (root / "examples/install-host.example.json").read_bytes(),
                0o644,
            ),
            _artifact(
                "/usr/local/share/doc/ratatosk/receipt.example.json",
                (root / "examples/receipt.example.json").read_bytes(),
                0o644,
            ),
        )
    )
    for unit in sorted((root / "deploy/systemd").iterdir()):
        if unit.is_file() and not unit.name.endswith(".example"):
            artifacts.append(
                _artifact(f"/etc/systemd/system/{unit.name}", unit.read_bytes(), 0o644)
            )
    artifacts.extend(
        (
            _artifact(
                "/etc/ratatosk/ratatosk-egress.nft",
                (root / "deploy/nftables/ratatosk-egress.nft").read_bytes(),
                0o644,
            ),
            _artifact(
                "/etc/ratatosk/egress-proxy.json",
                canonical_json_bytes(_proxy_config(manifest)),
                0o644,
            ),
            _artifact(
                "/etc/ratatosk/watcher.json",
                canonical_json_bytes(_watcher_config(manifest)),
                0o640,
                "root",
                SERVICE_GROUP,
            ),
            _artifact(
                "/etc/systemd/system/ratatosk.service.d/10-linear-credential.conf",
                (
                    "[Service]\n"
                    f"LoadCredential=linear-readonly:{manifest.credential_source_path}\n"
                ).encode("utf-8"),
                0o644,
            ),
            _artifact(
                "/etc/tmpfiles.d/ratatosk.conf",
                (root / "deploy/tmpfiles/ratatosk.conf").read_bytes(),
                0o644,
            ),
        )
    )
    for profile in manifest.reader_profiles:
        receipt_root = profile.home / ".local/state/ratatosk"
        artifacts.extend(
            (
                _artifact(
                    f"/etc/ratatosk/readers/{profile.id}.json",
                    canonical_json_bytes(_reader_config(manifest, profile)),
                    0o644,
                ),
                _artifact(
                    f"/etc/systemd/system/ratatosk-reader@{profile.id}.service.d/10-profile.conf",
                    (
                        "[Service]\n"
                        f"User={profile.user}\n"
                        f"Group={profile.group}\n"
                        "ReadWritePaths=\n"
                        f"ReadWritePaths={receipt_root}\n"
                    ).encode("utf-8"),
                    0o644,
                ),
                _artifact(
                    f"/etc/tmpfiles.d/ratatosk-reader-{profile.id}.conf",
                    (
                        f"d /run/ratatosk/relay/{profile.id} 0730 root {SERVICE_GROUP} -\n"
                        f"a+ /run/ratatosk/relay/{profile.id} - - - - "
                        f"u:{profile.user}:r-x,d:u:{profile.user}:r--,d:m::r--\n"
                        f"d {receipt_root} 0700 {profile.user} {profile.group} -\n"
                    ).encode("utf-8"),
                    0o644,
                ),
            )
        )
    paths = [artifact.path for artifact in artifacts]
    if len(paths) != len(set(paths)):
        raise ConfigError("generated installation paths are not unique")
    if set(paths) & set(RETIRED_FILES):
        raise ConfigError("a retired path is still an installation target")
    return tuple(sorted(artifacts, key=lambda item: str(item.path)))


def _manifest_digest(path: Path) -> str:
    raw = path.read_bytes()
    return hashlib.sha256(raw).hexdigest()


def _target_path(root: Path, absolute: Path) -> Path:
    return root / absolute.relative_to(SYSTEM_ROOT)


def _checked_root(value: Path, where: str) -> Path:
    if not value.is_absolute() or ".." in value.parts:
        raise ConfigError(f"{where} must be an absolute normalized path")
    try:
        metadata = value.lstat()
    except OSError as exc:
        raise ConfigError(f"{where} is unavailable") from exc
    if not stat.S_ISDIR(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode):
        raise ConfigError(f"{where} must be a real directory")
    try:
        if value.resolve(strict=True) != value:
            raise ConfigError(f"{where} may not traverse symlinks")
    except OSError as exc:
        raise ConfigError(f"{where} could not be resolved") from exc
    return value


def _expected_ids(artifact: Artifact) -> tuple[int, int] | None:
    try:
        return pwd.getpwnam(artifact.owner).pw_uid, grp.getgrnam(artifact.group).gr_gid
    except KeyError:
        return None


def _artifact_action(root: Path, artifact: Artifact) -> str:
    target = _target_path(root, artifact.path)
    try:
        metadata = target.lstat()
    except FileNotFoundError:
        return "create"
    except OSError as exc:
        raise ConfigError("installation target metadata is unavailable") from exc
    if (
        not stat.S_ISREG(metadata.st_mode)
        or stat.S_ISLNK(metadata.st_mode)
        or metadata.st_nlink != 1
    ):
        raise ConfigError("installation target is not a single-link regular file")
    if metadata.st_size > MAX_EXISTING_ARTIFACT_BYTES:
        raise ConfigError("installation target exceeds the backup size cap")
    try:
        content_matches = target.read_bytes() == artifact.content
    except OSError as exc:
        raise ConfigError("installation target could not be read") from exc
    mode_matches = stat.S_IMODE(metadata.st_mode) == artifact.mode
    ownership_matches = True
    if root == SYSTEM_ROOT:
        expected = _expected_ids(artifact)
        ownership_matches = expected is not None and (metadata.st_uid, metadata.st_gid) == expected
    return "unchanged" if content_matches and mode_matches and ownership_matches else "update"


def _retired_action(root: Path, path: Path) -> str:
    """Return ``remove`` for a retired file that is still installed, else ``absent``."""
    target = _target_path(root, path)
    try:
        metadata = target.lstat()
    except FileNotFoundError:
        return "absent"
    except OSError as exc:
        raise ConfigError("retired file metadata is unavailable") from exc
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
        raise ConfigError("retired file is not a single-link regular file")
    if metadata.st_size > MAX_EXISTING_ARTIFACT_BYTES:
        raise ConfigError("retired file exceeds the backup size cap")
    return "remove"


def _account_state(user: str, group: str) -> dict[str, object]:
    try:
        account = pwd.getpwnam(user)
    except KeyError:
        account = None
    try:
        group_entry = grp.getgrnam(group)
    except KeyError:
        group_entry = None
    if account is None and group_entry is None:
        return {"user": user, "group": group, "status": "missing"}
    if account is None or group_entry is None:
        return {"user": user, "group": group, "status": "mismatch"}
    return {
        "user": user,
        "group": group,
        "uid": account.pw_uid,
        "gid": group_entry.gr_gid,
        "status": "present" if account.pw_gid == group_entry.gr_gid else "mismatch",
    }


def _service_account_state(user: str) -> dict[str, object]:
    state = _account_state(user, user)
    if state["status"] != "present":
        return state
    account = pwd.getpwnam(user)
    group_entry = grp.getgrnam(user)
    if (
        account.pw_dir != "/nonexistent"
        or account.pw_shell != "/usr/sbin/nologin"
        or group_entry.gr_mem
    ):
        state["status"] = "mismatch"
    return state


def _profile_account_state(profile: ReaderProfile) -> dict[str, object]:
    state = _account_state(profile.user, profile.group)
    if state["status"] != "present":
        return state
    if pwd.getpwnam(profile.user).pw_dir != str(profile.home):
        state["status"] = "mismatch"
    return state


def _credential_source_ok(path: Path) -> bool:
    try:
        metadata = path.lstat()
        if (
            not stat.S_ISREG(metadata.st_mode)
            or stat.S_ISLNK(metadata.st_mode)
            or metadata.st_nlink != 1
            or metadata.st_uid != 0
            or metadata.st_gid != 0
            or stat.S_IMODE(metadata.st_mode) != 0o400
        ):
            return False
        for parent in path.parents:
            parent_metadata = parent.lstat()
            if (
                not stat.S_ISDIR(parent_metadata.st_mode)
                or stat.S_ISLNK(parent_metadata.st_mode)
                or parent_metadata.st_uid != 0
                or stat.S_IMODE(parent_metadata.st_mode) & 0o022
            ):
                return False
    except OSError:
        return False
    return True


def build_plan(config_path: Path, root: Path) -> dict[str, object]:
    manifest = load_install_manifest(config_path)
    target_root = _checked_root(root, "target root")
    artifacts = render_artifacts(manifest)
    files: list[dict[str, object]] = []
    counts = {"create": 0, "update": 0, "unchanged": 0, "remove": 0}
    for artifact in artifacts:
        action = _artifact_action(target_root, artifact)
        counts[action] += 1
        files.append(
            {
                "path": str(artifact.path),
                "action": action,
                "mode": f"0{artifact.mode:o}",
                "owner": artifact.owner,
                "group": artifact.group,
                "sha256": hashlib.sha256(artifact.content).hexdigest(),
                "size": len(artifact.content),
            }
        )
    retired_files: list[dict[str, object]] = []
    for path in RETIRED_FILES:
        action = _retired_action(target_root, path)
        counts["remove"] += int(action == "remove")
        retired_files.append({"path": str(path), "action": action})
    live = target_root == SYSTEM_ROOT
    accounts = [
        _service_account_state(SERVICE_USER),
        _service_account_state(EGRESS_USER),
        *(_profile_account_state(profile) for profile in manifest.reader_profiles),
    ] if live else []
    pre_apply_actions = [
        [
            "/usr/sbin/useradd",
            "--system",
            "--user-group",
            "--no-create-home",
            "--home-dir",
            "/nonexistent",
            "--shell",
            "/usr/sbin/nologin",
            account,
        ]
        for account in (SERVICE_USER, EGRESS_USER)
        if live and _service_account_state(account)["status"] == "missing"
    ]
    profile_units = [
        unit
        for profile in manifest.reader_profiles
        for unit in (
            f"ratatosk-reader@{profile.id}.path",
            f"ratatosk-reader@{profile.id}.timer",
        )
    ]
    tmpfiles = [
        "/etc/tmpfiles.d/ratatosk.conf",
        *(
            f"/etc/tmpfiles.d/ratatosk-reader-{profile.id}.conf"
            for profile in manifest.reader_profiles
        ),
    ]
    activation_actions = [
        ["/usr/bin/systemd-tmpfiles", "--create", *tmpfiles],
        [
            "/usr/bin/systemd-analyze",
            "verify",
            "/etc/systemd/system/ratatosk.service",
            "/etc/systemd/system/ratatosk-egress-proxy.socket",
            "/etc/systemd/system/ratatosk-egress-proxy.service",
            "/etc/systemd/system/ratatosk-egress-firewall.service",
            "/etc/systemd/system/ratatosk-reader@.service",
            "/etc/systemd/system/ratatosk-reader@.path",
            "/etc/systemd/system/ratatosk-reader@.timer",
        ],
        ["/usr/bin/systemctl", "daemon-reload"],
        [
            "/usr/bin/systemctl",
            "start",
            "ratatosk-egress-proxy.socket",
            "ratatosk-egress-proxy.service",
            "ratatosk-egress-firewall.service",
        ],
        [
            "/usr/sbin/runuser",
            "-u",
            SERVICE_USER,
            "--",
            "/usr/bin/env",
            "PYTHONPATH=/usr/local/lib/ratatosk",
            "/usr/bin/python3",
            "-m",
            "ratatosk.egress_check",
            "--config",
            "/etc/ratatosk/egress-proxy.json",
            "--expected-user",
            SERVICE_USER,
        ],
        ["/usr/bin/systemctl", "enable", "--now", *profile_units],
        ["/usr/bin/systemctl", "enable", "ratatosk.service"],
        # The watcher holds its code and configuration in memory, and `enable --now`
        # leaves a running one alone. `restart` also starts a stopped watcher, so this
        # one action serves a first installation and every upgrade.
        ["/usr/bin/systemctl", "restart", "ratatosk.service"],
    ]
    return {
        "schema_version": OUTPUT_SCHEMA_VERSION,
        "command": "plan",
        "ok": True,
        **release_identity(),
        "manifest_sha256": _manifest_digest(config_path),
        "target_root": str(target_root),
        "summary": counts,
        "shared_lanes": shared_lanes(manifest),
        "files": files,
        "retired_files": retired_files,
        "accounts": accounts,
        "pre_apply_actions": pre_apply_actions,
        "activation_actions": activation_actions,
        "production_activation_requires_explicit_agent_execution": True,
        "tmux_sessions_are_declared_not_discovered": True,
    }


def _preflight_parents(root: Path, paths: Iterable[Path]) -> None:
    for path in paths:
        target = _target_path(root, path)
        current = root
        for part in target.relative_to(root).parts[:-1]:
            current = current / part
            try:
                metadata = current.lstat()
            except FileNotFoundError:
                break
            if not stat.S_ISDIR(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode):
                raise ConfigError("installation path contains a non-directory or symlink")
            if root == SYSTEM_ROOT and (
                metadata.st_uid != 0 or stat.S_IMODE(metadata.st_mode) & 0o022
            ):
                raise ConfigError("production installation path is not root-controlled")


def _make_parents(root: Path, artifacts: tuple[Artifact, ...]) -> None:
    for artifact in artifacts:
        target = _target_path(root, artifact.path)
        target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)


def _production_preconditions(manifest: InstallManifest) -> None:
    if not Path("/run/systemd/system").is_dir():
        raise ConfigError("production host is not running systemd")
    required_binaries = {
        Path("/usr/bin/python3"),
        Path("/usr/bin/systemctl"),
        Path("/usr/bin/systemd-analyze"),
        Path("/usr/bin/systemd-tmpfiles"),
        Path("/usr/sbin/nft"),
        Path("/usr/sbin/runuser"),
        *(
            Path(str(profile.tmux["binary"]))
            for profile in manifest.reader_profiles
            if profile.tmux is not None
        ),
    }
    for binary in required_binaries:
        if not binary.is_file() or not os.access(binary, os.X_OK):
            raise ConfigError("production host is missing a required executable")
    account_states = [
        _service_account_state(SERVICE_USER),
        _service_account_state(EGRESS_USER),
        *(_profile_account_state(profile) for profile in manifest.reader_profiles),
    ]
    if any(state["status"] != "present" for state in account_states):
        raise ConfigError("required production account is missing or mismatched")


def _check_rollback_destination(path: Path, *, production: bool) -> None:
    if (
        not path.is_absolute()
        or ".." in path.parts
        or path == SYSTEM_ROOT
    ):
        raise ConfigError("rollback directory must be an absolute normalized non-root path")
    current = SYSTEM_ROOT
    for part in path.relative_to(SYSTEM_ROOT).parts[:-1]:
        current = current / part
        try:
            metadata = current.lstat()
        except FileNotFoundError:
            break
        if not stat.S_ISDIR(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode):
            raise ConfigError("rollback path contains a non-directory or symlink")
        if production and (
            metadata.st_uid != 0 or stat.S_IMODE(metadata.st_mode) & 0o022
        ):
            raise ConfigError("rollback path is not root-controlled")


def apply_plan(config_path: Path, root: Path, rollback_dir: Path) -> dict[str, object]:
    target_root = _checked_root(root, "target root")
    rollback = rollback_dir
    _check_rollback_destination(rollback, production=target_root == SYSTEM_ROOT)
    if rollback.exists():
        raise ConfigError("rollback directory already exists")
    if target_root == SYSTEM_ROOT and os.geteuid() != 0:
        raise ConfigError("production apply requires root")

    manifest = load_install_manifest(config_path)
    if target_root == SYSTEM_ROOT:
        _production_preconditions(manifest)
    artifacts = render_artifacts(manifest)
    if any(_target_path(target_root, artifact.path) == rollback for artifact in artifacts):
        raise ConfigError("rollback directory collides with an installation target")
    _preflight_parents(target_root, [*(artifact.path for artifact in artifacts), *RETIRED_FILES])
    actions = {artifact.path: _artifact_action(target_root, artifact) for artifact in artifacts}
    retired = [path for path in RETIRED_FILES if _retired_action(target_root, path) == "remove"]
    if target_root == SYSTEM_ROOT:
        missing = [
            (artifact.owner, artifact.group)
            for artifact in artifacts
            if _expected_ids(artifact) is None
        ]
        if missing:
            raise ConfigError("required installation accounts are missing")

    rollback.mkdir(mode=0o700, parents=True)

    def back_up(path: Path) -> dict[str, object]:
        from .common import REGULAR_READ_FLAGS

        source = _target_path(target_root, path)
        try:
            fd = os.open(source, REGULAR_READ_FLAGS)
            try:
                metadata = os.fstat(fd)
                if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
                    raise ConfigError("backup source is not a single-link regular file")
                if metadata.st_size > MAX_EXISTING_ARTIFACT_BYTES:
                    raise ConfigError("backup source exceeds the backup size cap")
                with os.fdopen(fd, "rb", closefd=False) as handle:
                    content = handle.read(metadata.st_size + 1)
                if len(content) != metadata.st_size:
                    raise ConfigError("backup source changed size while being read")
            finally:
                os.close(fd)
        except OSError as exc:
            raise ConfigError("backup source could not be read") from exc
        destination = rollback / path.relative_to(SYSTEM_ROOT)
        destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(content)
        return {
            "path": str(path),
            "uid": metadata.st_uid,
            "gid": metadata.st_gid,
            "mode": f"0{stat.S_IMODE(metadata.st_mode):o}",
            "sha256": hashlib.sha256(content).hexdigest(),
            "size": metadata.st_size,
        }

    replaced_metadata = [
        back_up(artifact.path) for artifact in artifacts if actions[artifact.path] == "update"
    ]
    removed_metadata = [back_up(path) for path in retired]
    rollback_inventory = {
        "schema_version": OUTPUT_SCHEMA_VERSION,
        "created_files": [
            str(path) for path, action in actions.items() if action == "create"
        ],
        "replaced_files": [
            str(path) for path, action in actions.items() if action == "update"
        ],
        "replaced_file_metadata": replaced_metadata,
        "removed_files": [str(path) for path in retired],
        "removed_file_metadata": removed_metadata,
    }
    (rollback / "rollback.json").write_bytes(canonical_json_bytes(rollback_inventory))
    (rollback / "rollback.json").chmod(0o600)
    (rollback / "manifest.sha256").write_text(
        _manifest_digest(config_path) + "\n",
        encoding="ascii",
    )
    (rollback / "manifest.sha256").chmod(0o600)

    _make_parents(target_root, artifacts)
    changed = 0
    for artifact in artifacts:
        if actions[artifact.path] == "unchanged":
            continue
        target = _target_path(target_root, artifact.path)
        atomic_write(
            target,
            artifact.content,
            mode=artifact.mode,
            max_bytes=max(len(artifact.content), 1),
        )
        if target_root == SYSTEM_ROOT:
            expected = _expected_ids(artifact)
            assert expected is not None
            os.chown(target, expected[0], expected[1], follow_symlinks=False)
        changed += 1
    # The new files are in place and the rollback directory holds a copy of each
    # retired file, so the retired files can go.
    for path in retired:
        _target_path(target_root, path).unlink()
    return {
        "schema_version": OUTPUT_SCHEMA_VERSION,
        "command": "apply",
        "ok": True,
        **release_identity(),
        "manifest_sha256": _manifest_digest(config_path),
        "target_root": str(target_root),
        "rollback_directory": str(rollback),
        "backed_up": len(replaced_metadata) + len(removed_metadata),
        "changed": changed,
        "unchanged": len(artifacts) - changed,
        "removed": len(retired),
        "services_started": False,
        "next_command": "doctor",
    }


def doctor(config_path: Path, root: Path) -> dict[str, object]:
    manifest = load_install_manifest(config_path)
    target_root = _checked_root(root, "target root")
    artifacts = render_artifacts(manifest)
    checks: list[dict[str, object]] = []
    for artifact in artifacts:
        try:
            action = _artifact_action(target_root, artifact)
        except ConfigError:
            action = "unsafe"
        checks.append(
            {
                "id": f"file:{artifact.path}",
                "status": "pass" if action == "unchanged" else "fail",
            }
        )
    for path in RETIRED_FILES:
        try:
            retired_action = _retired_action(target_root, path)
        except ConfigError:
            retired_action = "unsafe"
        checks.append(
            {
                "id": f"retired:{path}",
                "status": "pass" if retired_action == "absent" else "fail",
            }
        )
    if target_root == SYSTEM_ROOT:
        account_states = [
            _service_account_state(SERVICE_USER),
            _service_account_state(EGRESS_USER),
            *(_profile_account_state(profile) for profile in manifest.reader_profiles),
        ]
        for state in account_states:
            checks.append(
                {
                    "id": f"account:{state['user']}:{state['group']}",
                    "status": "pass" if state["status"] == "present" else "fail",
                }
            )
        checks.append(
            {
                "id": "credential-source-metadata",
                "status": "pass"
                if _credential_source_ok(manifest.credential_source_path)
                else "fail",
            }
        )
    else:
        checks.append({"id": "live-host-metadata", "status": "not_applicable"})
    ok = all(check["status"] in {"pass", "not_applicable"} for check in checks)
    return {
        "schema_version": OUTPUT_SCHEMA_VERSION,
        "command": "doctor",
        "ok": ok,
        **release_identity(),
        "target_root": str(target_root),
        "checks": checks,
        "shared_lanes": shared_lanes(manifest),
        "shared_tmux_inspected": False,
    }


def _emit(value: dict[str, object], json_output: bool) -> None:
    if json_output:
        print(canonical_json_bytes(value).decode("ascii"), end="")
        return
    status = "OK" if value.get("ok") else "FAIL"
    reason = f" ({value['error']})" if not value.get("ok") and value.get("error") else ""
    print(f"ratatosk {value.get('command', 'command')}: {status}{reason}")


def build_parser() -> argparse.ArgumentParser:
    from . import __version__

    parser = argparse.ArgumentParser(
        description="Install Ratatosk and render its versioned protocol receipts"
    )
    parser.add_argument("--version", action="version", version=f"ratatoskctl {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("validate", "plan", "apply", "doctor"):
        command = commands.add_parser(name)
        command.add_argument("--config", required=True, type=Path)
        command.add_argument("--json", action="store_true")
        if name in {"plan", "apply", "doctor"}:
            command.add_argument("--root", required=True, type=Path)
        if name == "apply":
            command.add_argument("--rollback-dir", required=True, type=Path)
            command.add_argument("--non-interactive", action="store_true")
    receipt = commands.add_parser(
        "receipt",
        help="render a receipt from a JSON file or stdin",
        epilog="To pipe JSON through stdin, use ratatoskctl receipt --input -",
    )
    receipt.add_argument("--input", required=True, metavar="FILE|-", help="JSON file path or - for stdin")
    receipt.add_argument("--json", action="store_true")
    protocol = commands.add_parser("protocol")
    protocol.add_argument("--json", action="store_true")
    route = commands.add_parser("route", help="post a cross-team ask and print its routed frame")
    route.add_argument("--issue", required=True)
    route.add_argument("--to", required=True, action="append", help="'team @ host' or 'owner'")
    route.add_argument("--needs", required=True, help="the recipient's next action, for the frame")
    route.add_argument("--body", required=True, help="comment file, or - for stdin")
    route.add_argument("--json", action="store_true")
    clear = commands.add_parser("clear", help="record a result and remove only our own endpoint")
    clear.add_argument("--issue", required=True)
    clear.add_argument("--body", required=True, help="comment file, or - for stdin")
    clear.add_argument(
        "--owner", action="store_true", help="remove the owner decision inbox after recording the answer"
    )
    clear.add_argument("--json", action="store_true")
    scan = commands.add_parser("scan", help="session-start or closing route scan")
    scan.add_argument("--phase", choices=("start", "close"), default="start")
    scan.add_argument("--details", action="store_true", help="list titles and states (asks Linear)")
    scan.add_argument("--live", action="store_true", help="ask Linear instead of the watcher relay")
    scan.add_argument("--json", action="store_true")
    frame = commands.add_parser("frame", help="print this session's combined routed frame")
    frame.add_argument(
        "--ack", action="store_true", help="consume the routes (runtimes without the Claude Stop hook)"
    )
    frame.add_argument(
        "--rung", action="append", default=[], metavar="ISSUE[:team@host]",
        help="record that this session rang the recipient's live session; the frame draws that row as ─»»",
    )
    frame.add_argument("--json", action="store_true")
    layout = commands.add_parser(
        "tmux-format", help="print the tmux configuration that lays out the Ratatosk marker"
    )
    layout.add_argument(
        "--anchor-column", type=int, help="0-based column of the marker corner (default: centred)"
    )
    layout.add_argument(
        "--min-width", type=int, default=0, help="clients narrower than this use the centred layout"
    )
    layout.add_argument("--frame-fg", default="default", help="colour of the frame glyphs")
    layout.add_argument("--label-fg", default="default", help="colour of the label and +N")
    layout.add_argument("--id-fg", default="default", help="colour of the issue identifiers")
    layout.add_argument("--bg", help="background colour (default: the bar's)")
    layout.add_argument("--bold", action="store_true")
    layout.add_argument(
        "--options-only", action="store_true", help="omit status-format[0]; embed #{E:@ratatosk_layout} yourself"
    )
    layout.add_argument("--json", action="store_true", help="report errors as JSON")
    hook = commands.add_parser("hook", help="Claude Code hook support")
    hook_commands = hook.add_subparsers(dest="hook_command", required=True)
    hook_commands.add_parser("claude-stop", help="Stop hook: require the routed frame")
    install = hook_commands.add_parser("install", help="add the Stop hook to Claude user settings")
    install.add_argument("--settings", help="settings file (default ~/.claude/settings.json)")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command in {"route", "clear", "scan", "frame", "hook"}:
        from .agent import run

        return run(args)
    try:
        if args.command == "receipt":
            if args.input == "-":
                raw = sys.stdin.buffer.read(RECEIPT_INPUT_MAX_BYTES + 1)
            else:
                path = Path(args.input)
                if args.input.lstrip().startswith("{"):
                    try:
                        exists = path.exists()
                    except OSError:
                        # Inline JSON can exceed the filesystem's filename limit.
                        exists = False
                    if not exists:
                        raise DataError(
                            "--input expects a file path or '-' for stdin, not inline JSON "
                            "(pipe JSON to: ratatoskctl receipt --input -)"
                        )
                with path.open("rb") as handle:
                    raw = handle.read(RECEIPT_INPUT_MAX_BYTES + 1)
            from .agent import host_zone

            result = receipt_result(raw, zone=host_zone())
            if args.json:
                _emit(result, True)
            else:
                print(result["receipt"])
            return 0
        if args.command == "tmux-format":
            from .tmux_format import Style, build_options, render_config

            if args.min_width and args.anchor_column is None:
                raise ConfigError("--min-width needs --anchor-column")
            style = Style(args.frame_fg, args.label_fg, args.id_fg, args.bg, args.bold)
            options = build_options(anchor=args.anchor_column, min_width=args.min_width, style=style)
            print(render_config(options, status_format=not args.options_only), end="")
            return 0
        if args.command == "protocol":
            result = protocol_result()
            from .agent import current_session, default_state_dir, record_protocol_read

            recorded = record_protocol_read(
                default_state_dir(),
                Path.cwd(),
                current_session(),
                installed=(str(result["protocol_version"]), str(result["protocol_sha256"])),
                ratatosk_version=str(result["ratatosk_version"]),
            )
            update_receipt = recorded["receipt"] if recorded else None
            if args.json:
                _emit({**result, "update_receipt": update_receipt}, True)
            else:
                print(result["content"], end="")
                if update_receipt:
                    print(
                        "\nInclude this protocol-update plaque at the end of your reply "
                        "(above any routed or checked frame, separated by a blank line):\n\n"
                        + update_receipt
                    )
            return 0
        if args.command == "validate":
            manifest = load_install_manifest(args.config)
            result = {
                "schema_version": OUTPUT_SCHEMA_VERSION,
                "command": "validate",
                "ok": True,
                **release_identity(),
                "manifest_sha256": _manifest_digest(args.config),
                "profiles": len(manifest.reader_profiles),
                "lanes": sum(len(profile.lanes) for profile in manifest.reader_profiles),
                "shared_lanes": shared_lanes(manifest),
            }
        elif args.command == "plan":
            result = build_plan(args.config, args.root)
        elif args.command == "apply":
            if not args.non_interactive:
                raise ConfigError("apply requires --non-interactive")
            result = apply_plan(args.config, args.root, args.rollback_dir)
        else:
            result = doctor(args.config, args.root)
        _emit(result, args.json)
        return 0 if result.get("ok") else 1
    except (RatatoskError, OSError) as exc:
        result = {
            "schema_version": OUTPUT_SCHEMA_VERSION,
            "command": args.command,
            "ok": False,
            "error_class": type(exc).__name__,
            "error": str(exc),
        }
        _emit(result, args.json)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
