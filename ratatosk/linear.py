"""The watcher's deliberately narrow, query-only Linear GraphQL client."""

from __future__ import annotations

import json
import http.client
import os
import re
import socket
import stat
import struct
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .common import DataError, strict_json_bytes
from .config import DiagnosticsConfig, LANE_RE, ROUTE_HOST_RE, LaneConfig


LINEAR_QUERY = """\
query RatatoskSnapshot(
  $teamIds: [ID!]!
  $labelNames: [String!]!
  $issueLimit: Int!
) {
  issues(
    first: $issueLimit
    includeArchived: true
    filter: {
      team: { id: { in: $teamIds } }
      labels: { name: { in: $labelNames } }
    }
  ) {
    nodes {
      identifier
      team { id }
      state { type }
      labels(first: 128) {
        nodes { name }
        pageInfo { hasNextPage }
      }
    }
    pageInfo { hasNextPage }
  }
}
"""

LINEAR_DISCOVERY_QUERY = """\
query RatatoskDiscoverySnapshot(
  $teamIds: [ID!]!
  $labelPrefix: String!
  $issueLimit: Int!
) {
  issues(
    first: $issueLimit
    includeArchived: true
    filter: {
      team: { id: { in: $teamIds } }
      labels: { name: { startsWith: $labelPrefix } }
    }
  ) {
    nodes {
      identifier
      team { id }
      state { type }
      labels(first: 128) {
        nodes { name }
        pageInfo { hasNextPage }
      }
    }
    pageInfo { hasNextPage }
  }
}
"""

ISSUE_IDENTIFIER_RE = re.compile(r"[A-Z][A-Z0-9]{0,15}-[1-9][0-9]{0,9}\Z")
TOKEN_RE = re.compile(rb"[\x21-\x7e]{16,4096}\Z")
TERMINAL_STATES = {"completed", "canceled"}
STATE_TYPES = {"triage", "backlog", "unstarted", "started", *TERMINAL_STATES}

_POSIX_ACL_XATTR_VERSION = 2
_ACL_USER_OBJ = 0x01
_ACL_USER = 0x02
_ACL_GROUP_OBJ = 0x04
_ACL_MASK = 0x10
_ACL_OTHER = 0x20
_ACL_UNDEFINED_ID = 0xFFFFFFFF
_ACL_HEADER = struct.Struct("<I")
_ACL_ENTRY = struct.Struct("<HHI")


class LinearError(DataError):
    """A bounded Linear read failed without exposing response prose."""


@dataclass(frozen=True)
class LinearIssue:
    identifier: str
    unrouted_tokens: tuple[str, ...] = ()
    has_invalid_route_label: bool = False


@dataclass(frozen=True)
class RateLimitTelemetry:
    requests_remaining: int | None
    complexity: int | None
    complexity_remaining: int | None


@dataclass(frozen=True)
class LinearResponse:
    payload: Any
    telemetry: RateLimitTelemetry


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        return None


class UnixProxyHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection tunneled through one filesystem-addressed proxy."""

    def __init__(
        self,
        host: str,
        *,
        proxy_socket: Path,
        timeout: object = socket._GLOBAL_DEFAULT_TIMEOUT,
        context: Any | None = None,
    ) -> None:
        super().__init__(
            host,
            timeout=timeout,
            context=context,
        )
        self._proxy_socket = proxy_socket
        self.set_tunnel(self.host, port=self.port)

    def connect(self) -> None:
        server_hostname = self._tunnel_host or self.host
        sys.audit("http.client.connect", self, str(self._proxy_socket), 0)
        raw_socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            raw_socket.settimeout(self.timeout)
            raw_socket.connect(str(self._proxy_socket))
            self.sock = raw_socket
            self._tunnel()
            self.sock = self._context.wrap_socket(
                self.sock,
                server_hostname=server_hostname,
            )
        except BaseException:
            raw_socket.close()
            self.sock = None
            raise


class UnixProxyHTTPSHandler(urllib.request.HTTPSHandler):
    """urllib HTTPS handler that cannot fall back to an IP connection."""

    def __init__(self, proxy_socket: Path) -> None:
        super().__init__()
        self.proxy_socket = proxy_socket

    def https_open(self, request):  # type: ignore[no-untyped-def]
        def connection(host, timeout, context):  # type: ignore[no-untyped-def]
            return UnixProxyHTTPSConnection(
                host,
                proxy_socket=self.proxy_socket,
                timeout=timeout,
                context=context,
            )

        return self.do_open(connection, request, context=self._context)


def _systemd_credentials_directory(path: Path) -> Path | None:
    value = os.environ.get("CREDENTIALS_DIRECTORY")
    if not value:
        return None
    directory = Path(value)
    if not directory.is_absolute() or ".." in directory.parts:
        return None
    try:
        relative = path.relative_to(directory)
    except ValueError:
        return None
    if len(relative.parts) != 1 or relative.name in {"", ".", ".."}:
        raise LinearError("credential metadata is unsafe")
    return directory


def _has_exact_systemd_acl(fd: int, uid: int, permission: int) -> bool:
    """Match Linux's binary POSIX ACL shape without trusting stat's mask bits."""
    expected = (
        (_ACL_USER_OBJ, permission, _ACL_UNDEFINED_ID),
        (_ACL_USER, permission, uid),
        (_ACL_GROUP_OBJ, 0, _ACL_UNDEFINED_ID),
        (_ACL_MASK, permission, _ACL_UNDEFINED_ID),
        (_ACL_OTHER, 0, _ACL_UNDEFINED_ID),
    )
    try:
        raw = os.getxattr(fd, "system.posix_acl_access")
    except (AttributeError, OSError):
        return False
    if len(raw) != _ACL_HEADER.size + len(expected) * _ACL_ENTRY.size:
        return False
    if _ACL_HEADER.unpack_from(raw)[0] != _POSIX_ACL_XATTR_VERSION:
        return False
    actual = tuple(
        _ACL_ENTRY.unpack_from(raw, offset)
        for offset in range(_ACL_HEADER.size, len(raw), _ACL_ENTRY.size)
    )
    return actual == expected


def _systemd_credential_directory_is_safe(fd: int, uid: int) -> bool:
    metadata = os.fstat(fd)
    return (
        uid != 0
        and stat.S_ISDIR(metadata.st_mode)
        and metadata.st_uid == 0
        and metadata.st_gid == 0
        and stat.S_IMODE(metadata.st_mode) == 0o550
        and _has_exact_systemd_acl(fd, uid, 0o5)
    )


def _credential_metadata_is_safe(fd: int, *, systemd_credential: bool) -> bool:
    metadata = os.fstat(fd)
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
        return False
    mode = stat.S_IMODE(metadata.st_mode)
    if systemd_credential:
        uid = os.geteuid()
        return (
            metadata.st_uid == 0
            and metadata.st_gid == 0
            and mode == 0o440
            and _has_exact_systemd_acl(fd, uid, 0o4)
        )
    return metadata.st_uid in {0, os.geteuid()} and mode & 0o077 == 0


def read_token(path: Path) -> str:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    credentials_directory = _systemd_credentials_directory(path)
    try:
        if credentials_directory is None:
            fd = os.open(path, flags)
        else:
            directory_flags = (
                os.O_RDONLY
                | getattr(os, "O_CLOEXEC", 0)
                | getattr(os, "O_DIRECTORY", 0)
                | getattr(os, "O_NOFOLLOW", 0)
            )
            directory_fd = os.open(credentials_directory, directory_flags)
            try:
                if not _systemd_credential_directory_is_safe(directory_fd, os.geteuid()):
                    raise LinearError("credential metadata is unsafe")
                fd = os.open(path.name, flags, dir_fd=directory_fd)
            finally:
                os.close(directory_fd)
    except OSError as exc:
        raise LinearError("credential could not be opened") from exc
    try:
        metadata = os.fstat(fd)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
            raise LinearError("credential is not a single-link regular file")
        if not _credential_metadata_is_safe(
            fd,
            systemd_credential=credentials_directory is not None,
        ):
            raise LinearError("credential metadata is unsafe")
        if metadata.st_size < 16 or metadata.st_size > 4097:
            raise LinearError("credential size outside allowed bounds")
        collected = bytearray()
        while len(collected) <= 4097:
            chunk = os.read(fd, 4098 - len(collected))
            if not chunk:
                break
            collected.extend(chunk)
        raw = bytes(collected)
        if len(raw) != metadata.st_size:
            raise LinearError("credential changed while being read")
    finally:
        os.close(fd)
    token = raw.rstrip(b"\r\n")
    if TOKEN_RE.fullmatch(token) is None:
        raise LinearError("credential token is malformed")
    return token.decode("ascii")


def _numeric_header(headers: object, name: str) -> int | None:
    getter = getattr(headers, "get", None)
    if getter is None:
        return None
    value = getter(name)
    if (
        value is None
        or not isinstance(value, str)
        or not 1 <= len(value) <= 19
        or not value.isascii()
        or not value.isdigit()
    ):
        return None
    parsed = int(value)
    return parsed if parsed <= (2**63 - 1) else None


def _rate_limit_telemetry(headers: object) -> RateLimitTelemetry:
    return RateLimitTelemetry(
        requests_remaining=_numeric_header(headers, "X-RateLimit-Requests-Remaining"),
        complexity=_numeric_header(headers, "X-Complexity"),
        complexity_remaining=_numeric_header(headers, "X-RateLimit-Complexity-Remaining"),
    )


class LinearClient:
    def __init__(
        self,
        endpoint: str,
        *,
        proxy_socket: Path,
        team_ids: tuple[str, ...],
        token_file: Path,
        authorization_scheme: str,
        timeout_seconds: int,
        response_max_bytes: int,
        opener: Any | None = None,
    ) -> None:
        self._endpoint = endpoint
        self._team_ids = team_ids
        self._token_file = token_file
        self._authorization_scheme = authorization_scheme
        self._timeout = timeout_seconds
        self._max_bytes = response_max_bytes
        self._opener = opener or urllib.request.build_opener(
            UnixProxyHTTPSHandler(proxy_socket),
            _NoRedirect(),
        )

    def query_snapshot(
        self,
        lanes: tuple[LaneConfig, ...],
        label_prefix: str,
        snapshot_issue_limit: int,
        *,
        route_host: str,
        discover_unrouted: bool = False,
    ) -> LinearResponse:
        """Run the sole supported operation. This class exposes no write method."""
        token = read_token(self._token_file)
        authorization = token if self._authorization_scheme == "api_key" else f"Bearer {token}"
        label_names = [f"{label_prefix}{lane.id}@{route_host}" for lane in lanes]
        variables: dict[str, object] = {
            "teamIds": list(self._team_ids),
            "issueLimit": snapshot_issue_limit,
        }
        if discover_unrouted:
            query = LINEAR_DISCOVERY_QUERY
            variables["labelPrefix"] = label_prefix
        else:
            query = LINEAR_QUERY
            variables["labelNames"] = label_names
        body = json.dumps(
            {
                "query": query,
                "variables": variables,
            },
            ensure_ascii=True,
            separators=(",", ":"),
        ).encode("ascii")
        request = urllib.request.Request(
            self._endpoint,
            data=body,
            headers={
                "Authorization": authorization,
                "Content-Type": "application/json",
                "User-Agent": "Ratatosk/1",
            },
            method="POST",
        )
        telemetry = RateLimitTelemetry(None, None, None)
        try:
            with self._opener.open(request, timeout=self._timeout) as response:
                status = getattr(response, "status", response.getcode())
                if status != 200:
                    raise LinearError("Linear returned a non-success status")
                telemetry = _rate_limit_telemetry(response.headers)
                length = response.headers.get("Content-Length")
                if length is not None:
                    try:
                        if int(length) > self._max_bytes:
                            raise LinearError("Linear response exceeds its size cap")
                    except ValueError as exc:
                        raise LinearError("Linear response length is malformed") from exc
                raw = response.read(self._max_bytes + 1)
        except LinearError:
            raise
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise LinearError("Linear query transport failed") from exc
        if len(raw) > self._max_bytes:
            raise LinearError("Linear response exceeds its size cap")
        try:
            payload = strict_json_bytes(raw, max_bytes=self._max_bytes)
        except DataError as exc:
            raise LinearError("Linear response JSON is invalid") from exc
        return LinearResponse(payload, telemetry)


def _object(value: object, where: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise LinearError(f"{where} shape is invalid")
    return value


def _bounded_connection_nodes(value: object, where: str, limit: int) -> list[Any]:
    connection = _object(value, where)
    page_info = _object(connection.get("pageInfo"), f"{where} page info")
    if page_info.get("hasNextPage") is not False:
        raise LinearError(f"{where} result is not bounded to one page")
    nodes = connection.get("nodes")
    if not isinstance(nodes, list) or len(nodes) > limit:
        raise LinearError(f"{where} node count is invalid")
    return nodes


def parse_snapshot_response(
    payload: object,
    lanes: tuple[LaneConfig, ...],
    label_prefix: str,
    allowed_team_ids: tuple[str, ...],
    snapshot_issue_limit: int,
    diagnostics: DiagnosticsConfig | None = None,
    *,
    route_host: str,
) -> dict[str, dict[str, LinearIssue]]:
    """Validate one bounded response and split configured and unrouted routes.

    A route is an endpoint label, ``<prefix><lane>@<host>``. A label that carries the
    prefix and no host names no lane: it is never a route here.
    """
    root = _object(payload, "GraphQL response")
    if root.get("errors"):
        raise LinearError("Linear GraphQL reported an error")
    data = _object(root.get("data"), "GraphQL data")
    issues_connection = _object(data.get("issues"), "issues connection")
    page_info = _object(issues_connection.get("pageInfo"), "issues page info")
    if page_info.get("hasNextPage") is not False:
        raise LinearError("snapshot result is not bounded to one page")
    nodes = issues_connection.get("nodes")
    if not isinstance(nodes, list) or len(nodes) > snapshot_issue_limit:
        raise LinearError("snapshot issue count exceeds its cap")

    lanes_by_label = {f"{label_prefix}{lane.id}@{route_host}": lane for lane in lanes}
    result: dict[str, dict[str, LinearIssue]] = {lane.id: {} for lane in lanes}
    if diagnostics is not None:
        result[diagnostics.id] = {}
    identifiers: set[str] = set()
    for raw_issue in nodes:
        issue = _object(raw_issue, "issue")
        identifier = issue.get("identifier")
        if not isinstance(identifier, str) or ISSUE_IDENTIFIER_RE.fullmatch(identifier) is None:
            raise LinearError("issue identifier is invalid")
        if identifier in identifiers:
            raise LinearError("duplicate issue identifier")
        identifiers.add(identifier)
        team = _object(issue.get("team"), "issue team")
        if team.get("id") not in allowed_team_ids:
            raise LinearError("issue team is outside the snapshot")
        state = _object(issue.get("state"), "issue state").get("type")
        if not isinstance(state, str) or state not in STATE_TYPES:
            raise LinearError("issue state is invalid")
        labels = _bounded_connection_nodes(issue.get("labels"), "issue labels", 128)
        label_names: list[str] = []
        for raw_label in labels:
            name = _object(raw_label, "issue label").get("name")
            if not isinstance(name, str) or len(name) > 128:
                raise LinearError("issue label is invalid")
            label_names.append(name)
        if len(label_names) != len(set(label_names)):
            raise LinearError("issue labels are duplicated")
        label_name_set = set(label_names)
        matched_lanes = [
            lane for label, lane in lanes_by_label.items() if label in label_name_set
        ]
        unrouted_tokens: set[str] = set()
        has_invalid_route_label = False
        if diagnostics is not None:
            for name in label_names:
                if not name.startswith(label_prefix) or name in lanes_by_label:
                    continue
                token = name[len(label_prefix) :]
                endpoint = token.split("@")
                if len(endpoint) == 1:
                    # No host: not an endpoint, so not a route for any lane.
                    continue
                if (
                    len(endpoint) == 2
                    and LANE_RE.fullmatch(endpoint[0]) is not None
                    and ROUTE_HOST_RE.fullmatch(endpoint[1]) is not None
                ):
                    if endpoint[1] == route_host:
                        unrouted_tokens.add(token)
                    continue
                has_invalid_route_label = True
        has_unrouted_route = bool(unrouted_tokens or has_invalid_route_label)
        if not matched_lanes and not has_unrouted_route:
            continue

        for lane in matched_lanes:
            lane_result = result[lane.id]
            if len(lane_result) >= lane.issue_limit:
                raise LinearError(f"lane {lane.id} issue count exceeds its cap")
            lane_result[identifier] = LinearIssue(identifier)
        if diagnostics is not None and has_unrouted_route:
            diagnostics_result = result[diagnostics.id]
            if len(diagnostics_result) >= diagnostics.issue_limit:
                raise LinearError("diagnostics issue count exceeds its cap")
            diagnostics_result[identifier] = LinearIssue(
                identifier,
                tuple(sorted(unrouted_tokens)),
                has_invalid_route_label,
            )
    return result
