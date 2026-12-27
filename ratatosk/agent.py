"""Agent-side Ratatosk commands: route, clear, scan, frame and the Claude Stop hook.

These commands run as the agent's own Unix user. They perform the protocol's
Linear transaction themselves and print the canonical frame, so a routing
turn ends with its receipt by construction.

The turn ledger records every route and clear as one operation, keyed by
agent session. Only an exact final-response acknowledgement (the Stop hook,
or ``frame --ack``) consumes a verified route; scans only read it.
"""

from __future__ import annotations

import errno
import fcntl
import grp
import hashlib
import json
import os
import pwd
import re
import stat
import sys
import tempfile
import time
import unicodedata
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone, tzinfo
from pathlib import Path
from typing import Any, Callable, Iterator

from .agent_linear import INBOUND_QUERY, TRACKED_QUERY, AgentLinear, LinearAgentError, safe_text
from .common import (
    REGULAR_READ_FLAGS, ConfigError, DataError, RatatoskError, canonical_json_bytes, is_plain_int,
    secure_read, strict_json_bytes,
)
from .config import ReaderConfig, ReaderLaneConfig, load_reader_config
from .heartbeat import Liveness, check_heartbeat
from .protocol import (
    DESTINATION_RE,
    DISPLAY_ZONE_DEFAULT,
    ISSUE_RE,
    MAX_ROUTES,
    OWNER_DESTINATION,
    ROUTE_LINE,
    ROUTE_LINE_RUNG,
    ZONE_ABBREVIATION,
    ProtocolUpdate,
    Route,
    display_zone,
    protocol_transition,
    release_identity,
    render_protocol_update,
    render_receipt,
    turn_end_stanza,
    validate_protocol_update,
    validate_route,
)
from .relay import validate_relay


HOST_FILE = Path("/etc/ratatosk/host.json")
HOST_ZONE_KEY = "display_time_zone"
HOST_UNRINGABLE_KEY = "unringable_endpoints"
READERS_DIR = Path("/etc/ratatosk/readers")
IDENTITY_NAME = ".ratatosk.json"
IDENTITY_MAX_BYTES = 4096
HOST_FILE_MAX_BYTES = 16 * 1024
HOST_ENDPOINTS_MAX = 256
TRACKED_LABEL = "ratatosk:tracked"
ORPHANS_NOT_CLAIMED = "orphans n/a (no claimed Linear teams)"
BODY_MAX_BYTES = 16 * 1024
HOOK_INPUT_MAX_BYTES = 1024 * 1024
SETTINGS_MAX_BYTES = 1024 * 1024
LEDGER_MAX_BYTES = 256 * 1024
LEDGER_SCHEMA_VERSION = 1
LEDGER_RETENTION = timedelta(days=7)
PROTOCOL_STATE_MAX_BYTES = 64 * 1024
PROTOCOL_STATE_SCHEMA_VERSION = 1
PROTOCOL_SESSION_RETENTION = timedelta(days=30)
PROTOCOL_SESSIONS_MAX = 64
SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")
SCAN_ISSUE_CAP = 1000
TITLE_MAX = 60
FINISHED_STATES = frozenset({"completed", "canceled"})
READBACK_DELAYS = (0, 2, 4)
SELF_NEEDS = "collect the owner's answer and route onward"
HOOK_COMMAND = "/usr/local/sbin/ratatoskctl hook claude-stop"
SESSION_ENV = "CLAUDE_CODE_SESSION_ID"
HANDBOOKS = ("CLAUDE.md", "AGENTS.md")
TEAM_KEY_RE = re.compile(r"[A-Z][A-Z0-9]{0,15}\Z")
ENDPOINT_RE = re.compile(r"([a-z0-9][a-z0-9_-]{0,63})@([a-z0-9][a-z0-9._-]{0,63})\Z")
SESSION_RE = re.compile(r"[A-Za-z0-9._-]{1,128}\Z")
NEEDS_RE = re.compile(r"^Needs:(.*)$", re.MULTILINE)
BIDI_CONTROLS = frozenset("\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")
# The frame is found by its form. Any zone's short name fits, so a frame from a host with another
# display zone still parses. Rows are matched by recipient, issue and ask, never by time.
FRAME_HEADER_RE = re.compile(
    r"┌─ Ratatosk routed ∙ \d{4}-\d\d-\d\d \d\d:\d\d:\d\d (?:UTC|"
    + ZONE_ABBREVIATION
    + r" \(\d\d:\d\d:\d\d UTC\))\Z"
)
FRAME_ROW_RE = re.compile(
    rf"([├└])({ROUTE_LINE}|{ROUTE_LINE_RUNG}) (.+?) \| issue: (\S+) \| needs: (.+?)( ─┐)?\Z"
)
CHECKED_HEADER_RE = re.compile(
    r"┌─ Ratatosk checked ∙ \d{4}-\d\d-\d\d \d\d:\d\d:\d\d (?:UTC|"
    + ZONE_ABBREVIATION
    + r" \(\d\d:\d\d:\d\d UTC\))\Z"
)
CHECKED_ROW = "└── no onward routes ─┐"
UPDATE_HEADER_RE = re.compile(
    r"╔═ Ratatosk PROTOCOL UPDATE ∙ \d{4}-\d\d-\d\d \d\d:\d\d:\d\d (?:UTC|"
    + ZONE_ABBREVIATION
    + r" \(\d\d:\d\d:\d\d UTC\)) ═+╗\Z"
)


class Refused(RatatoskError):
    """The request breaks a protocol rule; nothing was written."""


class Incomplete(RatatoskError):
    """Linear state is partial or unverified; no frame may be printed."""


@dataclass(frozen=True)
class Identity:
    root: Path
    team: str
    host: str
    label_prefix: str
    linear_teams: tuple[str, ...] | None
    live_endpoints: frozenset[str]
    # The zone that this host's frames show beside UTC.
    zone: tzinfo = timezone.utc
    # Local endpoints configured not to receive runtime session messages.
    unringable_endpoints: frozenset[str] = frozenset()

    @property
    def display(self) -> str:
        return f"{self.team} @ {self.host}"

    @property
    def endpoint(self) -> str:
        return f"{self.team}@{self.host}"

    @property
    def label(self) -> str:
        return f"{self.label_prefix}{self.endpoint}"

    @property
    def owner_label(self) -> str:
        return f"{self.label_prefix}{OWNER_DESTINATION}"

    def label_for(self, destination: str) -> str:
        if destination == OWNER_DESTINATION:
            return self.owner_label
        team, host = destination.split(" @ ")
        return f"{self.label_prefix}{team}@{host}"

    def is_holder(self, label: str) -> bool:
        """A holder is a live, registered team endpoint; unknown endpoints hold nothing."""
        return label.startswith(self.label_prefix) and label[len(self.label_prefix):] in self.live_endpoints

    def is_ringable(self, destination: str) -> bool:
        """True when a route recipient on this host can receive a session doorbell."""
        if destination in {OWNER_DESTINATION, self.display}:
            return False
        team, host = destination.split(" @ ")
        return host == self.host and f"{team}@{host}" not in self.unringable_endpoints


def _read_regular(path: Path, max_bytes: int, *, single_link: bool = True) -> tuple[bytes, os.stat_result]:
    fd = os.open(path, REGULAR_READ_FLAGS)
    try:
        metadata = os.fstat(fd)
        if not stat.S_ISREG(metadata.st_mode) or (single_link and metadata.st_nlink != 1):
            raise OSError("unexpected file type or link count")
        with os.fdopen(fd, "rb", closefd=False) as handle:
            return handle.read(max_bytes + 1), metadata
    finally:
        os.close(fd)


def _read_json(path: Path, max_bytes: int, where: str) -> dict[str, Any]:
    try:
        raw, _ = _read_regular(path, max_bytes)
    except OSError as exc:
        raise Refused(f"{where} is unreadable: {path}") from exc
    try:
        value = strict_json_bytes(raw, max_bytes=max_bytes)
    except DataError as exc:
        raise Refused(f"{where} is invalid: {exc}") from None
    if not isinstance(value, dict):
        raise Refused(f"{where} must be a JSON object")
    return value


def find_identity_root(start: Path) -> Path | None:
    for directory in (start, *start.parents):
        if (directory / IDENTITY_NAME).is_file():
            return directory
    return None


def _host_zone(host_raw: dict[str, Any], host_file: Path) -> tzinfo:
    try:
        return display_zone(host_raw.get(HOST_ZONE_KEY, DISPLAY_ZONE_DEFAULT))
    except DataError as exc:
        raise Refused(f"host file {host_file} is invalid: {exc}") from None


def host_zone(host_file: Path = HOST_FILE) -> tzinfo:
    """Return the host's display zone for a caller that has no identity: the hook and the formatter.

    They must still print a frame on a host without a host file, so every failure reads as UTC.
    A broken host file is reported by the commands that load the identity.
    """
    try:
        return _host_zone(_read_json(host_file, HOST_FILE_MAX_BYTES, "host file"), host_file)
    except Refused:
        return timezone.utc


def load_identity(cwd: Path, host_file: Path = HOST_FILE) -> Identity:
    host_raw = _read_json(host_file, HOST_FILE_MAX_BYTES, "host file")
    host = host_raw.get("host")
    prefix = host_raw.get("label_prefix")
    registry = host_raw.get("endpoints")
    if (
        set(host_raw) - {HOST_ZONE_KEY, HOST_UNRINGABLE_KEY} != {"schema_version", "host", "label_prefix", "endpoints"}
        or not is_plain_int(host_raw["schema_version"])
        or host_raw["schema_version"] != 1
        or not isinstance(host, str)
        or not isinstance(prefix, str)
        or not isinstance(registry, list)
        or len(registry) > HOST_ENDPOINTS_MAX
        or any(not isinstance(item, str) or ENDPOINT_RE.fullmatch(item) is None for item in registry)
    ):
        raise Refused(f"host file {host_file} is invalid")
    registry_set = frozenset(registry)
    unringable_raw = host_raw.get(HOST_UNRINGABLE_KEY, [])
    if (
        not isinstance(unringable_raw, list)
        or len(unringable_raw) > HOST_ENDPOINTS_MAX
        or any(
            not isinstance(item, str)
            or ENDPOINT_RE.fullmatch(item) is None
            or item not in registry_set
            or item.split("@", 1)[1] != host
            for item in unringable_raw
        )
        or len(set(unringable_raw)) != len(unringable_raw)
    ):
        raise Refused(f"host file {host_file} is invalid")
    zone = _host_zone(host_raw, host_file)
    root = find_identity_root(cwd.resolve())
    if root is None:
        raise Refused(f"no {IDENTITY_NAME} found from {cwd}")
    raw = _read_json(root / IDENTITY_NAME, IDENTITY_MAX_BYTES, IDENTITY_NAME)
    if (
        set(raw) - {"schema_version", "endpoints", "linear_teams"}
        or not is_plain_int(raw.get("schema_version"))
        or raw["schema_version"] != 1
    ):
        raise Refused(f"{IDENTITY_NAME} has an invalid schema")
    endpoints = raw.get("endpoints")
    if not isinstance(endpoints, dict) or host not in endpoints:
        raise Refused(f"{IDENTITY_NAME} defines no endpoint for host {host}")
    match = ENDPOINT_RE.fullmatch(str(endpoints[host]))
    if match is None or match.group(2) != host:
        raise Refused(f"{IDENTITY_NAME} endpoint for {host} is invalid")
    teams = raw.get("linear_teams")
    if "linear_teams" in raw and (
        not isinstance(teams, list)
        or any(not isinstance(key, str) or TEAM_KEY_RE.fullmatch(key) is None for key in teams)
    ):
        raise Refused(f"{IDENTITY_NAME} linear_teams is invalid")
    claimed = None if teams is None else tuple(teams)
    return Identity(root, match.group(1), host, prefix, claimed, registry_set, zone, frozenset(unringable_raw))


def parse_destination(text: str) -> str:
    value = text.strip()
    if value == OWNER_DESTINATION:
        return value
    compact = ENDPOINT_RE.fullmatch(value.replace(" ", ""))
    if compact is None:
        raise Refused(f"recipient {text!r} must be 'team @ host' or 'owner'")
    destination = f"{compact.group(1)} @ {compact.group(2)}"
    if DESTINATION_RE.fullmatch(destination) is None:
        raise Refused(f"recipient {text!r} is invalid")
    return destination


def read_body(source: str, stdin: Any = None) -> str:
    if source == "-":
        raw = (stdin or sys.stdin.buffer).read(BODY_MAX_BYTES + 1)
    else:
        try:
            raw, _ = _read_regular(Path(source), BODY_MAX_BYTES, single_link=False)
        except OSError as exc:
            raise Refused("comment body must be a readable regular file") from exc
    if not raw or len(raw) > BODY_MAX_BYTES:
        raise Refused("comment body size outside allowed bounds")
    try:
        body = raw.decode("utf-8", errors="strict").replace("\r\n", "\n")
    except UnicodeDecodeError as exc:
        raise Refused("comment body is not UTF-8") from exc
    if any(
        (unicodedata.category(ch) in {"Cc", "Zl", "Zp"} and ch not in "\n\t") or ch in BIDI_CONTROLS
        for ch in body
    ):
        raise Refused("comment body contains a control character, line separator or bidirectional formatting")
    return body.strip()


def _needs_values(body: str) -> list[str]:
    return [value.strip() for value in NEEDS_RE.findall(body)]


def _final_needs(body: str) -> str:
    """Return the one ``Needs:`` value, which must be the body's last line."""
    values = _needs_values(body)
    if not values:
        raise Refused("the comment must end with a 'Needs: ...' line at column 0")
    if len(values) > 1:
        raise Refused(f"the comment must end with exactly one 'Needs:' line (found {len(values)})")
    if not body.rstrip().splitlines()[-1].startswith("Needs:"):
        raise Refused("the 'Needs:' line must be the final line of the comment")
    return values[0]


def _is_none(value: str) -> bool:
    return value.rstrip(".").strip().lower() == "none"


def _issue_id(text: str) -> str:
    if ISSUE_RE.fullmatch(text) is None:
        raise Refused(f"issue {text!r} must look like ABC-123")
    return text


def _names_us(body: str, identity: Identity) -> bool:
    """True when a line other than the sender's ``Source:`` line names our endpoint."""
    return any(
        (identity.display in line or identity.endpoint in line)
        for line in body.splitlines()
        if not line.startswith("Source:")
    )


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(when: datetime) -> str:
    return when.astimezone(timezone.utc).isoformat(timespec="milliseconds")


def current_session() -> str:
    value = os.environ.get(SESSION_ENV, "")
    return value if SESSION_RE.fullmatch(value) else ""


def _verify_labels(
    linear: AgentLinear,
    issue: str,
    present: set[str],
    absent: set[str],
    sleep: Callable[[float], None],
) -> dict[str, Any]:
    names: set[str] = set()
    for delay in READBACK_DELAYS:
        sleep(delay)
        record = linear.issue(issue)
        names = {node["name"] for node in record["labels"]["nodes"]}
        if present <= names and not (absent & names):
            return record
    missing = sorted(present - names)
    lingering = sorted(absent & names)
    raise Incomplete(f"label read-back failed (missing {missing}, still present {lingering})")


# --- turn ledger -------------------------------------------------------------
#
# One JSON document per checkout, replaced atomically under a lock file:
#   {"schema_version": 1, "ops": {op_id: op}, "stops": {session: iso}}
# A route op moves intent -> posted -> verified; only an exact acknowledgement
# removes a verified route. A clear op moves intent -> posted -> done.


def ledger_path(state_dir: Path, root: Path) -> Path:
    digest = hashlib.sha256(str(root).encode("utf-8")).hexdigest()[:16]
    return state_dir / "ledger" / f"{digest}.json"


@contextmanager
def _flock(path: Path) -> Iterator[None]:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(path, flags | getattr(os, "O_NONBLOCK", 0), 0o600)
    try:
        metadata = os.fstat(fd)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
            raise OSError("lock file is not a single-link regular file")
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


ISO_STAMP_RE = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:[0-5]\d)", re.ASCII)


def _validate_ledger_timestamp(stamp: object) -> None:
    if not isinstance(stamp, str) or not ISO_STAMP_RE.fullmatch(stamp):
        raise DataError("invalid ledger timestamp")
    try:
        datetime.fromisoformat(stamp)
    except ValueError:
        raise DataError("invalid ledger timestamp") from None


def _load_ledger(path: Path) -> dict[str, Any]:
    try:
        raw, _ = _read_regular(path, LEDGER_MAX_BYTES)
    except FileNotFoundError:
        return {"schema_version": LEDGER_SCHEMA_VERSION, "ops": {}, "stops": {}}
    except OSError as exc:
        raise Incomplete(f"turn ledger {path} is unreadable") from exc
    try:
        value = strict_json_bytes(raw, max_bytes=LEDGER_MAX_BYTES)
        if (
            not isinstance(value, dict)
            or set(value) != {"schema_version", "ops", "stops"}
            or not is_plain_int(value["schema_version"])
            or value["schema_version"] != LEDGER_SCHEMA_VERSION
            or not isinstance(value["ops"], dict)
            or not isinstance(value["stops"], dict)
            or not all(isinstance(op, dict) and isinstance(op.get("kind"), str) for op in value["ops"].values())
        ):
            raise DataError("unexpected shape")
        for op in value["ops"].values():
            _validate_ledger_timestamp(op.get("created"))
        for stamp in value["stops"].values():
            _validate_ledger_timestamp(stamp)
    except DataError as exc:
        raise Incomplete(f"turn ledger {path} is corrupt ({exc}); move it aside and rerun") from None
    return value


def _save_ledger(path: Path, ledger: dict[str, Any]) -> None:
    raw = json.dumps(ledger, sort_keys=True, ensure_ascii=False).encode("utf-8")
    if len(raw) > LEDGER_MAX_BYTES:
        raise Incomplete("turn ledger exceeds its size cap; acknowledge pending routes first")
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=".ledger.")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


def ledger_update(state_dir: Path, root: Path, mutate: Callable[[dict[str, Any]], Any]) -> Any:
    """Run ``mutate`` on the ledger under its lock and persist any change atomically."""
    path = ledger_path(state_dir, root)
    with _flock(path.with_suffix(".lock")):
        ledger = _load_ledger(path)
        before = json.dumps(ledger, sort_keys=True)
        result = mutate(ledger)
        if json.dumps(ledger, sort_keys=True) != before:
            _save_ledger(path, ledger)
        return result


def ledger_read(state_dir: Path, root: Path) -> dict[str, Any]:
    path = ledger_path(state_dir, root)
    try:
        os.lstat(path)
    except FileNotFoundError:
        return {"schema_version": LEDGER_SCHEMA_VERSION, "ops": {}, "stops": {}}
    locked = False
    try:
        with _flock(path.with_suffix(".lock")):
            locked = True
            return _load_ledger(path)
    except OSError as exc:
        if locked or exc.errno not in {errno.EROFS, errno.EACCES, errno.EPERM}:
            raise
        # Writers replace the ledger atomically, so a read-only snapshot is complete.
        return _load_ledger(path)


def _op_rows(op: dict[str, Any]) -> list[Route]:
    return [
        Route(destination=r["to"], issue=op["issue"], needs=r["needs"], rung=r.get("rung") is True)
        for r in op.get("routes", [])
    ]


def _dedupe(rows: list[Route]) -> tuple[Route, ...]:
    seen: list[Route] = []
    for row in rows:
        if row not in seen:
            seen.append(row)
        elif row.rung:
            seen[seen.index(row)] = row
    return tuple(seen)


def _session_ops(ledger: dict[str, Any], session: str, state: str) -> dict[str, dict[str, Any]]:
    return {
        op_id: op
        for op_id, op in ledger["ops"].items()
        if op.get("kind") == "route" and op.get("session") == session and op.get("state") == state
    }


def pending_routes(ledger: dict[str, Any], session: str) -> tuple[Route, ...]:
    ops = sorted(_session_ops(ledger, session, "verified").values(), key=lambda op: op.get("created", ""))
    return _dedupe([row for op in ops for row in _op_rows(op)])


def incomplete_ops(ledger: dict[str, Any], session: str) -> list[dict[str, Any]]:
    return [
        op
        for op in ledger["ops"].values()
        if op.get("kind") == "route" and op.get("session") == session and op.get("state") in {"intent", "posted"}
    ]


def _ledger_cutoff(now: datetime) -> datetime:
    # Compare instants at the same millisecond precision used for ledger writes.
    return datetime.fromisoformat(_iso(now - LEDGER_RETENTION))


def _filter_expired_ops(ledger: dict[str, Any], now: datetime) -> None:
    cutoff = _ledger_cutoff(now)
    ledger["ops"] = {
        key: op for key, op in ledger["ops"].items() if datetime.fromisoformat(op["created"]) >= cutoff
    }


def _expire(ledger: dict[str, Any], state_dir: Path, root: Path, now: datetime) -> None:
    cutoff = _ledger_cutoff(now)
    for op_id, op in list(ledger["ops"].items()):
        if datetime.fromisoformat(op["created"]) < cutoff:
            if op.get("kind") == "route" and op.get("state") != "done":
                _log_miss(state_dir, root, f"expired-{op.get('state')}", [op.get("issue", "?")])
            del ledger["ops"][op_id]
    for session, stamp in list(ledger["stops"].items()):
        if datetime.fromisoformat(stamp) < cutoff:
            del ledger["stops"][session]


def _op_id(kind: str, session: str, issue: str, parts: list[str], body: str) -> str:
    material = json.dumps([kind, session, issue, sorted(parts), body], ensure_ascii=False)
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:20]


def _describe(op: dict[str, Any]) -> str:
    targets = ", ".join(r["to"] for r in op.get("routes", [])) or "?"
    return f"{op.get('issue')} → {targets} ({op.get('state')})"


# --- route / clear -----------------------------------------------------------


def _post_comment(
    linear: AgentLinear,
    issue: dict[str, Any],
    body: str,
    op: dict[str, Any],
) -> tuple[dict[str, Any], bool]:
    """Post the op's comment once; a rerun of the same op reuses it.

    A resumed op without a recorded comment may have crashed between posting and
    recording, so it looks for its own identical comment created since the op began.
    """
    if op.get("comment"):
        return linear.verify_comment(op["comment"], issue["id"], body), True
    existing = linear.own_comment(issue["id"], body, op["created"]) if op.get("resumed") else None
    comment = existing or linear.create_comment(issue["id"], body)
    return linear.verify_comment(comment["id"], issue["id"], body), existing is not None


def can_ring(session: str) -> bool:
    """Whether this agent runtime can message another session.

    Session messages are a feature of the agent runtime, not of Ratatosk. Ratatosk knows one
    runtime that has them, Claude Code, and recognises it by its session variable. In every
    other runtime a route is complete without a ring, and Ratatosk never mentions one.
    """
    return bool(session)


def doorbell(identity: Identity, issue: str, destinations: list[str], session: str) -> dict[str, Any] | None:
    """The doorbell message for a route's team recipients on this host.

    The owner has no session, and a session on another host cannot be reached
    (PROTOCOL.md, "Session messages"). Ratatosk sends nothing: the agent rings with its
    runtime's own messaging and records it with ``ratatoskctl frame --rung``.
    """
    if not can_ring(session):
        return None
    here = [d for d in destinations if identity.is_ringable(d)]
    if not here:
        return None
    message = (
        f"Ratatosk doorbell: {issue} from {identity.display}. "
        f"Run ratatoskctl scan --live; this rings for {issue} only."
    )
    return {"to": here, "message": message}


def ring_lines(bell: dict[str, Any] | None, issue: str) -> list[str]:
    """Tell the sending agent to ring now and to record it; the frame then draws the double arrow."""
    if not bell:
        return []
    teams = ", ".join(bell["to"])
    if len(bell["to"]) == 1:
        how = (
            "send the line below to its one live session with your runtime's session message "
            f"(Claude Code: SendMessage), then run: ratatoskctl frame --rung {issue}."
        )
    else:
        one = bell["to"][0].replace(" ", "")
        how = (
            "send the line below to each team's one live session with your runtime's session message "
            f"(Claude Code: SendMessage), then run for each team reached: ratatoskctl frame --rung {issue}:{one}."
        )
    return [
        f"Ring {teams} now: {how} No reachable session, or several for one team: do neither, "
        "and do not report a missing session. Do not ring from a turn that a doorbell started.",
        bell["message"],
    ]


def _rung_marks(values: list[str]) -> list[tuple[str, str | None]]:
    marks: list[tuple[str, str | None]] = []
    for value in values:
        issue, _, team = value.partition(":")
        destination = parse_destination(team) if team.strip() else None
        if destination == OWNER_DESTINATION:
            raise Refused("the owner has no session to ring")
        marks.append((_issue_id(issue.strip()), destination))
    return marks


def _mark_rung(
    ledger: dict[str, Any], identity: Identity, session: str, marks: list[tuple[str, str | None]]
) -> None:
    """Record that this session rang the team recipients of its unacknowledged routes."""
    verified = _session_ops(ledger, session, "verified").values()
    for issue, destination in marks:
        ringable = [
            row
            for op in verified
            if op.get("issue") == issue
            for row in op.get("routes", [])
            if identity.is_ringable(row["to"])
        ]
        teams = sorted({row["to"] for row in ringable})
        if destination is None and len(teams) > 1:
            raise Refused(
                f"{issue} has several recipients on this host ({', '.join(teams)}); "
                f"name the team that was rung: --rung {issue}:{teams[0].replace(' ', '')}"
            )
        hit = False
        for row in ringable:
            if destination in {None, row["to"]}:
                row["rung"] = True
                hit = True
        if not hit:
            if destination is not None and destination.replace(" ", "") in identity.unringable_endpoints:
                raise Refused(f"{destination} is configured as unringable on {identity.host}")
            whom = destination or "a team"
            raise Refused(
                f"no route to {whom} on {issue} that this session can mark as rung: "
                "it rings only a ringable team on this host, for a route that it sent and has not yet framed"
            )


def route(
    identity: Identity,
    linear: AgentLinear,
    *,
    issue: str,
    recipients: list[str],
    needs: str,
    body: str,
    state_dir: Path,
    session: str = "",
    sleep: Callable[[float], None] = time.sleep,
    when: datetime | None = None,
) -> dict[str, Any]:
    issue = _issue_id(issue)
    destinations: list[str] = []
    for text in recipients:
        destination = parse_destination(text)
        if destination not in destinations:
            destinations.append(destination)
    if identity.display in destinations:
        raise Refused("route to another team; to pair the owner with ourselves, use --to owner alone")
    try:
        rows = [validate_route(Route(destination=d, issue=issue, needs=needs.strip())) for d in destinations]
        if all(d == OWNER_DESTINATION for d in destinations):
            rows.append(validate_route(Route(destination=identity.display, issue=issue, needs=SELF_NEEDS)))
    except DataError as exc:
        raise Refused(f"--needs cannot appear in the frame: {exc}") from None
    for destination in destinations:
        if destination != OWNER_DESTINATION and destination.replace(" ", "") not in identity.live_endpoints:
            raise Refused(f"recipient {destination} is not a live endpoint in the host registry")
    value = _final_needs(body)
    if not value or _is_none(value):
        raise Refused("a route comment ends with one actionable 'Needs:' line, not 'Needs: none'")
    for destination in destinations:
        if destination != OWNER_DESTINATION and destination not in body and destination.replace(" ", "") not in body:
            raise Refused(f"the comment body must name its recipient {destination}")

    op_id = _op_id("route", session, issue, destinations, body + "\0" + needs.strip())
    now = when or _now()
    stored = [{"to": r.destination, "needs": r.needs} for r in rows]

    def begin(ledger: dict[str, Any]) -> dict[str, Any]:
        _expire(ledger, state_dir, identity.root, _now())
        op = ledger["ops"].get(op_id)
        combined = _dedupe([*pending_routes(ledger, session), *rows])
        if len(combined) > MAX_ROUTES:
            raise Refused(
                f"this session already holds {len(combined) - len(rows)} unacknowledged routes; "
                "end the turn with their frame (ratatoskctl frame) before routing more"
            )
        render_receipt("routed", combined, when=now, zone=identity.zone)
        if op is not None:
            return {**op, "resumed": True}
        op = {"kind": "route", "session": session, "created": _iso(_now()), "issue": issue,
              "state": "intent", "comment": None, "routes": stored}
        ledger["ops"][op_id] = op
        return dict(op)

    path = ledger_path(state_dir, identity.root)
    with _flock(path.with_suffix(".op.lock")):
        try:
            record = linear.issue(issue)
            targets = {identity.label_for(row.destination) for row in rows}
            present = {node["name"] for node in record["labels"]["nodes"]}
            label_ids = {label: linear.resolve_label(label, record) for label in sorted((targets | {TRACKED_LABEL}) - present)}
        except LinearAgentError as exc:
            raise Refused(f"preflight failed before any write: {exc}") from None
        op = ledger_update(state_dir, identity.root, begin)
        # A rerun of a route that already verified asks for no second ring.
        asked = op.get("state") == "verified"
        added: list[str] = []
        stage = "tracking"
        try:
            if TRACKED_LABEL in label_ids:
                linear.add_label(record["id"], label_ids[TRACKED_LABEL])
                added.append(TRACKED_LABEL)
            stage = "comment"
            comment, reused = _post_comment(linear, record, body, op)
            ledger_update(state_dir, identity.root, lambda l: l["ops"][op_id].update(
                state="posted" if l["ops"][op_id]["state"] == "intent" else l["ops"][op_id]["state"],
                comment=comment["id"]))
            stage = "labels"
            for label in sorted(targets - present):
                linear.add_label(record["id"], label_ids[label])
                added.append(label)
            _verify_labels(linear, issue, targets | {TRACKED_LABEL}, set(), sleep)
        except (LinearAgentError, Incomplete) as exc:
            where = {"tracking": "nothing was posted", "comment": "the comment may be posted",
                     "labels": "the comment is posted"}[stage]
            raise Incomplete(
                f"route on {issue} is unverified ({where}): {exc}. "
                "Rerun the same command; it resumes this operation."
            ) from None
        ledger_update(state_dir, identity.root, lambda l: l["ops"][op_id].update(state="verified"))
        combined = pending_routes(ledger_read(state_dir, identity.root), session)
    routed_frame = render_receipt("routed", combined, when=when, zone=identity.zone)
    update_frame = pending_protocol_receipt(state_dir, identity.root, session, when=when, zone=identity.zone)
    frame = _join_frames(update_frame, routed_frame) or routed_frame
    return {
        "ok": True,
        "command": "route",
        "issue": issue,
        "operation": op_id,
        "comment_id": comment["id"],
        "comment_reused": reused,
        "labels_added": added,
        "routes": [{"to": r.destination, "needs": r.needs} for r in rows],
        "pending_routes": len(combined),
        "doorbell": None if asked else doorbell(identity, issue, destinations, session),
        "receipt": frame,
    }


def clear(
    identity: Identity,
    linear: AgentLinear,
    *,
    issue: str,
    body: str,
    state_dir: Path,
    owner: bool = False,
    session: str = "",
    sleep: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    issue = _issue_id(issue)
    if not _is_none(_final_needs(body)):
        raise Refused(
            "a clear comment ends with exactly one 'Needs: none'; "
            "send any onward ask with ratatoskctl route first"
        )
    target = identity.owner_label if owner else identity.label
    op_id = _op_id("clear-owner" if owner else "clear", session, issue, [target], body)

    def begin(ledger: dict[str, Any]) -> tuple[dict[str, Any], str, set[str]]:
        now = _now()
        _expire(ledger, state_dir, identity.root, now)
        op = ledger["ops"].get(op_id)
        if op is None:
            # A refused clear can be retried after routing. Keep its original start.
            op = ledger["ops"][op_id] = {
                "kind": "clear", "session": session, "created": _iso(now), "issue": issue,
                "state": "intent", "comment": None, "summary": None,
            }
        else:
            op = {**op, "resumed": True}
        since = _clear_since(ledger, session, issue, op["created"])
        return op, since, _own_comments(ledger, issue)

    path = ledger_path(state_dir, identity.root)
    with _flock(path.with_suffix(".op.lock")):
        op, since, own = ledger_update(state_dir, identity.root, begin)
        if op["state"] == "done":
            return _clear_result(issue, op, reused=True)
        record = linear.issue(issue)
        names = {node["name"] for node in record["labels"]["nodes"]}
        label_id = None
        if op["state"] == "posted" and target not in names:
            # A lost reply can leave the mutation applied and the ledger at posted.
            comment_reused = True
            if owner and identity.label not in names:
                raise Incomplete(f"cannot confirm owner clear on {issue}: caller no longer holds it")
        else:
            if identity.label not in names:
                raise Refused(f"{identity.display} does not hold {issue}")
            if owner and identity.owner_label not in names:
                raise Refused(f"{issue} carries no {identity.owner_label}")
            _check_baton(identity, record, names - {target}, issue)
            try:
                if not owner:
                    _refuse_newer_asks(identity, linear, record, since, own)
                comment, comment_reused = _post_comment(linear, record, body, op)
            except LinearAgentError as exc:
                raise Incomplete(f"result comment on {issue} is unverified: {exc}. Rerun the same command.") from None
            own.add(comment["id"])
            op.update(state="posted", comment=comment["id"])
            ledger_update(state_dir, identity.root, lambda l: l["ops"][op_id].update(
                state="posted", comment=comment["id"]))
            label_id = next(n["id"] for n in record["labels"]["nodes"] if n["name"] == target)
            try:
                linear.remove_label(record["id"], label_id)
                record = _verify_labels(linear, issue, set(), {target}, sleep)
            except (LinearAgentError, Incomplete) as exc:
                raise Incomplete(
                    f"result comment {comment['id']} is on {issue}, but the clear is unverified: {exc}"
                ) from None

        _confirm_clear(identity, linear, record, issue, target, owner, since, own, sleep, label_id)
        summary = _clear_summary(identity, issue, record, owner)
        ledger_update(state_dir, identity.root, lambda l: l["ops"][op_id].update(state="done", summary=summary))
    return _clear_result(issue, {**op, "summary": summary}, reused=comment_reused)


def _clear_since(ledger: dict[str, Any], session: str, issue: str, created: str) -> str:
    starts = [created]
    starts.extend(route["created"] for route in _session_ops(ledger, session, "verified").values()
                  if route.get("issue") == issue)
    return min(starts, key=datetime.fromisoformat)


def _confirm_clear(
    identity: Identity, linear: AgentLinear, record: dict[str, Any], issue: str,
    target: str, owner: bool, since: str, own: set[str],
    sleep: Callable[[float], None], label_id: str | None,
) -> None:
    remaining = {node["name"] for node in record["labels"]["nodes"]}
    try:
        _check_baton(identity, record, remaining, issue)
        if not owner:
            _refuse_newer_asks(identity, linear, record, since, own)
    except Refused as exc:
        # A resumed operation has no saved label UUID. Resolve only on conflict.
        if label_id is None:
            try:
                label_id = linear.resolve_label(target, record)
            except LinearAgentError as error:
                raise Incomplete(f"cannot resolve {target} to restore it on {issue}: {error}") from None
        _restore(linear, record, label_id, target, issue, sleep)
        raise Incomplete(f"{exc}; Ratatosk restored {target} on {issue}") from None
    except LinearAgentError as exc:
        raise Incomplete(f"clear on {issue} is unverified: {exc}") from None


def _check_baton(identity: Identity, record: dict[str, Any], remaining: set[str], issue: str) -> None:
    """Refuse a state where an unfinished issue, or the owner inbox, has no team holding it."""
    holders = {name for name in remaining if identity.is_holder(name)}
    if holders:
        return
    if identity.owner_label in remaining:
        raise Refused(
            f"{issue} would leave {identity.owner_label} with no team. Record the owner's answer "
            "and run ratatoskctl clear --owner first, or route the next step to a team."
        )
    if record["state"]["type"] not in FINISHED_STATES:
        raise Refused(
            f"{issue} is not finished and no other team holds it. Route the next step first "
            "(ratatoskctl route), or mark the issue Done or Canceled."
        )


def _own_comments(ledger: dict[str, Any], issue: str) -> set[str]:
    """Exclude our results and outbound asks, which can name us as their sender."""
    return {
        op["comment"]
        for op in ledger["ops"].values()
        if op["kind"] in {"route", "clear"} and op.get("issue") == issue and isinstance(op.get("comment"), str)
    }


def _refuse_newer_asks(
    identity: Identity, linear: AgentLinear, record: dict[str, Any], since: str, own_comments: set[str]
) -> None:
    """Include the first millisecond of the handoff despite the query's strict gt."""
    since = _iso(datetime.fromisoformat(since) - timedelta(milliseconds=1))
    for comment in linear.comments_after(record["id"], since):
        if comment["id"] in own_comments:
            continue
        body = re.sub(r"\r\n?|[\u2028\u2029]", "\n", comment["body"])
        if any(not _is_none(v) for v in _needs_values(body)) and _names_us(body, identity):
            raise Refused(f"comment {comment['id']} is a newer ask to {identity.display}; keep the endpoint")


def _restore(
    linear: AgentLinear, record: dict[str, Any], label_id: str, label: str, issue: str, sleep: Callable[[float], None]
) -> None:
    try:
        linear.add_label(record["id"], label_id)
        _verify_labels(linear, issue, {label}, set(), sleep)
    except (LinearAgentError, Incomplete) as exc:
        raise Incomplete(f"{label} was removed from {issue} and could not be restored: {exc}") from None


def _clear_summary(identity: Identity, issue: str, record: dict[str, Any], owner: bool) -> str:
    names = {node["name"] for node in record["labels"]["nodes"]}
    holders = sorted(name[len(identity.label_prefix):] for name in names if identity.is_holder(name))
    held_by = ", ".join(holders) or safe_text(record["state"]["name"], 40)
    removed = identity.owner_label if owner else identity.display
    return f"Ratatosk cleared {removed} from {issue}; now held by: {held_by}"


def _clear_result(issue: str, op: dict[str, Any], *, reused: bool) -> dict[str, Any]:
    return {
        "ok": True,
        "command": "clear",
        "issue": issue,
        "comment_id": op.get("comment"),
        "comment_reused": reused,
        "summary": op["summary"],
    }


# --- scan --------------------------------------------------------------------


class RelayUnavailable(RatatoskError):
    """The watcher relay cannot vouch for our inbound queue."""


class WatcherSilent(RatatoskError):
    """The heartbeat beside our relay is missing, invalid, or older than its bound."""

    def __init__(self, liveness: Liveness) -> None:
        super().__init__(liveness.note())
        self.liveness = liveness


def handbook_warnings(root: Path) -> list[str]:
    try:
        stanza = turn_end_stanza()
    except DataError:
        return ["warning: the installed protocol has no readable turn-end stanza"]
    warnings = []
    for name in HANDBOOKS:
        path = root / name
        if path.is_file() and not all(line in path.read_text(encoding="utf-8") for line in stanza):
            warnings.append(f"warning: {name} lacks the current Ratatosk turn-end stanza")
    return warnings


def protocol_state_path(state_dir: Path, root: Path) -> Path:
    digest = hashlib.sha256(str(root).encode("utf-8")).hexdigest()[:16]
    return state_dir / "protocol" / f"{digest}.json"


def _empty_protocol_state() -> dict[str, Any]:
    return {
        "schema_version": PROTOCOL_STATE_SCHEMA_VERSION,
        "protocol_version": "",
        "protocol_sha256": "",
        "read_at": "",
        "sessions": {},
        "pending": {},
    }


def _valid_digest(value: object) -> bool:
    return isinstance(value, str) and (value == "" or SHA256_RE.fullmatch(value) is not None)


def _pending_to_dict(update: ProtocolUpdate, created: str) -> dict[str, str]:
    return {
        "created": created,
        "destination": update.destination,
        "previous_sha256": update.previous_sha256,
        "previous_version": update.previous_version,
        "protocol_sha256": update.protocol_sha256,
        "protocol_version": update.protocol_version,
        "ratatosk_version": update.ratatosk_version,
    }


def _pending_from_dict(raw: object) -> ProtocolUpdate | None:
    if not isinstance(raw, dict):
        return None
    expected = {
        "created",
        "destination",
        "previous_sha256",
        "previous_version",
        "protocol_sha256",
        "protocol_version",
        "ratatosk_version",
    }
    if set(raw) != expected or not isinstance(raw["created"], str):
        return None
    try:
        return validate_protocol_update(
            ProtocolUpdate(
                destination=raw["destination"],
                protocol_version=raw["protocol_version"],
                protocol_sha256=raw["protocol_sha256"],
                ratatosk_version=raw["ratatosk_version"],
                previous_version=raw["previous_version"],
                previous_sha256=raw["previous_sha256"],
            )
        )
    except DataError:
        return None


def _load_protocol_state(path: Path) -> dict[str, Any]:
    try:
        raw, _ = _read_regular(path, PROTOCOL_STATE_MAX_BYTES)
        value = strict_json_bytes(raw, max_bytes=PROTOCOL_STATE_MAX_BYTES)
    except (OSError, DataError):
        return _empty_protocol_state()
    required = {"schema_version", "protocol_version", "protocol_sha256", "read_at", "sessions"}
    if (
        not isinstance(value, dict)
        or not (required <= set(value) <= (required | {"pending"}))
        or not is_plain_int(value["schema_version"])
        or value["schema_version"] != PROTOCOL_STATE_SCHEMA_VERSION
        or not isinstance(value["protocol_version"], str)
        or not _valid_digest(value["protocol_sha256"])
        or not isinstance(value["read_at"], str)
        or not isinstance(value["sessions"], dict)
    ):
        return _empty_protocol_state()
    normalized_sessions: dict[str, dict[str, str]] = {}
    for sid, entry in value["sessions"].items():
        if (
            not isinstance(sid, str)
            or SESSION_RE.fullmatch(sid) is None
            or not isinstance(entry, dict)
            or not ({"protocol_sha256", "seen_at"} <= set(entry) <= {"protocol_version", "protocol_sha256", "seen_at"})
            or not isinstance(entry.get("protocol_version", ""), str)
            or not _valid_digest(entry["protocol_sha256"])
            or not isinstance(entry["seen_at"], str)
        ):
            return _empty_protocol_state()
        normalized_sessions[sid] = {
            "protocol_version": entry.get("protocol_version", ""),
            "protocol_sha256": entry["protocol_sha256"],
            "seen_at": entry["seen_at"],
        }
    pending_raw = value.get("pending", {})
    if not isinstance(pending_raw, dict):
        return _empty_protocol_state()
    normalized_pending: dict[str, dict[str, str]] = {}
    for sid, entry in pending_raw.items():
        if not isinstance(sid, str) or (sid != "" and SESSION_RE.fullmatch(sid) is None):
            return _empty_protocol_state()
        if _pending_from_dict(entry) is None:
            return _empty_protocol_state()
        normalized_pending[sid] = dict(entry)
    return {
        "schema_version": PROTOCOL_STATE_SCHEMA_VERSION,
        "protocol_version": value["protocol_version"],
        "protocol_sha256": value["protocol_sha256"],
        "read_at": value["read_at"],
        "sessions": normalized_sessions,
        "pending": normalized_pending,
    }


def _save_protocol_state(path: Path, state: dict[str, Any]) -> None:
    raw = json.dumps(state, sort_keys=True, ensure_ascii=False).encode("utf-8")
    if len(raw) > PROTOCOL_STATE_MAX_BYTES:
        return
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=".protocol.")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


def _prune_protocol_sessions(sessions: dict[str, dict[str, str]], now: datetime) -> None:
    cutoff = _iso(now - PROTOCOL_SESSION_RETENTION)
    for sid, entry in list(sessions.items()):
        if str(entry.get("seen_at", "")) < cutoff:
            del sessions[sid]
    if len(sessions) > PROTOCOL_SESSIONS_MAX:
        keep = sorted(sessions.items(), key=lambda kv: kv[1].get("seen_at", ""))[-PROTOCOL_SESSIONS_MAX:]
        sessions.clear()
        sessions.update(keep)


def _expire_pending_updates(pending: dict[str, dict[str, str]], now: datetime) -> None:
    cutoff = _iso(now - LEDGER_RETENTION)
    for sid, entry in list(pending.items()):
        if str(entry.get("created", "")) < cutoff:
            del pending[sid]


def _installed_protocol(
    installed: tuple[str, str] | None = None,
    ratatosk_version: str | None = None,
) -> tuple[str, str, str]:
    info = release_identity()
    release_ver = ratatosk_version if ratatosk_version is not None else str(info["ratatosk_version"])
    if installed is not None:
        return installed[0], installed[1], release_ver
    return str(info["protocol_version"]), str(info["protocol_sha256"]), release_ver


def _join_frames(*frames: str | None) -> str | None:
    parts = [text for text in frames if text]
    return "\n\n".join(parts) if parts else None


def pending_protocol_update(
    state_dir: Path,
    root: Path,
    session: str = "",
    *,
    now: datetime | None = None,
) -> ProtocolUpdate | None:
    path = protocol_state_path(state_dir, root)
    try:
        os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError:
        # Protocol updates are advisory, even when the state cannot be inspected.
        return None
    when = now if now is not None else _now()
    try:
        with _flock(path.with_suffix(".lock")):
            state = _load_protocol_state(path)
            before = json.dumps(state, sort_keys=True)
            _expire_pending_updates(state["pending"], when)
            if json.dumps(state, sort_keys=True) != before:
                _save_protocol_state(path, state)
    except OSError:
        state = _load_protocol_state(path)
        _expire_pending_updates(state["pending"], when)
    return _pending_from_dict(state["pending"].get(session))


def pending_protocol_receipt(
    state_dir: Path,
    root: Path,
    session: str = "",
    *,
    when: datetime | None = None,
    zone: tzinfo = timezone.utc,
) -> str | None:
    update = pending_protocol_update(state_dir, root, session, now=when)
    return render_protocol_update(update, when=when, zone=zone) if update is not None else None


def consume_protocol_update(
    state_dir: Path, root: Path, session: str = "", *,
    expected: ProtocolUpdate | None = None, now: datetime | None = None,
) -> ProtocolUpdate | None:
    path = protocol_state_path(state_dir, root)
    try:
        with _flock(path.with_suffix(".lock")):
            state = _load_protocol_state(path)
            pending = state["pending"]
            before = len(pending)
            _expire_pending_updates(pending, now if now is not None else _now())
            current = _pending_from_dict(pending.get(session))
            if current is not None and (expected is None or expected == current):
                del pending[session]
            else:
                current = None
            if len(pending) != before:
                _save_protocol_state(path, state)
            return current
    except OSError:
        return None


def protocol_warning(
    state_dir: Path,
    root: Path,
    session: str = "",
    *,
    installed: tuple[str, str] | None = None,
    when: datetime | None = None,
) -> str | None:
    """Return one slim warning when this checkout or live session has not read the installed protocol."""
    try:
        installed_ver, installed_sha, _ = _installed_protocol(installed)
    except DataError:
        return "warning: the installed protocol asset is unreadable"
    now = when if when is not None else _now()
    stamp = _iso(now)
    refresh_cutoff = _iso(now - timedelta(days=1))
    path = protocol_state_path(state_dir, root)
    unread = f"warning: protocol {installed_ver} is unread in this checkout; run: ratatoskctl protocol"
    if not session:
        try:
            os.lstat(path)
        except FileNotFoundError:
            return unread
        except OSError:
            pass
    session_sha = ""
    try:
        with _flock(path.with_suffix(".lock")):
            state = _load_protocol_state(path)
            before = json.dumps(state, sort_keys=True)
            checkout_ver = state["protocol_version"]
            checkout_sha = state["protocol_sha256"]
            if session:
                existing = state["sessions"].get(session)
                if existing is None:
                    state["sessions"][session] = {
                        "protocol_version": checkout_ver,
                        "protocol_sha256": checkout_sha,
                        "seen_at": stamp,
                    }
                    session_sha = checkout_sha
                else:
                    session_sha = existing["protocol_sha256"]
                    if existing["seen_at"] < refresh_cutoff:
                        existing["seen_at"] = stamp
            _prune_protocol_sessions(state["sessions"], now)
            _expire_pending_updates(state["pending"], now)
            if json.dumps(state, sort_keys=True) != before:
                _save_protocol_state(path, state)
    except OSError:
        state = _load_protocol_state(path)
        checkout_ver = state["protocol_version"]
        checkout_sha = state["protocol_sha256"]
        if session:
            existing = state["sessions"].get(session)
            session_sha = checkout_sha if existing is None else existing["protocol_sha256"]
    if not checkout_sha:
        return unread
    if checkout_sha != installed_sha:
        prior = safe_text(checkout_ver, 32)
        if prior and prior != installed_ver:
            return f"warning: protocol {installed_ver} installed (last read {prior}); run: ratatoskctl protocol"
        return f"warning: protocol {installed_ver} updated ({installed_sha[:8]}); run: ratatoskctl protocol"
    if session and session_sha != installed_sha:
        return f"warning: protocol {installed_ver} installed since this session started; run: ratatoskctl protocol"
    return None


def record_protocol_read(
    state_dir: Path,
    cwd: Path,
    session: str = "",
    *,
    installed: tuple[str, str] | None = None,
    ratatosk_version: str | None = None,
    host_file: Path = HOST_FILE,
    settled: bool = False,
    when: datetime | None = None,
) -> dict[str, Any] | None:
    """Record that this checkout (and active session, when known) read the installed protocol."""
    try:
        resolved = cwd.resolve()
        root = find_identity_root(resolved)
    except OSError:
        return None
    if root is None:
        return None
    try:
        identity: Identity | None = load_identity(resolved, host_file)
    except Refused:
        identity = None
    installed_ver, installed_sha, release_ver = _installed_protocol(installed, ratatosk_version)
    now = when if when is not None else _now()
    stamp = _iso(now)
    path = protocol_state_path(state_dir, root)
    updated = False
    update: ProtocolUpdate | None = None
    try:
        with _flock(path.with_suffix(".lock")):
            state = _load_protocol_state(path)
            _expire_pending_updates(state["pending"], now)
            prev_ver = state["protocol_version"]
            prev_sha = state["protocol_sha256"]
            sess_entry = state["sessions"].get(session) if session else None
            existing_pending = _pending_from_dict(state["pending"].get(session))
            if prev_sha != installed_sha:
                updated = True
                if identity is not None and not settled:
                    update = ProtocolUpdate(
                        destination=identity.display,
                        protocol_version=installed_ver,
                        protocol_sha256=installed_sha,
                        ratatosk_version=release_ver,
                        previous_version=prev_ver if prev_sha else "",
                        previous_sha256=prev_sha,
                    )
            elif session and sess_entry is not None and sess_entry["protocol_sha256"] != installed_sha:
                updated = True
                s_sha = sess_entry["protocol_sha256"]
                s_ver = sess_entry.get("protocol_version", "") if s_sha else ""
                if identity is not None and not settled:
                    update = ProtocolUpdate(
                        destination=identity.display,
                        protocol_version=installed_ver,
                        protocol_sha256=installed_sha,
                        ratatosk_version=release_ver,
                        previous_version=s_ver,
                        previous_sha256=s_sha,
                    )
            elif not settled and existing_pending is not None and existing_pending.protocol_sha256 == installed_sha:
                update = existing_pending
            state["protocol_version"] = installed_ver
            state["protocol_sha256"] = installed_sha
            state["read_at"] = stamp
            if session:
                state["sessions"][session] = {
                    "protocol_version": installed_ver,
                    "protocol_sha256": installed_sha,
                    "seen_at": stamp,
                }
            if settled:
                state["pending"].pop(session, None)
            elif update is not None and updated:
                state["pending"][session] = _pending_to_dict(update, stamp)
            _prune_protocol_sessions(state["sessions"], now)
            _save_protocol_state(path, state)
    except OSError:
        return None
    receipt = render_protocol_update(update, when=now, zone=identity.zone) if (update and identity) else None
    return {"updated": updated, "update": update, "receipt": receipt}


def _hook_in(settings: object) -> bool:
    if not isinstance(settings, dict):
        return False
    hooks = settings.get("hooks")
    entries = hooks.get("Stop") if isinstance(hooks, dict) else None
    for entry in entries if isinstance(entries, list) else []:
        for hook in (entry.get("hooks") if isinstance(entry, dict) else None) or []:
            if isinstance(hook, dict) and hook.get("command") == HOOK_COMMAND:
                return True
    return False


def hook_installed(settings_path: Path) -> bool:
    try:
        raw, _ = _read_regular(settings_path, SETTINGS_MAX_BYTES, single_link=True)
        return len(raw) <= SETTINGS_MAX_BYTES and _hook_in(json.loads(raw.decode("utf-8")))
    except (OSError, UnicodeDecodeError, ValueError, Refused, RecursionError):
        return False


def _owns_receipt_root(lane: ReaderLaneConfig) -> bool:
    """Whether the lane's reader profile belongs to the caller (it owns the receipt root)."""
    try:
        return os.stat(lane.receipt_path.parent, follow_symlinks=False).st_uid == os.geteuid()
    except OSError:
        return False


def relay_inbound(
    identity: Identity, readers_dir: Path = READERS_DIR, *, now: datetime | None = None
) -> tuple[list[str], str]:
    """Read this endpoint's pending IDs from the watcher relay, validated as the reader does.

    The relay is rewritten only when the queue changes, so its timestamp is the
    last change, not a liveness proof. When the reader configuration names a
    heartbeat bound, the heartbeat in the relay directory is that proof: a
    missing, invalid, or old one, or one that does not list the lane, raises
    ``WatcherSilent`` before the relay is read.
    The closing scan always asks Linear.
    A shared lane has one identical relay per reader profile. The caller's own
    profile is read first; another profile's relay that the caller may not read
    is skipped, never reported as the queue.
    """
    try:
        configs = sorted(readers_dir.glob("*.json"))
    except OSError:
        raise RelayUnavailable("reader configuration is unreadable") from None
    candidates: list[tuple[ReaderConfig, ReaderLaneConfig]] = []
    unreadable = 0
    for path in configs:
        try:
            config = load_reader_config(path)
        except (ConfigError, DataError, OSError) as exc:
            # The trusted config loader wraps open failures in ConfigError.
            if isinstance(exc, OSError) or isinstance(exc.__cause__, OSError):
                unreadable += 1
            continue
        lane = config.lanes.get(identity.team)
        if lane is not None:
            candidates.append((config, lane))
    if not candidates:
        if unreadable:
            raise RelayUnavailable("one or more reader configurations are unreadable by this process")
        raise RelayUnavailable(f"no readable reader lane for {identity.team} on this host")
    candidates.sort(key=lambda candidate: not _owns_receipt_root(candidate[1]))
    for config, lane in candidates:
        try:
            os.lstat(lane.relay_path)
        except PermissionError:
            continue
        except FileNotFoundError:
            exists = False
        except OSError:
            raise RelayUnavailable("relay metadata is unreadable") from None
        else:
            exists = True
        try:
            uid = pwd.getpwnam(lane.expected_owner).pw_uid
            gid = grp.getgrnam(lane.expected_group).gr_gid
        except KeyError:
            raise RelayUnavailable("relay owner or group is unknown") from None
        if config.heartbeat_max_age_seconds is not None:
            try:
                liveness = check_heartbeat(
                    lane.relay_path.parent,
                    lane_id=lane.id,
                    expected_uid=uid,
                    expected_gid=gid,
                    expected_mode=lane.expected_mode,
                    max_age_seconds=config.heartbeat_max_age_seconds,
                    now=now or datetime.now(timezone.utc),
                )
            except PermissionError:
                continue
            if not liveness.fresh:
                raise WatcherSilent(liveness)
        if not exists:
            if config.heartbeat_max_age_seconds is None:
                raise RelayUnavailable(
                    "no relay file yet; the watcher has not published since boot"
                )
            # The watcher writes a relay only when its lane changes. A fresh heartbeat
            # proves that it polled, so a lane without a relay holds no route.
            return [], "no route since boot"
        try:
            raw = secure_read(
                lane.relay_path,
                max_bytes=config.relay_max_bytes,
                expected_uid=uid,
                expected_gid=gid,
                expected_mode=lane.expected_mode,
            )
        except DataError as exc:
            if isinstance(exc.__cause__, PermissionError):
                continue
            raise RelayUnavailable(f"relay rejected: {exc}") from None
        try:
            record = validate_relay(
                strict_json_bytes(raw, max_bytes=config.relay_max_bytes), allowed_lane=identity.team
            )
        except DataError as exc:
            raise RelayUnavailable(f"relay rejected: {exc}") from None
        pending = [issue["identifier"] for issue in record["issues"] if issue["pending"]]
        changed = record["generated_at"].replace("T", " ").replace("Z", " UTC")
        return pending, f"last change {changed}"
    raise RelayUnavailable(f"no relay for {identity.team} is readable by this user")

def scan(
    identity: Identity,
    linear: AgentLinear,
    *,
    phase: str,
    details: bool,
    state_dir: Path,
    settings_path: Path,
    session: str = "",
    live: bool = False,
    readers_dir: Path = READERS_DIR,
    when: datetime | None = None,
    installed_protocol: tuple[str, str] | None = None,
) -> dict[str, Any]:
    warnings = handbook_warnings(identity.root)
    protocol_note = protocol_warning(
        state_dir, identity.root, session, installed=installed_protocol, when=when
    )
    if protocol_note:
        warnings.append(protocol_note)
    if not hook_installed(settings_path):
        warnings.append("warning: the Claude Stop hook is missing; run: ratatoskctl hook install")
    if identity.endpoint not in identity.live_endpoints:
        warnings.append(f"warning: {identity.endpoint} is not in this host's endpoint registry")
    silent: WatcherSilent | None = None
    if phase == "start" and not (live or details):
        try:
            pending, changed = relay_inbound(identity, readers_dir, now=when)
        except WatcherSilent as exc:
            # A silent watcher's relay may be old. Ask Linear, as --live does.
            silent = exc
        except RelayUnavailable as exc:
            return {
                "ok": False,
                "command": "scan",
                "phase": phase,
                "source": "relay",
                "endpoint": identity.display,
                "inbound": None,
                "orphans": None,
                "receipt": None,
                "lines": [
                    f"Ratatosk start scan · {identity.display}: inbound unknown · relay unavailable ({exc}) "
                    "· run: ratatoskctl scan --live",
                    *warnings,
                ],
            }
        else:
            headline = f"Ratatosk start scan · {identity.display}: {len(pending)} inbound"
            if pending:
                headline += f" ({', '.join(pending)})"
            headline += f" · from watcher relay, {changed} · "
            headline += ORPHANS_NOT_CLAIMED if identity.linear_teams == () else "orphans checked at close"
            return {
                "ok": True,
                "command": "scan",
                "phase": phase,
                "source": "relay",
                "endpoint": identity.display,
                "inbound": pending,
                "orphans": None,
                "receipt": None,
                "lines": [headline, *warnings],
            }
    try:
        inbound = linear.scan(INBOUND_QUERY, {"label": identity.label}, cap=SCAN_ISSUE_CAP)
        orphans: list[dict[str, Any]] | None = None
        if identity.linear_teams:
            tracked = linear.scan(
                TRACKED_QUERY,
                {"teams": list(identity.linear_teams), "label": TRACKED_LABEL},
                cap=SCAN_ISSUE_CAP,
            )
            inbound_ids = {node["identifier"] for node in inbound}
            orphans = [
                node
                for node in tracked
                if node["identifier"] not in inbound_ids
                and not any(identity.is_holder(l["name"]) for l in node["labels"]["nodes"])
            ]
        elif identity.linear_teams is None:
            warnings.append(f"warning: {IDENTITY_NAME} has no linear_teams key; orphan detection is off")
    except LinearAgentError as exc:
        if silent is not None:
            return {
                "ok": False,
                "command": "scan",
                "phase": phase,
                "source": "linear",
                "endpoint": identity.display,
                "inbound": None,
                "orphans": None,
                "receipt": None,
                "lines": [
                    f"Ratatosk start scan · {identity.display}: inbound unknown · {silent} "
                    f"· Linear unavailable ({exc})",
                    *warnings,
                ],
            }
        raise Incomplete(f"scan incomplete: {exc}") from None

    ids = lambda nodes: ", ".join(node["identifier"] for node in nodes)
    headline = f"Ratatosk {phase} scan · {identity.display}: {len(inbound)} inbound"
    if inbound:
        headline += f" ({ids(inbound)})"
    if orphans is None:
        headline += " · " + (ORPHANS_NOT_CLAIMED if identity.linear_teams == () else "orphans n/a")
    else:
        headline += f" · {len(orphans)} orphans"
    if orphans:
        headline += f" ({ids(orphans)})"
    if silent is not None:
        headline += f" · from Linear: {silent}"
    lines = [headline]
    if details:
        for kind, nodes in (("inbound", inbound), ("orphan", orphans or [])):
            for node in nodes:
                state = safe_text(node["state"]["name"], 12)
                lines.append(f"  {kind:7} {node['identifier']:10} {state:12} {safe_text(node.get('title'), TITLE_MAX)}")
    lines.extend(warnings)
    receipt = None
    ok = True
    if phase == "close":
        ledger = ledger_read(state_dir, identity.root)
        # Filter the private copy only. A scan never consumes the ledger.
        _filter_expired_ops(ledger, when or _now())
        pending = pending_routes(ledger, session)
        unfinished = incomplete_ops(ledger, session)
        for op in unfinished:
            lines.append(f"incomplete route: {_describe(op)}; rerun its ratatoskctl route command")
        update_frame = pending_protocol_receipt(
            state_dir, identity.root, session, when=when, zone=identity.zone
        )
        if pending:
            receipt = _join_frames(
                update_frame, render_receipt("routed", pending, when=when, zone=identity.zone)
            )
        elif not unfinished:
            receipt = _join_frames(
                update_frame, render_receipt("checked", (), when=when, zone=identity.zone)
            )
        else:
            receipt = update_frame
        if receipt:
            lines.append(receipt)
        ok = not unfinished
    return {
        "ok": ok,
        "command": "scan",
        "phase": phase,
        "source": "linear",
        "endpoint": identity.display,
        "inbound": [node["identifier"] for node in inbound],
        "orphans": None if orphans is None else [node["identifier"] for node in orphans],
        "receipt": receipt,
        "lines": lines,
    }


# --- final-response acknowledgement -----------------------------------------


def _strip_fences_and_blanks(lines: list[str]) -> None:
    while lines and (not lines[-1] or lines[-1].startswith("```")):
        lines.pop()


def _pop_trailing_routed_frame(lines: list[str]) -> set[Route]:
    if not lines:
        return set()
    rows: list[Route] = []
    for index in range(len(lines) - 1, -1, -1):
        line = lines[index]
        if FRAME_HEADER_RE.fullmatch(line):
            if not rows:
                return set()
            del lines[index:]
            return set(rows)
        match = FRAME_ROW_RE.fullmatch(line)
        final = index == len(lines) - 1
        if match is None or (match.group(1) == "└") != final or bool(match.group(6)) != final:
            return set()
        rows.append(Route(
            destination=match.group(3), issue=match.group(4), needs=match.group(5),
            rung=match.group(2) == ROUTE_LINE_RUNG,
        ))
    return set()


def trailing_frame_rows(message: str) -> set[Route]:
    """Return the rows of the canonical routed frame that ends ``message``, or nothing."""
    lines = [line.strip() for line in message.strip().splitlines()]
    _strip_fences_and_blanks(lines)
    return _pop_trailing_routed_frame(lines)


def has_trailing_protocol_update(message: str, expected: ProtocolUpdate) -> bool:
    """True when ``message`` ends with ``expected``'s update plaque (alone, or above a routed/checked frame)."""
    lines = [line.strip() for line in message.strip().splitlines()]
    _strip_fences_and_blanks(lines)
    if len(lines) >= 2 and lines[-1] == CHECKED_ROW and CHECKED_HEADER_RE.fullmatch(lines[-2]):
        lines.pop()
        lines.pop()
        _strip_fences_and_blanks(lines)
    elif _pop_trailing_routed_frame(lines):
        _strip_fences_and_blanks(lines)
    if len(lines) < 2:
        return False
    top, bot = lines[-2], lines[-1]
    if len(top) != len(bot) or UPDATE_HEADER_RE.fullmatch(top) is None:
        return False
    prefix = (
        f"╚═ {expected.destination} | protocol: {protocol_transition(expected)} "
        f"| release: {expected.ratatosk_version} "
    )
    if not bot.startswith(prefix) or not bot.endswith("╝") or len(bot) <= len(prefix) + 1:
        return False
    return all(ch == "═" for ch in bot[len(prefix):-1])


def acknowledge(
    state_dir: Path,
    root: Path,
    session: str,
    message: str,
    *,
    retried: bool,
    when: datetime | None = None,
    zone: tzinfo = timezone.utc,
) -> str | None:
    """Consume this session's protocol update and routes shown at the end of ``message``.

    Return None when the turn may end, or the reason text for one block.
    """
    shown = trailing_frame_rows(message)
    now = when if when is not None else _now()
    pending_update = pending_protocol_update(state_dir, root, session, now=now)
    update_shown = has_trailing_protocol_update(message, pending_update) if pending_update is not None else True
    if pending_update is not None and update_shown:
        consume_protocol_update(state_dir, root, session, expected=pending_update, now=now)

    def mutate(ledger: dict[str, Any]) -> str | None:
        _expire(ledger, state_dir, root, now)
        verified = _session_ops(ledger, session, "verified")
        all_rows = pending_routes(ledger, session)
        # Every shown row carries the ledger's line: the double arrow where `frame --rung`
        # recorded a ring, the plain one elsewhere. A frame copied before the ring is stale.
        shown_rung = {row: row.rung for row in shown}
        stale = {row for row in all_rows if shown_rung.get(row, row.rung) != row.rung}
        missing = []
        for op_id, op in verified.items():
            rows = set(_op_rows(op))
            if rows <= shown and not rows & stale:
                del ledger["ops"][op_id]
            else:
                missing.append(op_id)
        last_stop = str(ledger["stops"].get(session, ""))
        fresh = [op for op in incomplete_ops(ledger, session) if str(op.get("created", "")) > last_stop]
        if not missing and not fresh and update_shown:
            ledger["stops"][session] = _iso(now)
            return None
        if retried:
            if not update_shown and pending_update is not None:
                consume_protocol_update(state_dir, root, session, expected=pending_update, now=now)
                _log_miss(state_dir, root, "missing-protocol-frame", [pending_update.protocol_version])
            if missing or fresh:
                issues = sorted(
                    {str(ledger["ops"][op_id]["issue"]) for op_id in missing}
                    | {str(op["issue"]) for op in fresh}
                )
                for op_id in missing:
                    del ledger["ops"][op_id]
                _log_miss(state_dir, root, "missing-frame" if missing else "incomplete-route", issues)
            ledger["stops"][session] = _iso(now)
            return None
        parts = []
        plaque = (
            render_protocol_update(pending_update, when=when, zone=zone)
            if (pending_update is not None and not update_shown)
            else None
        )
        routed = render_receipt("routed", all_rows, when=when, zone=zone) if missing else None
        if plaque and routed:
            parts.append(
                "Ratatosk: this turn updated the protocol and routed work, but the final response does not "
                "end with both required frames. End the response with:\n\n" + plaque + "\n\n" + routed
            )
        elif plaque:
            parts.append(
                "Ratatosk: this turn updated the protocol, but the final response does not end with its "
                "update plaque. End the response with:\n\n" + plaque
            )
        elif routed:
            parts.append(
                "Ratatosk: this turn routed work, but the final response does not end with its routed frame. "
                "End the response with exactly this frame:\n\n" + routed
            )
        if fresh:
            parts.append(
                "Ratatosk: these routes are incomplete; rerun their route command, or report them as "
                "incomplete without a frame: " + "; ".join(_describe(op) for op in fresh)
            )
        return "\n\n".join(parts)

    return ledger_update(state_dir, root, mutate)


def claude_stop(
    raw: bytes,
    *,
    state_dir: Path,
    when: datetime | None = None,
    host_file: Path = HOST_FILE,
) -> str:
    """Return hook stdout: empty to allow the stop, or a JSON block decision."""
    try:
        payload = json.loads(raw[:HOOK_INPUT_MAX_BYTES].decode("utf-8"))
        cwd = Path(str(payload.get("cwd") or "."))
        message = payload.get("last_assistant_message")
        message = message if isinstance(message, str) else ""
        retried = payload.get("stop_hook_active") is True
        session = payload.get("session_id")
        session = session if isinstance(session, str) and SESSION_RE.fullmatch(session) else ""
    except (UnicodeDecodeError, ValueError, AttributeError):
        return ""
    root = find_identity_root(cwd.resolve())
    if root is None:
        return ""
    try:
        reason = acknowledge(
            state_dir, root, session, message, retried=retried, when=when, zone=host_zone(host_file)
        )
    except (Incomplete, DataError, OSError):
        return ""
    if reason is None:
        return ""
    return json.dumps({"decision": "block", "reason": reason})


def frame(
    identity: Identity,
    *,
    state_dir: Path,
    session: str,
    ack: bool,
    rung: list[str] | None = None,
    when: datetime | None = None,
) -> dict[str, Any]:
    """Print this session's combined routed frame.

    ``rung`` records doorbells this session sent, as ``ISSUE`` or ``ISSUE:team@host``; the frame
    draws those rows with the double arrow. ``ack`` consumes the frame (runtimes without a Stop hook).
    """
    marks = _rung_marks(rung or [])
    if marks and not can_ring(session):
        raise Refused(
            "this agent runtime has no session messages that Ratatosk knows, so there is no ring to record; "
            "the route is complete without one"
        )

    def mutate(ledger: dict[str, Any]) -> tuple[tuple[Route, ...], list[dict[str, Any]]]:
        _expire(ledger, state_dir, identity.root, when or _now())
        _mark_rung(ledger, identity, session, marks)
        rows = pending_routes(ledger, session)
        unfinished = incomplete_ops(ledger, session)
        if ack:
            for op_id in _session_ops(ledger, session, "verified"):
                del ledger["ops"][op_id]
            ledger["stops"][session] = _iso(when if when is not None else _now())
        return rows, unfinished

    rows, unfinished = ledger_update(state_dir, identity.root, mutate)
    update = (
        consume_protocol_update(state_dir, identity.root, session, now=when)
        if ack
        else pending_protocol_update(state_dir, identity.root, session, now=when)
    )
    update_frame = render_protocol_update(update, when=when, zone=identity.zone) if update else None
    routed_frame = render_receipt("routed", rows, when=when, zone=identity.zone) if rows else None
    receipt = _join_frames(update_frame, routed_frame)
    lines = [f"incomplete route: {_describe(op)}; rerun its ratatoskctl route command" for op in unfinished]
    lines.append(receipt or "Ratatosk: no unacknowledged routes in this session")
    return {
        "ok": not unfinished,
        "command": "frame",
        "acknowledged": ack and bool(rows or update),
        "receipt": receipt,
        "lines": lines,
    }


def _log_miss(state_dir: Path, root: Path, kind: str, issues: list[str]) -> None:
    state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(state_dir / "misses.log", flags | getattr(os, "O_NONBLOCK", 0), 0o600)
    try:
        metadata = os.fstat(fd)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
            raise OSError("miss log is not a single-link regular file")
        with os.fdopen(fd, "a", encoding="utf-8", closefd=False) as handle:
            handle.write(f"{_iso(_now())} {root} {kind} {','.join(issues)}\n")
    finally:
        os.close(fd)


# --- hook installation -------------------------------------------------------


def _settings_snapshot(path: Path) -> tuple[bytes | None, os.stat_result | None]:
    try:
        metadata = os.lstat(path)
    except FileNotFoundError:
        return None, None
    if stat.S_ISLNK(metadata.st_mode):
        raise Refused(f"{path} is a symlink; add the Stop hook where it points, by hand")
    if not stat.S_ISREG(metadata.st_mode):
        raise Refused(f"{path} is not a regular file")
    try:
        raw, opened = _read_regular(path, SETTINGS_MAX_BYTES)
    except OSError as exc:
        raise Refused(f"{path} must be a readable single-link regular file") from exc
    if len(raw) > SETTINGS_MAX_BYTES:
        raise Refused(f"{path} exceeds {SETTINGS_MAX_BYTES} bytes")
    if (opened.st_ino, opened.st_dev) != (metadata.st_ino, metadata.st_dev):
        raise Refused(f"{path} changed while it was read; rerun")
    return raw, opened


def install_hook(settings_path: Path) -> bool:
    """Add the Stop hook to Claude settings from one snapshot; return False when already present.

    The file is replaced only if it is byte-identical to the snapshot just
    before the rename; any concurrent edit aborts the install.
    """
    raw, metadata = _settings_snapshot(settings_path)
    settings: Any = {}
    if raw is not None:
        try:
            settings = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise Refused(f"{settings_path} is not valid JSON") from None
        if not isinstance(settings, dict):
            raise Refused(f"{settings_path} is not a JSON object")
    if _hook_in(settings):
        return False
    hooks = settings.setdefault("hooks", {})
    if not isinstance(hooks, dict) or not isinstance(hooks.setdefault("Stop", []), list):
        raise Refused(f"{settings_path} has an unexpected hooks shape")
    hooks["Stop"].append({"hooks": [{"type": "command", "command": HOOK_COMMAND, "timeout": 15}]})
    settings_path.parent.mkdir(parents=True, exist_ok=True)
    mode = stat.S_IMODE(metadata.st_mode) if metadata else 0o600
    fd, temporary = tempfile.mkstemp(dir=settings_path.parent, prefix=".settings.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(settings, indent=2) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, mode)
        current, _ = _settings_snapshot(settings_path)
        if current != raw:
            raise Refused(f"{settings_path} changed during the install; nothing was replaced, rerun")
        os.replace(temporary, settings_path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise
    return True


# --- CLI ---------------------------------------------------------------------


def run(args: Any) -> int:
    state_dir = default_state_dir()
    settings_path = Path.home() / ".claude/settings.json"
    session = current_session()
    try:
        if args.command == "hook":
            if args.hook_command == "claude-stop":
                output = claude_stop(sys.stdin.buffer.read(HOOK_INPUT_MAX_BYTES + 1), state_dir=state_dir)
                if output:
                    print(output)
                return 0
            changed = install_hook(Path(args.settings) if args.settings else settings_path)
            print("Ratatosk Stop hook installed" if changed else "Ratatosk Stop hook already installed")
            return 0
        identity = load_identity(Path.cwd())
        if args.command == "frame":
            result = frame(
                identity, state_dir=state_dir, session=session, ack=args.ack, rung=getattr(args, "rung", None)
            )
            text = "\n".join(result["lines"])
        elif args.command == "route":
            result = route(
                identity,
                AgentLinear(),
                issue=args.issue,
                recipients=args.to,
                needs=args.needs,
                body=read_body(args.body),
                state_dir=state_dir,
                session=session,
            )
            text = "\n".join([*ring_lines(result["doorbell"], result["issue"]), result["receipt"]])
        elif args.command == "clear":
            result = clear(
                identity,
                AgentLinear(),
                issue=args.issue,
                body=read_body(args.body),
                state_dir=state_dir,
                owner=args.owner,
                session=session,
            )
            text = result["summary"]
        else:
            result = scan(
                identity,
                AgentLinear(),
                phase=args.phase,
                details=args.details,
                state_dir=state_dir,
                settings_path=settings_path,
                session=session,
                live=args.live,
            )
            text = "\n".join(result["lines"])
    except Refused as exc:
        print(f"ratatosk {args.command}: REFUSED ({safe_text(exc, 600)})", file=sys.stderr)
        return 1
    except (Incomplete, LinearAgentError, DataError, OSError) as exc:
        message = safe_text(exc, 600)
        if (
            args.command in {"route", "clear", "frame"}
            and isinstance(exc, OSError)
            and exc.errno in {errno.EROFS, errno.EACCES, errno.EPERM}
            and exc.filename is not None
            and Path(os.fsdecode(exc.filename)).resolve().is_relative_to(state_dir.resolve())
        ):
            message = (
                f"{safe_text(exc.strerror, 600)} — state directory is not writable; "
                "rerun with write access to the existing Ratatosk state directory"
            )
        print(f"ratatosk {args.command}: INCOMPLETE ({message})", file=sys.stderr)
        return 2
    if getattr(args, "json", False):
        sys.stdout.write(canonical_json_bytes(result).decode("ascii"))
    else:
        print(text)
    return 0 if result.get("ok", True) else 2


def default_state_dir() -> Path:
    base = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local/state")
    return Path(base) / "ratatosk"
