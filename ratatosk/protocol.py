"""Versioned Ratatosk Protocol asset and deterministic receipt formatting."""

from __future__ import annotations

import hashlib
import re
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime, timezone, tzinfo
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from . import __version__
from .common import DataError, is_plain_int, require_exact_keys, strict_json_bytes


PROTOCOL_VERSION = "2026-12-28"
PROTOCOL_INSTALL_PATH = Path("/usr/local/share/doc/ratatosk/PROTOCOL.md")
RECEIPT_REQUEST_SCHEMA_VERSION = 2
LEGACY_RECEIPT_REQUEST_SCHEMA_VERSION = 1
RECEIPT_INPUT_MAX_BYTES = 16 * 1024
RECEIPT_LINE_MAX_BYTES = 1024
MAX_ROUTES = 16
STANZA_MAX_LINES = 6
# The frame shows one local time beside UTC. Each host names its zone; a host that names none shows UTC.
DISPLAY_ZONE_DEFAULT = "UTC"
ZONE_NAME_RE = re.compile(r"[A-Za-z0-9_+-]{1,32}(?:/[A-Za-z0-9_+-]{1,32}){0,3}\Z")
# A zone's short name as the zone database gives it: CET, AEDT, -03, +0545.
ZONE_ABBREVIATION = r"[A-Za-z0-9+-]{1,8}"
ZONE_ABBREVIATION_RE = re.compile(ZONE_ABBREVIATION + r"\Z")
DESTINATION_RE = re.compile(
    r"[a-z0-9][a-z0-9_-]{0,63} @ [a-z0-9][a-z0-9._-]{0,63}\Z"
)
ISSUE_RE = re.compile(r"[A-Z][A-Z0-9]{0,15}-[1-9][0-9]{0,9}\Z")
VERSION_TOKEN_RE = re.compile(r"[A-Za-z0-9._-]{1,32}\Z")
DIGEST_TOKEN_RE = re.compile(r"[0-9a-f]{8,64}\Z")
OWNER_DESTINATION = "owner"
FRAME_CHARACTERS = frozenset("|┌┐└├─»∙╔╗╚╝═")
# A route line. Every route draws the same line in every agent runtime.
# Where the sender also rang the recipient's live session, the second dash becomes a second arrow.
# Both forms have the same width.
ROUTE_LINE = "──»"
ROUTE_LINE_RUNG = "─»»"


@dataclass(frozen=True)
class Route:
    destination: str
    issue: str
    needs: str
    due: str | None = None
    # The sender also rang a live session of the recipient. It picks the row's line
    # and never identifies the row: two rows that differ only here are the same route.
    rung: bool = field(default=False, compare=False)


@dataclass(frozen=True)
class ProtocolUpdate:
    destination: str
    protocol_version: str
    protocol_sha256: str
    ratatosk_version: str
    previous_version: str = ""
    previous_sha256: str = ""


def _source_protocol_path() -> Path:
    return Path(__file__).resolve().parents[1] / "docs/PROTOCOL.md"


def protocol_bytes() -> bytes:
    raw = _source_protocol_path().read_bytes()
    if not raw or len(raw) > 256 * 1024:
        raise DataError("protocol asset size outside allowed bounds")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise DataError("protocol asset is not valid UTF-8") from exc
    if f"Protocol version: `{PROTOCOL_VERSION}`" not in text:
        raise DataError("protocol asset version does not match the release")
    return raw


def turn_end_stanza() -> tuple[str, ...]:
    """Return the stanza lines that consumers carry verbatim in their handbooks."""
    text = protocol_bytes().decode("utf-8")
    start, end = "<!-- ratatosk-stanza:start -->", "<!-- ratatosk-stanza:end -->"
    if text.count(start) != 1 or text.count(end) != 1:
        raise DataError("protocol asset must contain exactly one turn-end stanza")
    block = text.split(start, 1)[1].split(end, 1)[0].strip().splitlines()
    if len(block) < 3 or block[0] != "```text" or block[-1] != "```":
        raise DataError("turn-end stanza must be one fenced text block")
    lines = tuple(block[1:-1])
    if not lines or len(lines) > STANZA_MAX_LINES or any(not line.strip() for line in lines):
        raise DataError("turn-end stanza line count outside allowed bounds")
    return lines


def release_identity() -> dict[str, object]:
    raw = protocol_bytes()
    return {
        "ratatosk_version": __version__,
        "protocol_version": PROTOCOL_VERSION,
        "protocol_sha256": hashlib.sha256(raw).hexdigest(),
        "protocol_path": str(PROTOCOL_INSTALL_PATH),
    }


def protocol_result() -> dict[str, object]:
    raw = protocol_bytes()
    return {
        "schema_version": 1,
        "command": "protocol",
        "ok": True,
        **release_identity(),
        "source_path": str(_source_protocol_path()),
        "content": raw.decode("utf-8"),
    }


def _field(value: object, *, maximum: int, where: str) -> str:
    if not isinstance(value, str) or value != value.strip():
        raise DataError(f"{where} is invalid")
    if not value or len(value.encode("utf-8")) > maximum:
        raise DataError(f"{where} size outside allowed bounds")
    if not value.isprintable() or any(
        character in value for character in FRAME_CHARACTERS
    ):
        raise DataError(f"{where} contains a reserved character")
    if unicodedata.normalize("NFC", value) != value:
        raise DataError(f"{where} is not normalized")
    return value


def _validated_route(route: Route, index: int) -> Route:
    if not isinstance(route, Route):
        raise DataError(f"route {index} is invalid")
    destination = _field(
        route.destination,
        maximum=128,
        where=f"route {index} destination",
    )
    issue = _field(route.issue, maximum=32, where=f"route {index} issue")
    if destination != OWNER_DESTINATION and DESTINATION_RE.fullmatch(destination) is None:
        raise DataError(f"route {index} destination is invalid")
    if ISSUE_RE.fullmatch(issue) is None:
        raise DataError(f"route {index} issue is invalid")
    due = route.due
    if due is not None:
        due = _field(due, maximum=128, where=f"route {index} due")
    if not isinstance(route.rung, bool):
        raise DataError(f"route {index} rung flag is invalid")
    return Route(
        destination=destination,
        issue=issue,
        needs=_field(route.needs, maximum=256, where=f"route {index} needs"),
        due=due,
        rung=route.rung,
    )


def validate_route(route: Route) -> Route:
    """Validate one receipt row before any Linear write depends on it."""
    return _validated_route(route, 0)


def validate_protocol_update(update: ProtocolUpdate) -> ProtocolUpdate:
    """Validate a protocol-update plaque payload."""
    if not isinstance(update, ProtocolUpdate):
        raise DataError("protocol update is invalid")
    destination = _field(update.destination, maximum=128, where="protocol update destination")
    if DESTINATION_RE.fullmatch(destination) is None:
        raise DataError("protocol update destination is invalid")
    if not isinstance(update.protocol_version, str) or VERSION_TOKEN_RE.fullmatch(update.protocol_version) is None:
        raise DataError("protocol update version is invalid")
    if not isinstance(update.protocol_sha256, str) or DIGEST_TOKEN_RE.fullmatch(update.protocol_sha256) is None:
        raise DataError("protocol update digest is invalid")
    if not isinstance(update.ratatosk_version, str) or VERSION_TOKEN_RE.fullmatch(update.ratatosk_version) is None:
        raise DataError("protocol update release is invalid")
    if not isinstance(update.previous_version, str) or (
        update.previous_version and VERSION_TOKEN_RE.fullmatch(update.previous_version) is None
    ):
        raise DataError("protocol update previous version is invalid")
    if not isinstance(update.previous_sha256, str) or (
        update.previous_sha256 and DIGEST_TOKEN_RE.fullmatch(update.previous_sha256) is None
    ):
        raise DataError("protocol update previous digest is invalid")
    return ProtocolUpdate(
        destination=destination,
        protocol_version=update.protocol_version,
        protocol_sha256=update.protocol_sha256,
        ratatosk_version=update.ratatosk_version,
        previous_version=update.previous_version,
        previous_sha256=update.previous_sha256,
    )


def protocol_transition(update: ProtocolUpdate) -> str:
    validated = validate_protocol_update(update)
    short = validated.protocol_sha256[:8]
    if not validated.previous_sha256:
        return f"{validated.protocol_version} ({short})"
    if validated.previous_version and validated.previous_version != validated.protocol_version:
        return f"{validated.previous_version} {ROUTE_LINE} {validated.protocol_version} ({short})"
    return f"{validated.protocol_version} ({validated.previous_sha256[:8]} {ROUTE_LINE} {short})"


def render_protocol_update(
    update: ProtocolUpdate,
    *,
    when: datetime | None = None,
    zone: tzinfo = timezone.utc,
) -> str:
    """Render the closed two-line double-stroke plaque shown when a team updates its protocol."""
    validated = validate_protocol_update(update)
    completed_at = when if when is not None else datetime.now(timezone.utc)
    timestamp = format_completion_timestamp(completed_at, zone)
    transition = protocol_transition(validated)
    top_body = f"╔═ Ratatosk PROTOCOL UPDATE ∙ {timestamp} "
    bot_body = (
        f"╚═ {validated.destination} | protocol: {transition} "
        f"| release: {validated.ratatosk_version} "
    )
    inner = max(len(top_body), len(bot_body)) + 1
    lines = [
        top_body + ("═" * (inner - len(top_body))) + "╗",
        bot_body + ("═" * (inner - len(bot_body))) + "╝",
    ]
    if any(len(line.encode("utf-8")) > RECEIPT_LINE_MAX_BYTES for line in lines):
        raise DataError("rendered protocol update exceeds its size cap")
    return "\n".join(lines)


def parse_receipt_request(raw: bytes) -> tuple[str, tuple[Route, ...]]:
    value = strict_json_bytes(raw, max_bytes=RECEIPT_INPUT_MAX_BYTES)
    root = require_exact_keys(value, {"schema_version", "mode", "routes"}, "receipt")
    version = root["schema_version"]
    if not is_plain_int(version) or version not in {
        LEGACY_RECEIPT_REQUEST_SCHEMA_VERSION,
        RECEIPT_REQUEST_SCHEMA_VERSION,
    }:
        raise DataError("receipt schema version is unsupported")
    mode = root["mode"]
    if not isinstance(mode, str) or mode not in {"routed", "checked"}:
        raise DataError("receipt mode is invalid")
    routes_raw = root["routes"]
    if not isinstance(routes_raw, list) or len(routes_raw) > MAX_ROUTES:
        raise DataError("receipt route count outside allowed bounds")
    routes: list[Route] = []
    for index, raw_route in enumerate(routes_raw):
        route_keys = (
            {"to", "issue", "needs", "due"}
            if version == LEGACY_RECEIPT_REQUEST_SCHEMA_VERSION
            else {"to", "issue", "needs"}
        )
        route = require_exact_keys(
            raw_route,
            route_keys,
            f"route {index}",
        )
        routes.append(
            _validated_route(
                Route(
                    destination=route["to"],
                    issue=route["issue"],
                    needs=route["needs"],
                    due=route.get("due"),
                ),
                index,
            )
        )
    if mode == "routed" and not routes:
        raise DataError("routed receipt requires at least one route")
    if mode == "checked" and routes:
        raise DataError("checked receipt cannot contain routes")
    return mode, tuple(routes)


def display_zone(name: object) -> tzinfo:
    """Return the zone that a frame shows beside UTC, from its IANA name.

    ``UTC`` needs no zone database, so the default works on every host.
    """
    if not isinstance(name, str) or ZONE_NAME_RE.fullmatch(name) is None:
        raise DataError("display time zone must be an IANA zone name such as Europe/Oslo")
    if name == DISPLAY_ZONE_DEFAULT:
        return timezone.utc
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError, OSError):
        raise DataError(f"display time zone {name} is unknown on this host") from None


def format_completion_timestamp(when: datetime, zone: tzinfo = timezone.utc) -> str:
    if when.tzinfo is None or when.utcoffset() is None:
        raise DataError("receipt timestamp must be timezone-aware")
    utc = when.astimezone(timezone.utc)
    local = utc.astimezone(zone)
    abbreviation = local.tzname()
    if not isinstance(abbreviation, str) or ZONE_ABBREVIATION_RE.fullmatch(abbreviation) is None:
        raise DataError("receipt timestamp has an unsupported zone abbreviation")
    if abbreviation == "UTC" and not local.utcoffset():
        # A host whose display zone is UTC shows the time once.
        return f"{utc:%Y-%m-%d %H:%M:%S} UTC"
    return (
        f"{local:%Y-%m-%d %H:%M:%S} {abbreviation} "
        f"({utc:%H:%M:%S} UTC)"
    )


def render_receipt(
    mode: str,
    routes: tuple[Route, ...],
    *,
    when: datetime | None = None,
    zone: tzinfo = timezone.utc,
) -> str:
    completed_at = when if when is not None else datetime.now(timezone.utc)
    timestamp = format_completion_timestamp(completed_at, zone)
    if mode == "checked":
        if routes:
            raise DataError("checked receipt cannot contain routes")
        lines = [
            f"┌─ Ratatosk checked ∙ {timestamp}",
            "└── no onward routes ─┐",
        ]
    elif mode == "routed":
        if not routes or len(routes) > MAX_ROUTES:
            raise DataError("routed receipt route count outside allowed bounds")
        validated_routes = tuple(
            _validated_route(untrusted_route, index)
            for index, untrusted_route in enumerate(routes)
        )
        legacy_due = validated_routes[0].due is not None
        if any((route.due is not None) != legacy_due for route in validated_routes):
            raise DataError("routed receipt cannot mix protocol generations")
        lines = [f"┌─ Ratatosk routed ∙ {timestamp}"]
        for index, route in enumerate(validated_routes):
            final = index == len(routes) - 1
            branch = ("└" if final else "├") + (ROUTE_LINE_RUNG if route.rung else ROUTE_LINE)
            cap = " ─┐" if final else ""
            row = (
                f"{branch} {route.destination} | issue: {route.issue} | "
                f"needs: {route.needs}"
            )
            if legacy_due:
                row += f" | due: {route.due}"
            lines.append(row + cap)
    else:
        raise DataError("receipt mode is invalid")
    if any(len(line.encode("utf-8")) > RECEIPT_LINE_MAX_BYTES for line in lines):
        raise DataError("rendered receipt line exceeds its size cap")
    return "\n".join(lines)


def receipt_result(
    raw: bytes, *, when: datetime | None = None, zone: tzinfo = timezone.utc
) -> dict[str, object]:
    mode, routes = parse_receipt_request(raw)
    return {
        "schema_version": 1,
        "command": "receipt",
        "ok": True,
        **release_identity(),
        "mode": mode,
        "route_count": len(routes),
        "receipt": render_receipt(mode, routes, when=when, zone=zone),
        "linear_verified": False,
        "tmux_inspected": False,
    }
