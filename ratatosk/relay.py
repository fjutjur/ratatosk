"""Deadline-free, token-only relay records."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any, Iterable

from .common import DataError, is_plain_int, require_exact_keys
from .linear import ISSUE_IDENTIFIER_RE


RELAY_SCHEMA_VERSION = 2
MAX_RELAY_ISSUES = 100
TMUX_STATUS_BODY_MAX_BYTES = 80
TMUX_STATUS_MAX_BYTES = 108
# Host layout data: the reader publishes up to this many sorted identifiers,
# one per option, so a host lays out the marker without parsing its text.
TMUX_LAYOUT_MAX_IDS = 24
TMUX_LAYOUT_STATES = frozenset({"pending", "unrouted", "clear"})
# The marker a reader shows when the watcher heartbeat is stale and no route id
# remains to show. A stale route marker keeps its ids and replaces ``pending:``.
TMUX_STALE_MARKER = "└── stale ─┐"
VALIDATION_FLAGS = frozenset({"route_unconfigured"})
UTC_TIMESTAMP_RE = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z"
)


@dataclass(frozen=True)
class IssueEvent:
    identifier: str
    new: bool
    pending: bool
    validation_flags: tuple[str, ...] = ()

def utc_timestamp(now: datetime) -> str:
    if now.tzinfo is None:
        raise ValueError("timestamp must be timezone-aware")
    return now.astimezone(timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def make_relay_record(
    lane: str,
    sequence: int,
    now: datetime,
    events: Iterable[IssueEvent],
) -> dict[str, object]:
    issues = [
        {**asdict(event), "validation_flags": list(event.validation_flags)}
        for event in sorted(events, key=lambda item: item.identifier)
    ]
    if not 1 <= len(issues) <= MAX_RELAY_ISSUES:
        raise DataError("relay issue count outside allowed bounds")
    return {
        "generated_at": utc_timestamp(now),
        "issue_count": len(issues),
        "issues": issues,
        "lane": lane,
        "schema_version": RELAY_SCHEMA_VERSION,
        "sequence": sequence,
    }


def _validation_flags(value: object) -> tuple[str, ...]:
    if (
        not isinstance(value, list)
        or any(not isinstance(flag, str) or flag not in VALIDATION_FLAGS for flag in value)
        or value != sorted(set(value))
    ):
        raise DataError("relay validation flags are invalid")
    return tuple(value)


def _validate_issue(item: object) -> dict[str, Any]:
    issue = require_exact_keys(
        item,
        {"identifier", "new", "pending", "validation_flags"},
        "relay issue",
    )
    identifier = issue["identifier"]
    if not isinstance(identifier, str) or ISSUE_IDENTIFIER_RE.fullmatch(identifier) is None:
        raise DataError("relay issue identifier is invalid")
    for name in ("new", "pending"):
        if not isinstance(issue[name], bool):
            raise DataError("relay status flag is not boolean")
    if issue["new"] and not issue["pending"]:
        raise DataError("a new relay event must be pending")
    return {
        "identifier": identifier,
        "new": issue["new"],
        "pending": issue["pending"],
        "validation_flags": _validation_flags(issue["validation_flags"]),
    }


def validate_relay(record: object, *, allowed_lane: str) -> dict[str, Any]:
    """Accept relay schema 2 only and return its validated fields."""
    root = require_exact_keys(
        record,
        {"schema_version", "lane", "sequence", "generated_at", "issue_count", "issues"},
        "relay",
    )
    version = root["schema_version"]
    if not is_plain_int(version) or version != RELAY_SCHEMA_VERSION:
        raise DataError("relay schema version is unsupported")
    if root["lane"] != allowed_lane:
        raise DataError("relay lane is not allowlisted")
    if not is_plain_int(root["sequence"]) or not 1 <= root["sequence"] <= (2**63 - 1):
        raise DataError("relay sequence is invalid")
    generated_at = root["generated_at"]
    if not isinstance(generated_at, str) or UTC_TIMESTAMP_RE.fullmatch(generated_at) is None:
        raise DataError("relay timestamp is invalid")
    try:
        datetime.strptime(generated_at, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise DataError("relay timestamp is invalid") from exc
    issues = root["issues"]
    if not isinstance(issues, list) or not 1 <= len(issues) <= MAX_RELAY_ISSUES:
        raise DataError("relay issues are outside allowed bounds")
    if not is_plain_int(root["issue_count"]) or root["issue_count"] != len(issues):
        raise DataError("relay issue count does not match")

    identifiers: set[str] = set()
    validated: list[dict[str, Any]] = []
    for item in issues:
        issue = _validate_issue(item)
        if issue["identifier"] in identifiers:
            raise DataError("relay issue identifier is duplicated")
        identifiers.add(issue["identifier"])
        validated.append(issue)
    return {
        "schema_version": RELAY_SCHEMA_VERSION,
        "lane": allowed_lane,
        "sequence": root["sequence"],
        "generated_at": generated_at,
        "issue_count": len(validated),
        "issues": tuple(validated),
    }


def render_display(record: dict[str, Any]) -> str:
    """Render exclusively from fields that validate_relay returned."""
    parts = [
        f"Ratatosk lane={record['lane']} seq={record['sequence']} count={record['issue_count']}"
    ]
    for issue in record["issues"]:
        marks = "+" if issue["new"] else ("-" if not issue["pending"] else "~")
        token = f"{marks}{issue['identifier']}"
        if issue["validation_flags"]:
            token += "[" + ",".join(issue["validation_flags"]) + "]"
        parts.append(token)
    message = " | ".join(parts)
    if len(message.encode("ascii")) > 8192:
        raise DataError("rendered display exceeds its cap")
    return message


def render_pending_status(record: dict[str, Any], *, stale: bool = False) -> str:
    """Render a bounded persistent marker from validated pending identifiers.

    ``stale`` marks a silent watcher: route ids stay with ``stale:`` in place of
    ``pending:``, and every other state shows the fixed stale marker.
    """
    pending = [issue for issue in record["issues"] if issue["pending"]]
    identifiers = sorted(issue["identifier"] for issue in pending)
    if not identifiers:
        return TMUX_STALE_MARKER if stale else ""

    unrouted = [
        issue
        for issue in pending
        if issue["validation_flags"] == ("route_unconfigured",)
    ]
    if unrouted:
        if len(unrouted) != len(pending):
            raise DataError("diagnostics and pending routes cannot share one relay")
        if stale:
            return TMUX_STALE_MARKER
        marker = f"└──» unrouted: {len(unrouted)} ─┐"
        if len(marker.encode("utf-8")) > TMUX_STATUS_MAX_BYTES:
            raise DataError("rendered diagnostics status exceeds its cap")
        return marker

    visible: list[str] = []
    for identifier in identifiers:
        proposed = [*visible, identifier]
        remaining = len(identifiers) - len(proposed)
        body = ", ".join(proposed)
        if remaining:
            body += f" +{remaining}"
        if len(body.encode("ascii")) > TMUX_STATUS_BODY_MAX_BYTES:
            break
        visible = proposed

    remaining = len(identifiers) - len(visible)
    body = ", ".join(visible)
    if remaining:
        body += f" +{remaining}"
    marker = f"└──» {'stale' if stale else 'pending'}: {body} ─┐"
    if (
        not visible
        or len(body.encode("ascii")) > TMUX_STATUS_BODY_MAX_BYTES
        or len(marker.encode("utf-8")) > TMUX_STATUS_MAX_BYTES
    ):
        raise DataError("rendered pending status exceeds its cap")
    return marker


def render_layout_data(record: dict[str, Any], *, stale: bool | None = None) -> dict[str, str]:
    """Render the fixed host-layout options from validated fields only.

    ``state`` is ``pending``, ``unrouted``, or ``clear``. ``clear`` means the validated relay
    lists no pending issue. ``count`` is the full pending (or unrouted) count, and
    ``id_1`` .. ``id_24`` hold the first sorted identifiers, empty when unused.
    ``stale`` is ``1`` or ``0`` when the reader checks the watcher heartbeat, else absent.
    """
    pending = [issue for issue in record["issues"] if issue["pending"]]
    unrouted = [issue for issue in pending if issue["validation_flags"] == ("route_unconfigured",)]
    if unrouted and len(unrouted) != len(pending):
        raise DataError("diagnostics and pending routes cannot share one relay")
    identifiers = sorted(issue["identifier"] for issue in pending)
    if not identifiers:
        state = "clear"
    elif unrouted:
        state = "unrouted"
    else:
        state = "pending"
    shown = identifiers[:TMUX_LAYOUT_MAX_IDS] if state == "pending" else []
    data = {"state": state, "count": str(len(identifiers))}
    for index in range(TMUX_LAYOUT_MAX_IDS):
        data[f"id_{index + 1}"] = shown[index] if index < len(shown) else ""
    if stale is not None:
        data["stale"] = "1" if stale else "0"
    return data
