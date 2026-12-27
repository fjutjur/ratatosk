"""Agent-side Linear GraphQL client for route, clear and scan.

This module runs as the agent's own Unix user with that user's
``LINEAR_API_KEY``. The watcher, reader and relay never import it, so the
watcher keeps its query-only boundary.

Every response is parsed strictly: a missing connection, node list, or
pagination field is an error, never an empty result.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import Any, Callable

from .common import DataError, RatatoskError, strict_json_bytes


LINEAR_ENDPOINT = "https://api.linear.app/graphql"
KEY_ENV = "LINEAR_API_KEY"
RESPONSE_MAX_BYTES = 2 * 1024 * 1024
REQUEST_TIMEOUT_SECONDS = 20
LABEL_PAGE = 250
COMMENT_PAGE = 100
MESSAGE_MAX = 200

ISSUE_FIELDS = f"""
  id identifier
  team {{ id key }}
  state {{ type name }}
  labels(first: {LABEL_PAGE}) {{ nodes {{ id name }} pageInfo {{ hasNextPage }} }}
"""

ISSUE_QUERY = f"""\
query RatatoskAgentIssue($key: String!, $number: Float!) {{
  issues(first: 2, includeArchived: true, filter: {{
    team: {{ key: {{ eq: $key }} }}
    number: {{ eq: $number }}
  }}) {{
    nodes {{ {ISSUE_FIELDS} }}
  }}
}}
"""

OWN_COMMENT_QUERY = """\
query RatatoskAgentOwnComment($id: String!, $body: String!, $since: DateTimeOrDuration!) {
  issue(id: $id) {
    comments(first: 5, filter: {
      body: { eq: $body }
      user: { isMe: { eq: true } }
      createdAt: { gte: $since }
    }) {
      nodes { id body createdAt }
    }
  }
}
"""

COMMENTS_AFTER_QUERY = f"""\
query RatatoskAgentCommentsAfter($id: String!, $after: DateTimeOrDuration!) {{
  issue(id: $id) {{
    comments(first: {COMMENT_PAGE}, filter: {{ createdAt: {{ gt: $after }} }}) {{
      nodes {{ id body createdAt }}
      pageInfo {{ hasNextPage }}
    }}
  }}
}}
"""

COMMENT_QUERY = """\
query RatatoskAgentComment($id: String!) {
  comment(id: $id) { id body createdAt issue { id } }
}
"""

COMMENT_CREATE = """\
mutation RatatoskAgentCommentCreate($issueId: String!, $body: String!) {
  commentCreate(input: { issueId: $issueId, body: $body }) {
    success
    comment { id body createdAt issue { id } }
  }
}
"""

LABEL_QUERY = """\
query RatatoskAgentLabel($name: String!) {
  issueLabels(first: 10, filter: { name: { eq: $name } }) {
    nodes { id name team { id } }
    pageInfo { hasNextPage }
  }
}
"""

LABEL_ADD = """\
mutation RatatoskAgentLabelAdd($id: String!, $labelId: String!) {
  issueAddLabel(id: $id, labelId: $labelId) { success }
}
"""

LABEL_REMOVE = """\
mutation RatatoskAgentLabelRemove($id: String!, $labelId: String!) {
  issueRemoveLabel(id: $id, labelId: $labelId) { success }
}
"""

SCAN_FIELDS = f"""
  identifier title
  state {{ type name }}
  labels(first: {LABEL_PAGE}) {{ nodes {{ name }} pageInfo {{ hasNextPage }} }}
"""

INBOUND_QUERY = f"""\
query RatatoskAgentInbound($label: String!, $after: String) {{
  issues(first: 100, after: $after, includeArchived: true, filter: {{
    labels: {{ some: {{ name: {{ eq: $label }} }} }}
  }}) {{
    nodes {{ {SCAN_FIELDS} }}
    pageInfo {{ hasNextPage endCursor }}
  }}
}}
"""

TRACKED_QUERY = f"""\
query RatatoskAgentTracked($teams: [String!]!, $label: String!, $after: String) {{
  issues(first: 100, after: $after, includeArchived: true, filter: {{
    team: {{ key: {{ in: $teams }} }}
    labels: {{ some: {{ name: {{ eq: $label }} }} }}
    state: {{ type: {{ nin: ["completed", "canceled"] }} }}
  }}) {{
    nodes {{ {SCAN_FIELDS} }}
    pageInfo {{ hasNextPage endCursor }}
  }}
}}
"""


class LinearAgentError(RatatoskError):
    """A Linear request failed; the message never contains the credential."""


Transport = Callable[[bytes], bytes]


def safe_text(value: object, limit: int = MESSAGE_MAX) -> str:
    """Render untrusted Linear text for a terminal: printable characters only, bounded."""
    text = "".join(ch if ch.isprintable() else " " for ch in str(value if value is not None else ""))
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _default_transport(payload: bytes) -> bytes:
    key = os.environ.get(KEY_ENV, "")
    if not key or any(ch.isspace() for ch in key):
        raise LinearAgentError(f"{KEY_ENV} is not set for this account")
    request = urllib.request.Request(
        LINEAR_ENDPOINT,
        data=payload,
        headers={"Authorization": key, "Content-Type": "application/json"},
        method="POST",
    )
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(request, timeout=REQUEST_TIMEOUT_SECONDS) as response:
            raw = response.read(RESPONSE_MAX_BYTES + 1)
    except urllib.error.HTTPError as exc:
        raise LinearAgentError(f"Linear HTTP {exc.code}") from None
    except (urllib.error.URLError, OSError) as exc:
        raise LinearAgentError(f"Linear unreachable: {type(exc).__name__}") from None
    if len(raw) > RESPONSE_MAX_BYTES:
        raise LinearAgentError("Linear response exceeds its size cap")
    return raw


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: object, **kwargs: object) -> None:
        raise LinearAgentError("Linear redirect refused")


# --- strict shape checks -----------------------------------------------------


def _obj(value: object, where: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise LinearAgentError(f"Linear response lacks {where}")
    return value


def _text(value: object, where: str) -> str:
    if not isinstance(value, str) or not value:
        raise LinearAgentError(f"Linear response lacks {where}")
    return value


def _flag(value: object, where: str) -> bool:
    if not isinstance(value, bool):
        raise LinearAgentError(f"Linear response lacks {where}")
    return value


def _nodes(connection: object, where: str) -> list[dict[str, Any]]:
    nodes = _obj(connection, where).get("nodes")
    if not isinstance(nodes, list) or not all(isinstance(node, dict) for node in nodes):
        raise LinearAgentError(f"Linear response lacks {where} nodes")
    return nodes


def _labels(node: dict[str, Any], where: str) -> list[dict[str, Any]]:
    connection = _obj(node.get("labels"), f"{where} labels")
    labels = _nodes(connection, f"{where} labels")
    if _flag(_obj(connection.get("pageInfo"), f"{where} label pageInfo").get("hasNextPage"), f"{where} label pagination"):
        raise LinearAgentError(f"{where} has more than {LABEL_PAGE} labels")
    for label in labels:
        _text(label.get("name"), f"{where} label name")
    return labels


def _state(node: dict[str, Any], where: str) -> None:
    state = _obj(node.get("state"), f"{where} state")
    _text(state.get("type"), f"{where} state type")
    _text(state.get("name"), f"{where} state name")


def _comment(node: object, where: str) -> dict[str, Any]:
    comment = _obj(node, where)
    _text(comment.get("id"), f"{where} id")
    _text(comment.get("createdAt"), f"{where} createdAt")
    if not isinstance(comment.get("body"), str):
        raise LinearAgentError(f"Linear response lacks {where} body")
    return comment


class AgentLinear:
    def __init__(self, transport: Transport | None = None) -> None:
        self._transport = transport or _default_transport

    def call(self, query: str, variables: dict[str, Any]) -> dict[str, Any]:
        payload = json.dumps({"query": query, "variables": variables}).encode("utf-8")
        try:
            value = strict_json_bytes(self._transport(payload), max_bytes=RESPONSE_MAX_BYTES)
        except DataError as exc:
            raise LinearAgentError(f"Linear response invalid: {exc}") from None
        if not isinstance(value, dict):
            raise LinearAgentError("Linear response is not an object")
        errors = value.get("errors")
        if errors:
            first = errors[0] if isinstance(errors, list) and errors else {}
            message = first.get("message") if isinstance(first, dict) else None
            raise LinearAgentError(f"Linear error: {safe_text(message or 'unknown')}")
        return _obj(value.get("data"), "data")

    def issue(self, identifier: str) -> dict[str, Any]:
        key, _, number = identifier.partition("-")
        data = self.call(ISSUE_QUERY, {"key": key, "number": int(number)})
        nodes = _nodes(data.get("issues"), "issues")
        if len(nodes) != 1:
            raise LinearAgentError(f"{identifier} not found")
        issue = nodes[0]
        if issue.get("identifier") != identifier:
            raise LinearAgentError(f"{identifier} lookup returned another issue")
        _text(issue.get("id"), "issue id")
        team = _obj(issue.get("team"), "issue team")
        _text(team.get("id"), "issue team id")
        _text(team.get("key"), "issue team key")
        _state(issue, identifier)
        for label in _labels(issue, identifier):
            _text(label.get("id"), f"{identifier} label id")
        return issue

    def label_names(self, identifier: str) -> set[str]:
        return {node["name"] for node in self.issue(identifier)["labels"]["nodes"]}

    def own_comment(self, issue_id: str, body: str, since: str) -> dict[str, Any] | None:
        """Find a comment this account posted with exactly this body at or after ``since``."""
        data = self.call(OWN_COMMENT_QUERY, {"id": issue_id, "body": body, "since": since})
        issue = _obj(data.get("issue"), "issue")
        for node in _nodes(issue.get("comments"), "comments"):
            comment = _comment(node, "comment")
            if comment["body"] == body:
                return comment
        return None

    def comments_after(self, issue_id: str, after: str) -> list[dict[str, Any]]:
        """Return every comment created after ``after``; overflow fails closed."""
        data = self.call(COMMENTS_AFTER_QUERY, {"id": issue_id, "after": after})
        connection = _obj(_obj(data.get("issue"), "issue").get("comments"), "comments")
        nodes = [_comment(node, "comment") for node in _nodes(connection, "comments")]
        if _flag(_obj(connection.get("pageInfo"), "comments pageInfo").get("hasNextPage"), "comments pagination"):
            raise LinearAgentError(f"more than {COMMENT_PAGE} new comments; cannot check for newer asks")
        return nodes

    def create_comment(self, issue_id: str, body: str) -> dict[str, Any]:
        result = _obj(self.call(COMMENT_CREATE, {"issueId": issue_id, "body": body}).get("commentCreate"), "commentCreate")
        if result.get("success") is not True:
            raise LinearAgentError("comment was not created")
        return _comment(result.get("comment"), "created comment")

    def verify_comment(self, comment_id: str, issue_id: str, body: str) -> dict[str, Any]:
        comment = _comment(self.call(COMMENT_QUERY, {"id": comment_id}).get("comment"), f"comment {comment_id}")
        if _obj(comment.get("issue"), "comment issue").get("id") != issue_id:
            raise LinearAgentError(f"comment {comment_id} is not on the carrying issue")
        if _normalized(comment.get("body")) != _normalized(body):
            raise LinearAgentError(f"comment {comment_id} read-back differs from the body")
        return comment

    def resolve_label(self, name: str, issue: dict[str, Any]) -> str:
        for node in issue["labels"]["nodes"]:
            if node["name"] == name:
                return node["id"]
        data = self.call(LABEL_QUERY, {"name": name})
        connection = _obj(data.get("issueLabels"), "issueLabels")
        nodes = _nodes(connection, "issueLabels")
        if _flag(_obj(connection.get("pageInfo"), "label pageInfo").get("hasNextPage"), "label pagination"):
            raise LinearAgentError(f"label {name} lookup overflowed")
        team_id = issue["team"]["id"]
        matches = [
            node
            for node in nodes
            if node.get("name") == name
            and (node.get("team") is None or _obj(node["team"], "label team").get("id") == team_id)
        ]
        if len(matches) != 1:
            state = "missing" if not matches else "ambiguous"
            raise LinearAgentError(f"label {name} is {state} for team {issue['team']['key']}")
        return _text(matches[0].get("id"), "label id")

    def add_label(self, issue_id: str, label_id: str) -> None:
        result = self.call(LABEL_ADD, {"id": issue_id, "labelId": label_id}).get("issueAddLabel")
        if not isinstance(result, dict) or result.get("success") is not True:
            raise LinearAgentError("issueAddLabel did not succeed")

    def remove_label(self, issue_id: str, label_id: str) -> None:
        result = self.call(LABEL_REMOVE, {"id": issue_id, "labelId": label_id}).get(
            "issueRemoveLabel"
        )
        if not isinstance(result, dict) or result.get("success") is not True:
            raise LinearAgentError("issueRemoveLabel did not succeed")

    def scan(self, query: str, variables: dict[str, Any], *, cap: int) -> list[dict[str, Any]]:
        """Follow cursors to completion; overflow or a malformed page fails closed."""
        nodes: list[dict[str, Any]] = []
        seen: set[str] = set()
        seen_cursors: set[str] = set()
        after: str | None = None
        while True:
            data = self.call(query, {**variables, "after": after})
            connection = _obj(data.get("issues"), "issues")
            for node in _nodes(connection, "issues"):
                identifier = _text(node.get("identifier"), "issue identifier")
                _state(node, identifier)
                _labels(node, identifier)
                if identifier in seen:
                    raise LinearAgentError("scan returned a duplicate issue")
                seen.add(identifier)
                nodes.append(node)
            if len(nodes) > cap:
                raise LinearAgentError(f"scan exceeds {cap} issues")
            page = _obj(connection.get("pageInfo"), "issues pageInfo")
            if not _flag(page.get("hasNextPage"), "issues pagination"):
                return nodes
            cursor = page.get("endCursor")
            if not isinstance(cursor, str) or not cursor or cursor in seen_cursors:
                raise LinearAgentError("scan cursor did not advance")
            seen_cursors.add(cursor)
            after = cursor


def _normalized(body: object) -> str:
    if not isinstance(body, str):
        return ""
    return "\n".join(line.rstrip() for line in body.strip().splitlines())
