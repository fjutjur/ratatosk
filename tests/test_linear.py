from __future__ import annotations

import io
import json
import os
import stat
import struct
import tempfile
import unittest
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from ratatosk.config import DiagnosticsConfig, LaneConfig
from ratatosk.linear import (
    LINEAR_DISCOVERY_QUERY,
    LINEAR_QUERY,
    LinearClient,
    LinearError,
    UnixProxyHTTPSConnection,
    UnixProxyHTTPSHandler,
    _credential_metadata_is_safe,
    _has_exact_systemd_acl,
    _systemd_credentials_directory,
    read_token,
)
from ratatosk.linear import parse_snapshot_response as parse_for_host
from tests import fixture


TEAM_ID = "11111111-1111-4111-8111-111111111111"
SECOND_TEAM_ID = "22222222-2222-4222-8222-222222222222"
ACL_UNDEFINED_ID = 0xFFFFFFFF


def parse_snapshot_response(*args, route_host: str = "host-a", **kwargs):  # type: ignore[no-untyped-def]
    """Parse as the host ``host-a`` unless a test names another host."""
    return parse_for_host(*args, route_host=route_host, **kwargs)


def systemd_acl(uid: int, permission: int) -> bytes:
    entries = (
        (0x01, permission, ACL_UNDEFINED_ID),
        (0x02, permission, uid),
        (0x04, 0, ACL_UNDEFINED_ID),
        (0x10, permission, ACL_UNDEFINED_ID),
        (0x20, 0, ACL_UNDEFINED_ID),
    )
    return struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *entry) for entry in entries)


class FakeResponse(io.BytesIO):
    status = 200

    def __init__(self, body: bytes, headers: dict[str, str] | None = None) -> None:
        super().__init__(body)
        self.headers = {"Content-Length": str(len(body)), **(headers or {})}

    def getcode(self) -> int:
        return self.status

    def __enter__(self) -> "FakeResponse":
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


class FakeOpener:
    def __init__(self, body: bytes, headers: dict[str, str] | None = None) -> None:
        self.body = body
        self.headers = headers
        self.request = None
        self.timeout = None
        self.calls = 0

    def open(self, request, timeout):  # type: ignore[no-untyped-def]
        self.calls += 1
        self.request = request
        self.timeout = timeout
        return FakeResponse(self.body, self.headers)


class FakeUnixSocket:
    def __init__(self) -> None:
        self.timeout = None
        self.path = None
        self.sent: list[bytes] = []
        self.closed = False

    def settimeout(self, timeout):  # type: ignore[no-untyped-def]
        self.timeout = timeout

    def connect(self, path):  # type: ignore[no-untyped-def]
        self.path = path

    def sendall(self, value: bytes) -> None:
        self.sent.append(value)

    def makefile(self, _mode: str):
        return io.BytesIO(b"HTTP/1.1 200 Connection Established\r\n\r\n")

    def close(self) -> None:
        self.closed = True


class FakeTLSContext:
    def __init__(self) -> None:
        self.server_hostname = None

    def wrap_socket(self, connection, *, server_hostname):  # type: ignore[no-untyped-def]
        self.server_hostname = server_hostname
        return connection


class LinearTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.base = Path(self.temporary.name)
        self.token = self.base / "token"
        self.token.write_text("x" * 32 + "\n", encoding="ascii")
        self.token.chmod(0o600)
        self.lane = LaneConfig(
            id="reviews",
            relay_paths=(self.base / "relay.json",),
            issue_limit=50,
        )
        self.second_lane = LaneConfig(
            id="builds",
            relay_paths=(self.base / "builds.json",),
            issue_limit=50,
        )
        self.lanes = (self.lane, self.second_lane)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_graphql_surface_is_query_only_and_minimal(self) -> None:
        for query in (LINEAR_QUERY, LINEAR_DISCOVERY_QUERY):
            with self.subTest(query=query.splitlines()[0]):
                lowered = query.lower()
                self.assertNotIn("mutation", lowered)
                self.assertNotIn("title", lowered)
                self.assertNotIn("description", lowered)
                self.assertNotIn("comments", lowered)
                self.assertNotIn("commentlimit", lowered)
                self.assertIn("includeArchived: true", query)
                self.assertNotIn("state:", query)
                self.assertNotIn("completedAt", query)
                self.assertIn("$teamIds: [ID!]!", query)
                self.assertIn("team: { id: { in: $teamIds } }", query)
        self.assertIn("$teamIds: [ID!]!", LINEAR_QUERY)
        self.assertIn("$labelNames: [String!]!", LINEAR_QUERY)
        self.assertIn("team: { id: { in: $teamIds } }", LINEAR_QUERY)
        self.assertIn("labels: { name: { in: $labelNames } }", LINEAR_QUERY)
        self.assertNotIn("$teamId: ID!", LINEAR_QUERY)
        self.assertIn("labels: { name: { startsWith: $labelPrefix } }", LINEAR_DISCOVERY_QUERY)
        self.assertNotIn("$teamId: ID!", LINEAR_DISCOVERY_QUERY)

    def test_client_sends_bounded_filtered_query(self) -> None:
        raw = json.dumps(fixture("linear_active.json")).encode("utf-8")
        opener = FakeOpener(raw)
        client = LinearClient(
            "https://api.linear.app/graphql",
            proxy_socket=self.base / "proxy.sock",
            team_ids=(TEAM_ID, SECOND_TEAM_ID),
            token_file=self.token,
            authorization_scheme="api_key",
            timeout_seconds=7,
            response_max_bytes=262144,
            opener=opener,
        )
        response = client.query_snapshot(self.lanes, "awaiting:", 50, route_host="host-a")
        self.assertIsInstance(response.payload, dict)
        self.assertEqual(opener.calls, 1)
        self.assertEqual(opener.timeout, 7)
        self.assertEqual(opener.request.get_header("Authorization"), "x" * 32)
        request_body = json.loads(opener.request.data)
        self.assertEqual(request_body["variables"]["issueLimit"], 50)
        self.assertEqual(
            request_body["variables"]["labelNames"],
            ["awaiting:reviews@host-a", "awaiting:builds@host-a"],
        )
        self.assertNotIn("commentLimit", request_body["variables"])
        self.assertEqual(
            request_body["variables"]["teamIds"],
            [TEAM_ID, SECOND_TEAM_ID],
        )

    def test_client_uses_prefix_discovery_only_when_explicitly_enabled(self) -> None:
        raw = json.dumps(fixture("linear_active.json")).encode("utf-8")
        opener = FakeOpener(raw)
        client = LinearClient(
            "https://api.linear.app/graphql",
            proxy_socket=self.base / "proxy.sock",
            team_ids=(TEAM_ID,),
            token_file=self.token,
            authorization_scheme="api_key",
            timeout_seconds=7,
            response_max_bytes=262144,
            opener=opener,
        )

        client.query_snapshot(
            self.lanes,
            "awaiting:",
            50,
            route_host="host-a",
            discover_unrouted=True,
        )

        request_body = json.loads(opener.request.data)
        self.assertEqual(request_body["query"], LINEAR_DISCOVERY_QUERY)
        self.assertEqual(request_body["variables"]["labelPrefix"], "awaiting:")
        self.assertNotIn("labelNames", request_body["variables"])
        self.assertIn("startsWith: $labelPrefix", request_body["query"])

    def test_client_records_only_safe_numeric_rate_limit_telemetry(self) -> None:
        raw = json.dumps(fixture("linear_empty.json")).encode("utf-8")
        opener = FakeOpener(
            raw,
            {
                "X-RateLimit-Requests-Limit": "2500",
                "X-RateLimit-Requests-Remaining": "2499",
                "X-Complexity": "42",
                "X-RateLimit-Complexity-Remaining": "not-a-number",
            },
        )
        client = LinearClient(
            "https://api.linear.app/graphql",
            proxy_socket=self.base / "proxy.sock",
            team_ids=(TEAM_ID,),
            token_file=self.token,
            authorization_scheme="api_key",
            timeout_seconds=7,
            response_max_bytes=262144,
            opener=opener,
        )

        telemetry = client.query_snapshot(self.lanes, "awaiting:", 50, route_host="host-a").telemetry

        self.assertEqual(telemetry.requests_remaining, 2499)
        self.assertEqual(telemetry.complexity, 42)
        self.assertIsNone(telemetry.complexity_remaining)

    def test_default_client_uses_only_the_configured_unix_proxy(self) -> None:
        client = LinearClient(
            "https://api.linear.app/graphql",
            proxy_socket=self.base / "proxy.sock",
            team_ids=(TEAM_ID,),
            token_file=self.token,
            authorization_scheme="api_key",
            timeout_seconds=7,
            response_max_bytes=262144,
        )
        proxy_handlers = [
            handler
            for handler in client._opener.handlers
            if isinstance(handler, UnixProxyHTTPSHandler)
        ]
        self.assertEqual(len(proxy_handlers), 1)
        self.assertEqual(proxy_handlers[0].proxy_socket, self.base / "proxy.sock")
        self.assertFalse(
            any(
                isinstance(handler, urllib.request.ProxyHandler)
                for handler in client._opener.handlers
            )
        )

    def test_unix_transport_connects_only_to_socket_then_tunnels_with_linear_sni(self) -> None:
        raw_socket = FakeUnixSocket()
        context = FakeTLSContext()
        connection = UnixProxyHTTPSConnection(
            "api.linear.app",
            proxy_socket=self.base / "proxy.sock",
            timeout=7,
            context=context,
        )
        with mock.patch("ratatosk.linear.socket.socket", return_value=raw_socket):
            connection.connect()
        self.assertEqual(raw_socket.path, str(self.base / "proxy.sock"))
        self.assertEqual(raw_socket.timeout, 7)
        self.assertTrue(raw_socket.sent[0].startswith(b"CONNECT api.linear.app:443 HTTP/1.1"))
        self.assertEqual(context.server_hostname, "api.linear.app")

    def test_closed_routes_remain_independent_until_endpoint_removal(self) -> None:
        for state in ("completed", "canceled"):
            with self.subTest(state=state):
                payload = fixture("linear_closed.json")
                issue = payload["data"]["issues"]["nodes"][0]
                issue["state"]["type"] = state
                issue["labels"]["nodes"] = [
                    {"name": "awaiting:reviews@host-a"},
                    {"name": "awaiting:builds@host-a"},
                    {"name": "awaiting:reviews@host-b"},
                ]
                def parse():
                    return parse_snapshot_response(
                        payload, self.lanes, "awaiting:", (TEAM_ID,), 50,
                        route_host="host-a",
                    )
                self.assertEqual(
                    {lane: set(items) for lane, items in parse().items()},
                    {"reviews": {"ENG-18"}, "builds": {"ENG-18"}},
                )
                issue["labels"]["nodes"].pop(0)
                self.assertEqual(
                    {lane: set(items) for lane, items in parse().items()},
                    {"reviews": set(), "builds": {"ENG-18"}},
                )
                issue["labels"]["nodes"].pop(0)
                self.assertEqual(parse(), {"reviews": {}, "builds": {}})

    def test_closed_unconfigured_route_stays_in_diagnostics(self) -> None:
        diagnostics = DiagnosticsConfig(
            "operator-diagnostics", self.base / "diagnostics.json", 50,
        )
        for state in ("completed", "canceled"):
            with self.subTest(state=state):
                payload = fixture("linear_closed.json")
                issue = payload["data"]["issues"]["nodes"][0]
                issue["state"]["type"] = state
                issue["labels"]["nodes"] = [{"name": "awaiting:unknown@host-a"}]
                parsed = parse_snapshot_response(
                    payload, self.lanes, "awaiting:", (TEAM_ID,), 50, diagnostics,
                    route_host="host-a",
                )
                self.assertEqual(
                    parsed["operator-diagnostics"]["ENG-18"].unrouted_tokens,
                    ("unknown@host-a",),
                )

    def test_parser_rejects_unknown_state_type(self) -> None:
        payload = fixture("linear_active.json")
        payload["data"]["issues"]["nodes"][0]["state"]["type"] = "unexpected"
        with self.assertRaisesRegex(LinearError, "issue state is invalid"):
            parse_snapshot_response(
                payload,
                (self.lane,),
                "awaiting:",
                (TEAM_ID,),
                50,
            )

    def test_parser_rejects_unbounded_page(self) -> None:
        payload = fixture("linear_empty.json")
        payload["data"]["issues"]["pageInfo"]["hasNextPage"] = True
        with self.assertRaises(LinearError):
            parse_snapshot_response(payload, (self.lane,), "awaiting:", (TEAM_ID,), 50)

    def test_parser_accepts_every_allowlisted_team_and_rejects_others(self) -> None:
        payload = fixture("linear_active.json")
        payload["data"]["issues"]["nodes"][0]["team"]["id"] = SECOND_TEAM_ID
        parsed = parse_snapshot_response(
            payload,
            (self.lane,),
            "awaiting:",
            (TEAM_ID, SECOND_TEAM_ID),
            50,
        )
        self.assertEqual(set(parsed["reviews"]), {"ENG-18"})
        with self.assertRaisesRegex(LinearError, "outside the snapshot"):
            parse_snapshot_response(
                payload,
                (self.lane,),
                "awaiting:",
                (TEAM_ID,),
                50,
            )

    def test_parser_distributes_one_issue_to_every_exact_matching_lane(self) -> None:
        payload = fixture("linear_active.json")
        issue = payload["data"]["issues"]["nodes"][0]
        issue["labels"]["nodes"].extend(
            [
                {"name": "awaiting:builds@host-a"},
                {"name": "awaiting:not-configured@host-a"},
            ]
        )

        parsed = parse_snapshot_response(
            payload,
            self.lanes,
            "awaiting:",
            (TEAM_ID,),
            50,
        )

        self.assertEqual(set(parsed["reviews"]), {"ENG-18"})
        self.assertEqual(set(parsed["builds"]), {"ENG-18"})

    def test_parser_reads_only_this_hosts_endpoint_label(self) -> None:
        payload = fixture("linear_active.json")
        labels = payload["data"]["issues"]["nodes"][0]["labels"]
        labels["nodes"] = [
            {"name": "awaiting:reviews"},
            {"name": "awaiting:reviews@host-a"},
            {"name": "awaiting:reviews@host-b"},
        ]

        def lane(host: str) -> list[str]:
            parsed = parse_snapshot_response(
                payload, (self.lane,), "awaiting:", (TEAM_ID,), 50, route_host=host
            )
            return list(parsed["reviews"])

        self.assertEqual(lane("host-a"), ["ENG-18"])
        self.assertEqual(lane("host-b"), ["ENG-18"])
        self.assertEqual(lane("other"), [])

        labels["nodes"] = [{"name": "awaiting:reviews"}, {"name": "awaiting:reviews@host-b"}]
        self.assertEqual(lane("host-a"), [])
        self.assertEqual(lane("host-b"), ["ENG-18"])

    def test_a_label_without_a_host_is_never_a_route(self) -> None:
        # The shared-label fallback is gone: a bare prefixed label names no lane. It is
        # no diagnostic either, because labels such as the owner inbox carry the prefix.
        payload = fixture("linear_active.json")
        payload["data"]["issues"]["nodes"][0]["labels"]["nodes"] = [
            {"name": "awaiting:reviews"},
            {"name": "awaiting:owner"},
            {"name": "awaiting:$(touch /tmp/ratatosk-must-not-exist)"},
        ]
        diagnostics = DiagnosticsConfig("operator-diagnostics", self.base / "diagnostics.json", 50)

        for host in ("host-a", "host-b"):
            with self.subTest(host=host):
                parsed = parse_snapshot_response(
                    payload, self.lanes, "awaiting:", (TEAM_ID,), 50, diagnostics, route_host=host
                )
                self.assertEqual(
                    parsed, {"reviews": {}, "builds": {}, "operator-diagnostics": {}}
                )

    def test_a_malformed_endpoint_is_no_route_and_is_diagnosed(self) -> None:
        payload = fixture("linear_active.json")
        payload["data"]["issues"]["nodes"][0]["labels"]["nodes"] = [
            {"name": "awaiting:reviews"},
            {"name": "awaiting:reviews@NOT-A-HOST"},
        ]
        diagnostics = DiagnosticsConfig("operator-diagnostics", self.base / "diagnostics.json", 50)

        parsed = parse_snapshot_response(
            payload, (self.lane,), "awaiting:", (TEAM_ID,), 50, diagnostics
        )

        self.assertEqual(parsed["reviews"], {})
        issue = parsed["operator-diagnostics"]["ENG-18"]
        self.assertEqual(issue.unrouted_tokens, ())
        self.assertTrue(issue.has_invalid_route_label)

    def test_endpoint_diagnostics_ignore_other_hosts(self) -> None:
        payload = fixture("linear_active.json")
        payload["data"]["issues"]["nodes"][0]["labels"]["nodes"] = [
            {"name": "awaiting:unknown@host-a"},
            {"name": "awaiting:other@host-b"},
            {"name": "awaiting:hostless"},
        ]
        diagnostics = DiagnosticsConfig(
            "operator-diagnostics",
            self.base / "diagnostics.json",
            50,
        )

        parsed = parse_snapshot_response(
            payload,
            (self.lane,),
            "awaiting:",
            (TEAM_ID,),
            50,
            diagnostics,
            route_host="host-a",
        )

        issue = parsed["operator-diagnostics"]["ENG-18"]
        self.assertEqual(issue.unrouted_tokens, ("unknown@host-a",))
        self.assertFalse(issue.has_invalid_route_label)

    def test_parser_ignores_unrequested_comment_prose(self) -> None:
        payload = fixture("linear_active.json")
        issue = payload["data"]["issues"]["nodes"][0]
        issue["labels"]["nodes"] = [{"name": "awaiting:builds@host-a"}]
        issue["comments"]["nodes"] = [
            {
                "body": f"Needs: builds @ host-a responds by 2026-08-{day:02d}.",
                "createdAt": f"2026-08-{day:02d}T09:00:00Z",
            }
            for day in range(1, 26)
        ]

        parsed = parse_snapshot_response(
            payload,
            self.lanes,
            "awaiting:",
            (TEAM_ID,),
            50,
        )

        parsed_issue = parsed["builds"]["ENG-18"]
        self.assertEqual(parsed_issue.identifier, "ENG-18")
        self.assertFalse(hasattr(parsed_issue, "comments"))

    def test_parser_keeps_unconfigured_labels_inert(self) -> None:
        payload = fixture("linear_active.json")
        payload["data"]["issues"]["nodes"][0]["labels"]["nodes"] = [
            {"name": "awaiting:not-configured@host-a"}
        ]

        parsed = parse_snapshot_response(
            payload,
            self.lanes,
            "awaiting:",
            (TEAM_ID,),
            50,
        )

        self.assertEqual(parsed, {"reviews": {}, "builds": {}})

    def test_parser_routes_unknown_destination_to_diagnostics_only(self) -> None:
        payload = fixture("linear_active.json")
        issue = payload["data"]["issues"]["nodes"][0]
        issue["labels"]["nodes"] = [
            {"name": "awaiting:reviews@host-a"},
            {"name": "awaiting:analytics@host-a"},
        ]
        diagnostics = DiagnosticsConfig(
            "operator-diagnostics",
            self.base / "diagnostics.json",
            50,
        )

        parsed = parse_snapshot_response(
            payload,
            self.lanes,
            "awaiting:",
            (TEAM_ID,),
            50,
            diagnostics,
        )

        self.assertEqual(set(parsed["reviews"]), {"ENG-18"})
        diagnostic_issue = parsed["operator-diagnostics"]["ENG-18"]
        self.assertEqual(diagnostic_issue.unrouted_tokens, ("analytics@host-a",))
        self.assertFalse(diagnostic_issue.has_invalid_route_label)
        self.assertFalse(hasattr(diagnostic_issue, "comments"))

    def test_diagnostics_keep_configured_routes_quiet_and_unknown_teams_out(self) -> None:
        payload = fixture("linear_active.json")
        diagnostics = DiagnosticsConfig(
            "operator-diagnostics",
            self.base / "diagnostics.json",
            50,
        )
        parsed = parse_snapshot_response(
            payload,
            self.lanes,
            "awaiting:",
            (TEAM_ID,),
            50,
            diagnostics,
        )
        self.assertEqual(parsed["operator-diagnostics"], {})

        payload["data"]["issues"]["nodes"][0]["team"]["id"] = SECOND_TEAM_ID
        with self.assertRaisesRegex(LinearError, "outside the snapshot"):
            parse_snapshot_response(
                payload,
                self.lanes,
                "awaiting:",
                (TEAM_ID,),
                50,
                diagnostics,
            )

    def test_parser_rejects_paginated_label_discovery(self) -> None:
        payload = fixture("linear_active.json")
        payload["data"]["issues"]["nodes"][0]["labels"]["pageInfo"][
            "hasNextPage"
        ] = True
        diagnostics = DiagnosticsConfig(
            "operator-diagnostics",
            self.base / "diagnostics.json",
            50,
        )
        with self.assertRaisesRegex(LinearError, "not bounded to one page"):
            parse_snapshot_response(
                payload,
                self.lanes,
                "awaiting:",
                (TEAM_ID,),
                50,
                diagnostics,
            )

    def test_parser_never_preserves_an_uncontrolled_route_suffix(self) -> None:
        payload = fixture("linear_active.json")
        payload["data"]["issues"]["nodes"][0]["labels"]["nodes"] = [
            {"name": "awaiting:reviews@$(touch /tmp/ratatosk-must-not-exist)"}
        ]
        diagnostics = DiagnosticsConfig(
            "operator-diagnostics",
            self.base / "diagnostics.json",
            50,
        )

        parsed = parse_snapshot_response(
            payload,
            self.lanes,
            "awaiting:",
            (TEAM_ID,),
            50,
            diagnostics,
        )

        diagnostic_issue = parsed["operator-diagnostics"]["ENG-18"]
        self.assertEqual(diagnostic_issue.unrouted_tokens, ())
        self.assertTrue(diagnostic_issue.has_invalid_route_label)

    def test_parser_fails_closed_when_diagnostics_exceed_their_cap(self) -> None:
        payload = fixture("linear_active.json")
        first = payload["data"]["issues"]["nodes"][0]
        first["labels"]["nodes"] = [{"name": "awaiting:analytics@host-a"}]
        second = json.loads(json.dumps(first))
        second["identifier"] = "ENG-20"
        payload["data"]["issues"]["nodes"].append(second)
        diagnostics = DiagnosticsConfig(
            "operator-diagnostics",
            self.base / "diagnostics.json",
            1,
        )

        with self.assertRaisesRegex(LinearError, "diagnostics issue count"):
            parse_snapshot_response(
                payload,
                self.lanes,
                "awaiting:",
                (TEAM_ID,),
                50,
                diagnostics,
            )

    def test_parser_rejects_global_duplicates_and_lane_overflow(self) -> None:
        payload = fixture("linear_closed.json")
        duplicate = json.loads(json.dumps(payload["data"]["issues"]["nodes"][0]))
        payload["data"]["issues"]["nodes"].append(duplicate)
        with self.assertRaisesRegex(LinearError, "duplicate issue identifier"):
            parse_snapshot_response(
                payload,
                self.lanes,
                "awaiting:",
                (TEAM_ID,),
                50,
            )

        duplicate["identifier"] = "ENG-20"
        with self.assertRaisesRegex(LinearError, "snapshot issue count"):
            parse_snapshot_response(
                payload,
                self.lanes,
                "awaiting:",
                (TEAM_ID,),
                1,
            )

        small_lane = LaneConfig(
            id="reviews",
            relay_paths=(self.base / "small.json",),
            issue_limit=1,
        )
        with self.assertRaisesRegex(LinearError, "lane reviews issue count"):
            parse_snapshot_response(
                payload,
                (small_lane,),
                "awaiting:",
                (TEAM_ID,),
                50,
            )

    def test_token_permissions_fail_closed(self) -> None:
        self.token.chmod(0o640)
        client = LinearClient(
            "https://api.linear.app/graphql",
            proxy_socket=self.base / "proxy.sock",
            team_ids=(TEAM_ID,),
            token_file=self.token,
            authorization_scheme="api_key",
            timeout_seconds=7,
            response_max_bytes=262144,
            opener=FakeOpener(b"{}"),
        )
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(LinearError):
                client.query_snapshot((self.lane,), "awaiting:", 50, route_host="host-a")

    def test_systemd_257_acl_credential_is_accepted(self) -> None:
        service_uid = 12345
        real_fstat = os.fstat

        def root_owned_systemd_metadata(fd: int):
            metadata = real_fstat(fd)
            values = list(metadata)
            values[0] = (metadata.st_mode & ~0o777) | (
                0o550 if stat.S_ISDIR(metadata.st_mode) else 0o440
            )
            values[4] = 0
            values[5] = 0
            return os.stat_result(values)

        def acl_for_fd(fd: int, _name: str) -> bytes:
            permission = 0o5 if stat.S_ISDIR(real_fstat(fd).st_mode) else 0o4
            return systemd_acl(service_uid, permission)

        with (
            mock.patch.dict(
                os.environ,
                {"CREDENTIALS_DIRECTORY": str(self.base)},
                clear=True,
            ),
            mock.patch("ratatosk.linear.os.geteuid", return_value=service_uid),
            mock.patch(
                "ratatosk.linear.os.fstat",
                side_effect=root_owned_systemd_metadata,
            ),
            mock.patch("ratatosk.linear.os.getxattr", side_effect=acl_for_fd),
        ):
            self.assertEqual(read_token(self.token), "x" * 32)

    def test_systemd_acl_must_name_only_the_service_uid(self) -> None:
        service_uid = 12345
        wrong_uid_acl = systemd_acl(service_uid + 1, 0o4)
        extra_entry_acl = systemd_acl(service_uid, 0o4) + struct.pack(
            "<HHI",
            0x08,
            0o4,
            54321,
        )
        for raw in (wrong_uid_acl, extra_entry_acl):
            with self.subTest(raw=raw.hex()):
                with mock.patch("ratatosk.linear.os.getxattr", return_value=raw):
                    self.assertFalse(_has_exact_systemd_acl(7, service_uid, 0o4))

    def test_systemd_acl_rejects_group_or_other_access(self) -> None:
        service_uid = 12345
        entries = (
            (0x01, 0o4, ACL_UNDEFINED_ID),
            (0x02, 0o4, service_uid),
            (0x04, 0o4, ACL_UNDEFINED_ID),
            (0x10, 0o4, ACL_UNDEFINED_ID),
            (0x20, 0o4, ACL_UNDEFINED_ID),
        )
        raw = struct.pack("<I", 2) + b"".join(
            struct.pack("<HHI", *entry) for entry in entries
        )
        with mock.patch("ratatosk.linear.os.getxattr", return_value=raw):
            self.assertFalse(_has_exact_systemd_acl(7, service_uid, 0o4))

    def test_systemd_file_metadata_requires_root_root_0440_single_link(self) -> None:
        service_uid = 12345
        safe = {
            "st_mode": stat.S_IFREG | 0o440,
            "st_nlink": 1,
            "st_uid": 0,
            "st_gid": 0,
        }
        unsafe_variants = (
            {"st_mode": stat.S_IFREG | 0o640},
            {"st_nlink": 2},
            {"st_uid": service_uid},
            {"st_gid": service_uid},
        )
        for changed in unsafe_variants:
            metadata = SimpleNamespace(**(safe | changed))
            with self.subTest(changed=changed):
                with (
                    mock.patch("ratatosk.linear.os.geteuid", return_value=service_uid),
                    mock.patch("ratatosk.linear.os.fstat", return_value=metadata),
                    mock.patch(
                        "ratatosk.linear.os.getxattr",
                        return_value=systemd_acl(service_uid, 0o4),
                    ),
                ):
                    self.assertFalse(
                        _credential_metadata_is_safe(7, systemd_credential=True)
                    )

    def test_systemd_branch_requires_direct_child_of_credentials_directory(self) -> None:
        with mock.patch.dict(
            os.environ,
            {"CREDENTIALS_DIRECTORY": str(self.base)},
            clear=True,
        ):
            self.assertEqual(_systemd_credentials_directory(self.token), self.base)
            with self.assertRaises(LinearError):
                _systemd_credentials_directory(self.base / "nested" / "token")


if __name__ == "__main__":
    unittest.main()
