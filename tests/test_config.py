from __future__ import annotations

import grp
import json
import os
import pwd
import tempfile
import unittest
from pathlib import Path

from ratatosk.common import ConfigError
from ratatosk.config import (
    DiagnosticsConfig,
    LogDelivery,
    TmuxDelivery,
    load_reader_config,
    load_watcher_config,
)


TEAM_ID = "11111111-1111-4111-8111-111111111111"
SECOND_TEAM_ID = "22222222-2222-4222-8222-222222222222"


def write_config(path: Path, value: object) -> None:
    path.write_text(json.dumps(value), encoding="utf-8")
    path.chmod(0o600)


class WatcherConfigTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.base = Path(self.temporary.name)
        self.value = {
            "schema_version": 8,
            "linear_endpoint": "https://api.linear.app/graphql",
            "proxy_socket": str(self.base / "proxy.sock"),
            "team_ids": [TEAM_ID, SECOND_TEAM_ID],
            "token_file": str(self.base / "credential"),
            "authorization_scheme": "api_key",
            "label_prefix": "waiting-",
            "route_host": "host-a",
            "snapshot_issue_limit": 50,
            "poll_interval_seconds": 120,
            "request_timeout_seconds": 10,
            "response_max_bytes": 262144,
            "state_path": str(self.base / "state.json"),
            "state_max_bytes": 65536,
            "relay_max_bytes": 16384,
            "lanes": [
                {
                    "id": "reviews",
                    "relay_paths": [str(self.base / "reviews.json")],
                    "issue_limit": 25,
                }
            ],
            "diagnostics": None,
        }

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_values_are_configuration_driven(self) -> None:
        path = self.base / "watcher.json"
        write_config(path, self.value)
        config = load_watcher_config(path)
        self.assertEqual(config.label_prefix, "waiting-")
        self.assertEqual(config.snapshot_issue_limit, 50)
        self.assertEqual(config.poll_interval_seconds, 120)
        self.assertEqual(config.proxy_socket, self.base / "proxy.sock")
        self.assertEqual(config.team_ids, (TEAM_ID, SECOND_TEAM_ID))
        self.assertEqual(config.token_file, self.base / "credential")
        self.assertEqual(config.lanes[0].id, "reviews")
        self.assertEqual(config.lanes[0].relay_paths, (self.base / "reviews.json",))
        self.assertEqual(config.route_host, "host-a")
        self.assertIsNone(config.diagnostics)

    def test_the_route_host_is_required_and_canonical(self) -> None:
        path = self.base / "watcher.json"
        for invalid in ("Host-A", "home@host-b", "", True, None):
            with self.subTest(route_host=invalid):
                self.value["route_host"] = invalid
                write_config(path, self.value)
                with self.assertRaises(ConfigError):
                    load_watcher_config(path)
        del self.value["route_host"]
        write_config(path, self.value)
        with self.assertRaises(ConfigError):
            load_watcher_config(path)

    def test_retired_watcher_schemas_and_the_legacy_label_key_are_refused(self) -> None:
        path = self.base / "watcher.json"
        for version in (4, 5, 6, 7, 9, True, "8"):
            with self.subTest(schema_version=version):
                write_config(path, {**self.value, "schema_version": version})
                with self.assertRaisesRegex(ConfigError, "version is unsupported"):
                    load_watcher_config(path)
        write_config(path, {**self.value, "accept_legacy_labels": False})
        with self.assertRaises(ConfigError):
            load_watcher_config(path)
        without_diagnostics = {k: v for k, v in self.value.items() if k != "diagnostics"}
        write_config(path, without_diagnostics)
        with self.assertRaises(ConfigError):
            load_watcher_config(path)

    def test_one_lane_publishes_to_several_relays(self) -> None:
        # one lane, one relay per reader profile.
        operator_relay = str(self.base / "operator" / "reviews.json")
        second_relay = str(self.base / "second" / "reviews.json")
        self.value["lanes"] = [{"id": "reviews", "relay_paths": [operator_relay, second_relay], "issue_limit": 25}]
        path = self.base / "watcher.json"
        write_config(path, self.value)
        config = load_watcher_config(path)
        self.assertEqual(config.lanes[0].relay_paths, (Path(operator_relay), Path(second_relay)))

        cases = {
            "empty relay list": [{"id": "reviews", "relay_paths": [], "issue_limit": 25}],
            "single relay key": [{"id": "reviews", "relay_path": operator_relay, "issue_limit": 25}],
            "repeated relay": [{"id": "reviews", "relay_paths": [operator_relay, operator_relay], "issue_limit": 25}],
            "relay shared by two lanes": [
                {"id": "reviews", "relay_paths": [operator_relay], "issue_limit": 25},
                {"id": "approvals", "relay_paths": [second_relay, operator_relay], "issue_limit": 25},
            ],
            "repeated lane id": [
                {"id": "reviews", "relay_paths": [operator_relay], "issue_limit": 25},
                {"id": "reviews", "relay_paths": [second_relay], "issue_limit": 25},
            ],
            "relative relay": [{"id": "reviews", "relay_paths": ["relay.json"], "issue_limit": 25}],
            "too many relays": [
                {
                    "id": "reviews",
                    "relay_paths": [str(self.base / f"{index}.json") for index in range(17)],
                    "issue_limit": 25,
                }
            ],
        }
        for name, lanes in cases.items():
            with self.subTest(name=name):
                self.value["lanes"] = lanes
                write_config(path, self.value)
                with self.assertRaises(ConfigError):
                    load_watcher_config(path)

    def test_old_watcher_schema_is_rejected_with_a_version_signal(self) -> None:
        self.value["schema_version"] = 3
        self.value["https_proxy"] = "http://127.0.0.1:18765"
        del self.value["proxy_socket"]
        path = self.base / "watcher.json"
        write_config(path, self.value)
        with self.assertRaisesRegex(ConfigError, "version is unsupported"):
            load_watcher_config(path)

    def test_optional_bounded_diagnostics(self) -> None:
        self.value["diagnostics"] = {
            "id": "operator-diagnostics",
            "relay_path": str(self.base / "diagnostics.json"),
            "issue_limit": 25,
        }
        path = self.base / "watcher.json"
        write_config(path, self.value)

        diagnostics = load_watcher_config(path).diagnostics

        self.assertIsInstance(diagnostics, DiagnosticsConfig)
        self.assertEqual(diagnostics.id, "operator-diagnostics")
        self.assertEqual(diagnostics.relay_path, self.base / "diagnostics.json")
        self.assertEqual(diagnostics.issue_limit, 25)

    def test_diagnostics_cannot_collide_or_exceed_snapshot_bound(self) -> None:
        path = self.base / "watcher.json"
        invalid = (
            {
                "id": "reviews",
                "relay_path": str(self.base / "diagnostics.json"),
                "issue_limit": 25,
            },
            {
                "id": "operator-diagnostics",
                "relay_path": str(self.base / "reviews.json"),
                "issue_limit": 25,
            },
            {
                "id": "operator-diagnostics",
                "relay_path": str(self.base / "diagnostics.json"),
                "issue_limit": 51,
            },
        )
        for diagnostics in invalid:
            with self.subTest(diagnostics=diagnostics):
                self.value["diagnostics"] = diagnostics
                write_config(path, self.value)
                with self.assertRaises(ConfigError):
                    load_watcher_config(path)

    def test_team_scope_is_bounded_unique_and_installation_wide(self) -> None:
        path = self.base / "watcher.json"
        for team_ids in ([], [TEAM_ID, TEAM_ID], ["not-a-uuid"]):
            with self.subTest(team_ids=team_ids):
                self.value["team_ids"] = team_ids
                write_config(path, self.value)
                with self.assertRaises(ConfigError):
                    load_watcher_config(path)

    def test_poll_interval_fails_outside_spec_bound(self) -> None:
        self.value["poll_interval_seconds"] = 59
        path = self.base / "watcher.json"
        write_config(path, self.value)
        with self.assertRaises(ConfigError):
            load_watcher_config(path)

    def test_snapshot_bound_is_global_and_not_smaller_than_a_lane(self) -> None:
        path = self.base / "watcher.json"
        for limit in (0, 251, 24):
            with self.subTest(limit=limit):
                self.value["snapshot_issue_limit"] = limit
                write_config(path, self.value)
                with self.assertRaises(ConfigError):
                    load_watcher_config(path)

    def test_snapshot_bound_accepts_one_full_linear_page(self) -> None:
        path = self.base / "watcher.json"
        self.value["snapshot_issue_limit"] = 250
        write_config(path, self.value)
        self.assertEqual(load_watcher_config(path).snapshot_issue_limit, 250)

    def test_plain_http_endpoint_fails_closed(self) -> None:
        self.value["linear_endpoint"] = "http://api.linear.app/graphql"
        path = self.base / "watcher.json"
        write_config(path, self.value)
        with self.assertRaises(ConfigError):
            load_watcher_config(path)

    def test_relative_proxy_socket_fails_closed(self) -> None:
        self.value["proxy_socket"] = "proxy.sock"
        path = self.base / "watcher.json"
        write_config(path, self.value)
        with self.assertRaises(ConfigError):
            load_watcher_config(path)

    def test_group_writable_config_is_rejected(self) -> None:
        path = self.base / "watcher.json"
        write_config(path, self.value)
        path.chmod(0o620)
        with self.assertRaises(ConfigError):
            load_watcher_config(path)


class ReaderConfigTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.base = Path(self.temporary.name)
        self.owner = pwd.getpwuid(os.geteuid()).pw_name
        self.group = grp.getgrgid(os.getegid()).gr_name

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _value(self, delivery: dict[str, object]) -> dict[str, object]:
        return {
            "schema_version": 2,
            "relay_max_bytes": 16384,
            "receipt_max_bytes": 1024,
            "tmux": {
                "binary": "/usr/bin/tmux",
                "socket_name": "ratatosk-test",
                "socket_directory": None,
                "timeout_seconds": 5,
            },
            "lanes": {
                "reviews": {
                    "relay_path": str(self.base / "relay.json"),
                    "expected_owner": self.owner,
                    "expected_group": self.group,
                    "expected_mode": "0640",
                    "receipt_path": str(self.base / "receipt.json"),
                    "delivery": delivery
                }
            }
        }

    def test_tmux_and_log_backends_are_explicit(self) -> None:
        path = self.base / "reader-tmux.json"
        write_config(path, self._value({
            "type": "tmux",
            "session": "reviews"
        }))
        self.assertIsInstance(load_reader_config(path).lanes["reviews"].delivery, TmuxDelivery)

        path = self.base / "reader-log.json"
        write_config(path, self._value({
            "type": "log",
            "path": str(self.base / "display.log"),
            "expected_owner": self.owner,
            "expected_group": self.group,
            "expected_mode": "0600",
            "max_bytes": 4096
        }))
        self.assertIsInstance(load_reader_config(path).lanes["reviews"].delivery, LogDelivery)

    def test_non_tmux_binary_is_rejected(self) -> None:
        path = self.base / "reader.json"
        value = self._value({"type": "tmux", "session": "reviews"})
        value["tmux"]["binary"] = "/bin/sh"
        write_config(path, value)
        with self.assertRaises(ConfigError):
            load_reader_config(path)

    def test_tmux_socket_directory_must_be_absolute_when_present(self) -> None:
        path = self.base / "reader.json"
        value = self._value({"type": "tmux", "session": "reviews"})
        value["tmux"]["socket_directory"] = "/dev/shm"
        write_config(path, value)
        parsed = load_reader_config(path).lanes["reviews"].delivery
        self.assertIsInstance(parsed, TmuxDelivery)
        self.assertEqual(parsed.socket_directory, Path("/dev/shm"))

        value["tmux"]["socket_directory"] = "relative"
        write_config(path, value)
        with self.assertRaises(ConfigError):
            load_reader_config(path)

    def test_fixed_session_option_requires_unique_tmux_targets(self) -> None:
        value = self._value({
            "type": "tmux",
            "session": "reviews",
        })
        value["lanes"]["approvals"] = {
            **value["lanes"]["reviews"],
            "relay_path": str(self.base / "approvals-relay.json"),
            "receipt_path": str(self.base / "approvals-receipt.json"),
        }
        path = self.base / "reader.json"
        write_config(path, value)
        with self.assertRaisesRegex(ConfigError, "tmux delivery targets must be unique"):
            load_reader_config(path)

    def test_tmux_lane_requires_one_profile_connection(self) -> None:
        value = self._value({"type": "tmux", "session": "reviews"})
        value["tmux"] = None
        path = self.base / "reader.json"
        write_config(path, value)
        with self.assertRaisesRegex(ConfigError, "requires a tmux connection"):
            load_reader_config(path)


    def test_heartbeat_bound_is_optional_and_bounded(self) -> None:
        # without the key the reader and the start scan ignore the heartbeat.
        path = self.base / "reader.json"
        value = self._value({"type": "tmux", "session": "reviews"})
        write_config(path, value)
        self.assertIsNone(load_reader_config(path).heartbeat_max_age_seconds)
        for bound in (120, 360, 86400):
            with self.subTest(bound=bound):
                write_config(path, {**value, "heartbeat_max_age_seconds": bound})
                self.assertEqual(load_reader_config(path).heartbeat_max_age_seconds, bound)
        for bound in (119, 86401, True, None, "360", 360.0):
            with self.subTest(bound=bound):
                write_config(path, {**value, "heartbeat_max_age_seconds": bound})
                with self.assertRaises(ConfigError):
                    load_reader_config(path)

    def test_relay_path_may_not_take_the_heartbeat_name(self) -> None:
        value = self._value({"type": "tmux", "session": "reviews"})
        value["lanes"]["reviews"]["relay_path"] = str(self.base / "_heartbeat.json")
        path = self.base / "reader.json"
        write_config(path, value)
        with self.assertRaisesRegex(ConfigError, "heartbeat file name"):
            load_reader_config(path)

if __name__ == "__main__":
    unittest.main()
