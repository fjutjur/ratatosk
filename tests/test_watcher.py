from __future__ import annotations

import json
import os
import stat
import tempfile
import unittest
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from ratatosk.common import ConfigError, DataError
from ratatosk.config import HEARTBEAT_NAME, DiagnosticsConfig, LaneConfig, WatcherConfig
from ratatosk.heartbeat import check_heartbeat
from ratatosk.linear import (
    LinearError,
    LinearResponse,
    RateLimitTelemetry,
)
from ratatosk.relay import IssueEvent, make_relay_record
from ratatosk.watcher import Watcher, _failure_reason
from ratatosk import watcher as watcher_module
from tests import fixture


TEAM_ID = "11111111-1111-4111-8111-111111111111"


class FakeClient:
    def __init__(self, *payloads: object) -> None:
        self.payloads = list(payloads)
        self.calls: list[tuple[tuple[str, ...], str, int, bool]] = []

    def query_snapshot(
        self,
        lanes: tuple[LaneConfig, ...],
        label_prefix: str,
        snapshot_issue_limit: int,
        *,
        route_host: str,
        discover_unrouted: bool = False,
    ) -> LinearResponse:
        self.calls.append(
            (
                tuple(lane.id for lane in lanes),
                label_prefix,
                snapshot_issue_limit,
                discover_unrouted,
            )
        )
        if not self.payloads:
            raise AssertionError("fake Linear response queue exhausted")
        payload = self.payloads.pop(0)
        if isinstance(payload, Exception):
            raise payload
        return LinearResponse(
            payload,
            RateLimitTelemetry(None, None, None),
        )


class MutableClock:
    def __init__(self, value: datetime) -> None:
        self.value = value

    def __call__(self) -> datetime:
        return self.value


class WatcherTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.base = Path(self.temporary.name)
        self.lane = LaneConfig(
            id="reviews",
            relay_paths=(self.base / "relay.json",),
            issue_limit=50,
        )
        self.config = WatcherConfig(
            linear_endpoint="https://api.linear.app/graphql",
            proxy_socket=self.base / "proxy.sock",
            team_ids=(TEAM_ID,),
            token_file=self.base / "unused-token",
            authorization_scheme="api_key",
            label_prefix="awaiting:",
            route_host="host-a",
            snapshot_issue_limit=50,
            poll_interval_seconds=60,
            request_timeout_seconds=10,
            response_max_bytes=262144,
            state_path=self.base / "state.json",
            state_max_bytes=65536,
            relay_max_bytes=16384,
            lanes=(self.lane,),
        )
        self.clock = MutableClock(datetime(2026, 8, 19, 14, 0, tzinfo=timezone.utc))

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def read_relay(self) -> dict[str, object]:
        return json.loads(self.lane.relay_paths[0].read_text(encoding="ascii"))

    def read_state(self) -> dict[str, object]:
        return json.loads(self.config.state_path.read_text(encoding="ascii"))

    def diagnostics_config(self) -> tuple[WatcherConfig, DiagnosticsConfig]:
        diagnostics = DiagnosticsConfig(
            id="operator-diagnostics",
            relay_path=self.base / "diagnostics-relay.json",
            issue_limit=50,
        )
        return replace(self.config, diagnostics=diagnostics), diagnostics

    def two_active_issues(self) -> object:
        payload = fixture("linear_active.json")
        nodes = payload["data"]["issues"]["nodes"]
        second = json.loads(json.dumps(nodes[0]))
        second["identifier"] = "OPS-2"
        nodes.append(second)
        return payload

    def shared_lane(self) -> tuple[WatcherConfig, LaneConfig]:
        """One lane shown to two reader profiles (operator and second)."""
        lane = replace(
            self.lane,
            relay_paths=(
                self.base / "operator" / "reviews.json",
                self.base / "second" / "reviews.json",
            ),
        )
        return replace(self.config, lanes=(lane,)), lane

    def test_shared_lane_publishes_one_record_to_every_relay(self) -> None:
        config, lane = self.shared_lane()
        for path in lane.relay_paths:
            path.parent.mkdir()
        client = FakeClient(fixture("linear_active.json"), fixture("linear_empty.json"))
        watcher = Watcher(config, client=client, now=self.clock)
        self.assertEqual(watcher.poll_once(), 0)
        self.assertEqual(client.calls[0][0], ("reviews",))
        operator_relay, second_relay = (path.read_bytes() for path in lane.relay_paths)
        self.assertEqual(operator_relay, second_relay)
        self.assertEqual(json.loads(operator_relay)["issues"][0]["identifier"], "ENG-18")
        for path in lane.relay_paths:
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o640)

        # A clear is for the whole team: both relays drop the issue together.
        self.assertEqual(watcher.poll_once(), 0)
        for path in lane.relay_paths:
            cleared = json.loads(path.read_text(encoding="ascii"))
            self.assertEqual(cleared["sequence"], 2)
            self.assertFalse(cleared["issues"][0]["pending"])

    def test_one_unwritable_relay_does_not_hide_the_lane_from_other_profiles(self) -> None:
        config, lane = self.shared_lane()
        operator_relay, second_relay = lane.relay_paths
        operator_relay.parent.mkdir()  # second's relay directory is missing
        client = FakeClient(*(fixture("linear_active.json") for _ in range(3)), fixture("linear_empty.json"))
        watcher = Watcher(config, client=client, now=self.clock)
        with self.assertLogs("ratatosk.watcher", level="ERROR") as logs:
            self.assertEqual(watcher.poll_once(), 1)
        self.assertIn("relay_publish_failed lane=reviews relay=2/2", "\n".join(logs.output))
        self.assertNotIn(str(self.base), "\n".join(logs.output))
        first = operator_relay.read_bytes()
        self.assertEqual(json.loads(first)["sequence"], 1)
        self.assertEqual(self.read_state()["lanes"]["reviews"]["pending_record"]["sequence"], 1)

        # Unchanged Linear state: recovery retries the same record, no new sequence.
        with self.assertLogs("ratatosk.watcher", level="ERROR"):
            self.assertEqual(watcher.poll_once(), 1)
        self.assertEqual(operator_relay.read_bytes(), first)

        # The relay directory appears: the owed record lands and the debt clears.
        second_relay.parent.mkdir()
        self.assertEqual(watcher.poll_once(), 0)
        self.assertEqual(second_relay.read_bytes(), first)
        self.assertIsNone(self.read_state()["lanes"]["reviews"]["pending_record"])

        self.assertEqual(watcher.poll_once(), 0)
        self.assertEqual(json.loads(second_relay.read_bytes())["sequence"], 2)
        self.assertEqual(operator_relay.read_bytes(), second_relay.read_bytes())

    def test_newer_transition_supersedes_a_record_owed_to_a_failed_relay(self) -> None:
        config, lane = self.shared_lane()
        operator_relay, second_relay = lane.relay_paths
        operator_relay.parent.mkdir()
        client = FakeClient(fixture("linear_active.json"), fixture("linear_empty.json"))
        watcher = Watcher(config, client=client, now=self.clock)
        with self.assertLogs("ratatosk.watcher", level="ERROR"):
            watcher.poll_once()
            # The route clears while second's relay is still broken.
            self.assertEqual(watcher.poll_once(), 1)
        cleared = json.loads(operator_relay.read_text(encoding="ascii"))
        self.assertEqual(cleared["sequence"], 2)
        self.assertFalse(cleared["issues"][0]["pending"])
        self.assertEqual(self.read_state()["lanes"]["reviews"]["pending_record"]["sequence"], 2)

        second_relay.parent.mkdir()
        restarted = Watcher(config, client=FakeClient(fixture("linear_empty.json")), now=self.clock)
        self.assertEqual(restarted.poll_once(), 0)
        self.assertEqual(second_relay.read_bytes(), operator_relay.read_bytes())

    def test_all_relays_unwritable_keeps_the_record_pending(self) -> None:
        config, lane = self.shared_lane()
        client = FakeClient(fixture("linear_active.json"), fixture("linear_active.json"))
        watcher = Watcher(config, client=client, now=self.clock)
        with self.assertLogs("ratatosk.watcher", level="ERROR") as logs:
            self.assertEqual(watcher.poll_once(), 1)
        self.assertIn("poll_failed lane=reviews class=RelayPublishError", "\n".join(logs.output))
        self.assertEqual(self.read_state()["lanes"]["reviews"]["pending_record"]["sequence"], 1)
        for path in lane.relay_paths:
            path.parent.mkdir()
        self.assertEqual(watcher.poll_once(), 0)
        for path in lane.relay_paths:
            self.assertEqual(json.loads(path.read_text(encoding="ascii"))["sequence"], 1)

    def test_new_duplicate_restart_removal_and_closure_keeps_route(self) -> None:
        client = FakeClient(fixture("linear_active.json"), fixture("linear_active.json"))
        watcher = Watcher(self.config, client=client, now=self.clock)
        self.assertEqual(watcher.poll_lane(self.lane), 1)
        first_bytes = self.lane.relay_paths[0].read_bytes()
        first = self.read_relay()
        self.assertEqual(first["sequence"], 1)
        self.assertTrue(first["issues"][0]["new"])
        self.assertTrue(first["issues"][0]["pending"])
        self.assertNotIn("nudge", first["issues"][0])
        self.assertNotIn("ask_date", first["issues"][0])
        self.assertEqual(stat.S_IMODE(self.lane.relay_paths[0].stat().st_mode), 0o640)
        self.assertEqual(stat.S_IMODE(self.config.state_path.stat().st_mode), 0o600)
        self.assertEqual(list(self.base.glob(".*.tmp")), [])

        self.assertEqual(watcher.poll_lane(self.lane), 0)
        self.assertEqual(self.lane.relay_paths[0].read_bytes(), first_bytes)

        restarted = Watcher(
            self.config,
            client=FakeClient(fixture("linear_active.json"), fixture("linear_empty.json")),
            now=self.clock,
        )
        self.assertEqual(restarted.poll_lane(self.lane), 0)
        self.assertEqual(restarted.poll_lane(self.lane), 1)
        cleared = self.read_relay()
        self.assertEqual(cleared["sequence"], 2)
        self.assertFalse(cleared["issues"][0]["pending"])
        self.assertEqual(self.read_state()["lanes"]["reviews"]["issues"], {})

        # Completion keeps the existing route without a duplicate event.
        final = Watcher(
            self.config,
            client=FakeClient(fixture("linear_active.json"), fixture("linear_closed.json")),
            now=self.clock,
        )
        self.assertEqual(final.poll_lane(self.lane), 1)
        self.assertEqual(final.poll_lane(self.lane), 0)
        self.assertTrue(self.read_relay()["issues"][0]["pending"])
        self.assertEqual(set(self.read_state()["lanes"]["reviews"]["issues"]), {"ENG-18"})

        # A closed route survives restart and clears only on label removal.
        restarted_closed = Watcher(
            self.config,
            client=FakeClient(fixture("linear_closed.json"), fixture("linear_empty.json")),
            now=self.clock,
        )
        self.assertEqual(restarted_closed.poll_lane(self.lane), 0)
        self.assertEqual(restarted_closed.poll_lane(self.lane), 1)
        self.assertFalse(self.read_relay()["issues"][0]["pending"])

    def test_route_added_after_issue_closure_is_pending(self) -> None:
        for state in ("completed", "canceled"):
            with self.subTest(state=state):
                # Use a fresh state file, as when a label is added after closure.
                self.config.state_path.unlink(missing_ok=True)
                self.lane.relay_paths[0].unlink(missing_ok=True)
                payload = fixture("linear_closed.json")
                payload["data"]["issues"]["nodes"][0]["state"]["type"] = state
                watcher = Watcher(self.config, client=FakeClient(payload), now=self.clock)
                self.assertEqual(watcher.poll_lane(self.lane), 1)
                self.assertTrue(self.read_relay()["issues"][0]["pending"])
                self.assertTrue(self.read_relay()["issues"][0]["new"])

    def test_unchanged_route_never_generates_a_daily_nudge(self) -> None:
        watcher = Watcher(
            self.config,
            client=FakeClient(fixture("linear_overdue.json"), fixture("linear_overdue.json")),
            now=self.clock,
        )
        self.assertEqual(watcher.poll_lane(self.lane), 1)
        first = self.read_relay()
        self.assertTrue(first["issues"][0]["new"])
        self.assertNotIn("nudge", first["issues"][0])
        self.assertEqual(watcher.poll_lane(self.lane), 0)

        restarted = Watcher(
            self.config,
            client=FakeClient(fixture("linear_overdue.json"), fixture("linear_overdue.json")),
            now=self.clock,
        )
        self.assertEqual(restarted.poll_lane(self.lane), 0)
        self.clock.value = datetime(2026, 8, 20, 0, 1, tzinfo=timezone.utc)
        self.assertEqual(restarted.poll_lane(self.lane), 0)
        self.assertEqual(self.read_relay()["sequence"], 1)

    def test_every_transition_relay_contains_the_full_pending_snapshot(self) -> None:
        watcher = Watcher(
            self.config,
            client=FakeClient(self.two_active_issues(), fixture("linear_active.json")),
            now=self.clock,
        )
        self.assertEqual(watcher.poll_lane(self.lane), 2)
        self.assertEqual(
            [issue["identifier"] for issue in self.read_relay()["issues"]],
            ["ENG-18", "OPS-2"],
        )

        self.assertEqual(watcher.poll_lane(self.lane), 1)
        reduced = self.read_relay()
        self.assertEqual(reduced["sequence"], 2)
        self.assertEqual(
            [issue["identifier"] for issue in reduced["issues"]],
            ["ENG-18"],
        )
        self.assertTrue(reduced["issues"][0]["pending"])

    def test_legacy_state_forces_one_full_snapshot_then_migrates(self) -> None:
        watcher = Watcher(
            self.config,
            client=FakeClient(self.two_active_issues()),
            now=self.clock,
        )
        self.assertEqual(watcher.poll_lane(self.lane), 2)

        legacy = self.read_state()
        legacy["schema_version"] = 1
        lane_state = legacy["lanes"]["reviews"]
        del lane_state["snapshot_initialized"]
        lane_state["issues"] = {
            identifier: {
                "ask_date": "2026-08-21",
                "last_nudge_date": None,
                "validation_flags": [],
            }
            for identifier in lane_state["issues"]
        }
        self.config.state_path.write_text(json.dumps(legacy), encoding="ascii")
        self.config.state_path.chmod(0o600)

        migrated = Watcher(
            self.config,
            client=FakeClient(self.two_active_issues(), self.two_active_issues()),
            now=self.clock,
        )
        self.assertEqual(migrated.poll_lane(self.lane), 2)
        snapshot = self.read_relay()
        self.assertEqual(snapshot["sequence"], 2)
        self.assertEqual(
            [issue["identifier"] for issue in snapshot["issues"]],
            ["ENG-18", "OPS-2"],
        )
        self.assertEqual(self.read_state()["schema_version"], 3)
        self.assertTrue(
            self.read_state()["lanes"]["reviews"]["snapshot_initialized"]
        )
        self.assertEqual(migrated.poll_lane(self.lane), 0)

    def test_legacy_state_that_owes_a_relay_1_record_starts_and_snapshots(self) -> None:
        # State schemas 1 and 2 predate relay schema 2, so a record they still owe is
        # relay schema 1. The watcher must start, drop it and publish a full snapshot.
        watcher = Watcher(
            self.config,
            client=FakeClient(self.two_active_issues()),
            now=self.clock,
        )
        self.assertEqual(watcher.poll_lane(self.lane), 2)

        legacy = self.read_state()
        legacy["schema_version"] = 2
        lane_state = legacy["lanes"]["reviews"]
        self.assertTrue(lane_state["snapshot_initialized"])
        lane_state["issues"] = {
            identifier: {
                "ask_date": "2026-08-21",
                "last_nudge_date": None,
                "validation_flags": [],
            }
            for identifier in lane_state["issues"]
        }
        lane_state["pending_record"] = {
            "schema_version": 1,
            "lane": "reviews",
            "sequence": lane_state["sequence"],
            "generated_at": "2026-08-21T09:00:00Z",
            "issue_count": 1,
            "issues": [{"identifier": "ENG-18", "deadline": "2026-08-22"}],
        }
        self.config.state_path.write_text(json.dumps(legacy), encoding="ascii")
        self.config.state_path.chmod(0o600)

        migrated = Watcher(
            self.config,
            client=FakeClient(self.two_active_issues(), self.two_active_issues()),
            now=self.clock,
        )
        self.assertIsNone(migrated.state["lanes"]["reviews"]["pending_record"])
        self.assertEqual(migrated.poll_lane(self.lane), 2)
        snapshot = self.read_relay()
        self.assertEqual(snapshot["schema_version"], 2)
        self.assertEqual(snapshot["sequence"], 2)
        self.assertEqual(
            [issue["identifier"] for issue in snapshot["issues"]],
            ["ENG-18", "OPS-2"],
        )
        state = self.read_state()
        self.assertEqual(state["schema_version"], 3)
        self.assertIsNone(state["lanes"]["reviews"]["pending_record"])
        self.assertEqual(migrated.poll_lane(self.lane), 0)

        legacy["lanes"]["reviews"]["pending_record"] = "not a record"
        self.config.state_path.write_text(json.dumps(legacy), encoding="ascii")
        self.config.state_path.chmod(0o600)
        with self.assertRaisesRegex(DataError, "legacy pending relay is invalid"):
            Watcher(self.config, client=FakeClient(), now=self.clock)

    def test_missing_ephemeral_relay_forces_a_full_snapshot(self) -> None:
        watcher = Watcher(
            self.config,
            client=FakeClient(self.two_active_issues()),
            now=self.clock,
        )
        self.assertEqual(watcher.poll_lane(self.lane), 2)
        self.lane.relay_paths[0].unlink()

        restarted = Watcher(
            self.config,
            client=FakeClient(self.two_active_issues()),
            now=self.clock,
        )
        self.assertEqual(restarted.poll_lane(self.lane), 2)
        restored = self.read_relay()
        self.assertEqual(restored["sequence"], 2)
        self.assertEqual(
            [issue["identifier"] for issue in restored["issues"]],
            ["ENG-18", "OPS-2"],
        )

    def test_comment_prose_never_reaches_the_relay(self) -> None:
        watcher = Watcher(
            self.config,
            client=FakeClient(fixture("linear_malformed_ask.json")),
            now=self.clock,
        )
        self.assertEqual(watcher.poll_lane(self.lane), 1)
        relay_bytes = self.lane.relay_paths[0].read_bytes()
        relay = self.read_relay()
        self.assertNotIn("ask_date", relay["issues"][0])
        self.assertNotIn("nudge", relay["issues"][0])
        self.assertEqual(relay["issues"][0]["validation_flags"], [])
        self.assertNotIn(b"Needs:", relay_bytes)
        self.assertNotIn(b"tmux", relay_bytes)
        self.assertNotIn(b"$(id)", relay_bytes)

    def test_comment_changes_do_not_change_route_state(self) -> None:
        payload = fixture("linear_active.json")
        payload["data"]["issues"]["nodes"][0]["comments"]["nodes"].append({
            "body": "Needs: reviews @ host-a replies by 2026-08-21.",
            "createdAt": "2026-08-19T13:00:00Z"
        })
        watcher = Watcher(
            self.config,
            client=FakeClient(fixture("linear_active.json"), payload),
            now=self.clock,
        )
        self.assertEqual(watcher.poll_lane(self.lane), 1)
        self.assertEqual(watcher.poll_lane(self.lane), 0)

    def test_interrupted_publication_reuses_sequence(self) -> None:
        watcher = Watcher(
            self.config,
            client=FakeClient(fixture("linear_active.json")),
            now=self.clock,
        )
        original_publish = watcher._publish

        def fail_publish(lane, record):  # type: ignore[no-untyped-def]
            raise OSError("simulated publication failure")

        watcher._publish = fail_publish  # type: ignore[method-assign]
        with self.assertRaises(OSError):
            watcher.poll_lane(self.lane)
        pending = self.read_state()["lanes"]["reviews"]["pending_record"]
        self.assertEqual(pending["sequence"], 1)

        watcher._publish = original_publish  # type: ignore[method-assign]
        watcher.client = FakeClient(fixture("linear_active.json"))
        self.assertEqual(watcher.poll_lane(self.lane), 0)
        self.assertEqual(self.read_relay()["sequence"], 1)

    def test_relay_publication_skips_parent_directory_fsync(self) -> None:
        watcher = Watcher(self.config, client=FakeClient(), now=self.clock)
        record = make_relay_record(
            self.lane.id,
            1,
            self.clock(),
            [
                IssueEvent(
                    identifier="ENG-18",
                    new=True,
                    pending=True,
                )
            ],
        )

        with mock.patch("ratatosk.watcher.atomic_write") as atomic_write:
            watcher._publish(self.lane, record)

        atomic_write.assert_called_once()
        self.assertEqual(atomic_write.call_args.args[0], self.lane.relay_paths[0])
        self.assertEqual(atomic_write.call_args.kwargs["mode"], 0o640)
        self.assertEqual(
            atomic_write.call_args.kwargs["max_bytes"],
            self.config.relay_max_bytes,
        )
        self.assertIs(atomic_write.call_args.kwargs["fsync_parent"], False)

    def test_proxy_outage_is_retried_by_the_same_watcher_process(self) -> None:
        client = FakeClient(
            LinearError("simulated proxy crash"),
            fixture("linear_empty.json"),
        )
        watcher = Watcher(self.config, client=client, now=self.clock)
        self.assertEqual(watcher.poll_once(), 1)
        self.assertEqual(watcher.poll_once(), 0)
        self.assertEqual(len(client.calls), 2)

    def test_one_snapshot_request_distributes_multiple_lanes(self) -> None:
        second_lane = replace(
            self.lane,
            id="builds",
            relay_paths=(self.base / "builds-relay.json",),
        )
        config = replace(self.config, lanes=(self.lane, second_lane))
        payload = fixture("linear_active.json")
        payload["data"]["issues"]["nodes"][0]["labels"]["nodes"].append(
            {"name": "awaiting:builds@host-a"}
        )
        client = FakeClient(payload)

        watcher = Watcher(config, client=client, now=self.clock)

        self.assertEqual(watcher.poll_once(), 0)
        self.assertEqual(len(client.calls), 1)
        self.assertEqual(
            client.calls[0],
            (("reviews", "builds"), "awaiting:", 50, False),
        )
        for lane in config.lanes:
            relay = json.loads(lane.relay_paths[0].read_text(encoding="ascii"))
            self.assertEqual(relay["lane"], lane.id)
            self.assertEqual(relay["issues"][0]["identifier"], "ENG-18")

    def test_invalid_combined_snapshot_changes_no_lane_state(self) -> None:
        second_lane = replace(
            self.lane,
            id="builds",
            relay_paths=(self.base / "builds-relay.json",),
        )
        config = replace(self.config, lanes=(self.lane, second_lane))
        payload = fixture("linear_active.json")
        duplicate = json.loads(json.dumps(payload["data"]["issues"]["nodes"][0]))
        payload["data"]["issues"]["nodes"].append(duplicate)
        watcher = Watcher(config, client=FakeClient(payload), now=self.clock)

        self.assertEqual(watcher.poll_once(), 1)
        self.assertFalse(config.state_path.exists())
        self.assertFalse(self.lane.relay_paths[0].exists())
        self.assertFalse(second_lane.relay_paths[0].exists())

    def test_snapshot_over_its_page_logs_a_bounded_reason(self) -> None:
        payload = fixture("linear_active.json")
        payload["data"]["issues"]["pageInfo"]["hasNextPage"] = True
        watcher = Watcher(self.config, client=FakeClient(payload), now=self.clock)

        with self.assertLogs("ratatosk.watcher", level="ERROR") as logs:
            self.assertEqual(watcher.poll_once(), 1)

        self.assertIn(
            "poll_failed scope=snapshot class=LinearError "
            "reason=snapshot_result_is_not_bounded_to_one_page",
            "\n".join(logs.output),
        )
        self.assertFalse(self.lane.relay_paths[0].exists())

    def test_failure_reason_never_carries_foreign_text(self) -> None:
        self.assertEqual(_failure_reason(OSError("/secret/path")), "unspecified")
        self.assertEqual(_failure_reason(LinearError("x" * 200)), "x" * 64)
        self.assertEqual(_failure_reason(LinearError("\x1b[31m; rm -rf")), "31m_rm_rf")

    def test_unconfigured_route_emits_only_bounded_diagnostics(self) -> None:
        config, diagnostics = self.diagnostics_config()
        payload = fixture("linear_active.json")
        payload["data"]["issues"]["nodes"][0]["labels"]["nodes"] = [
            {"name": "awaiting:analytics@host-a"}
        ]
        client = FakeClient(payload)
        watcher = Watcher(config, client=client, now=self.clock)

        with self.assertLogs("ratatosk.watcher", level="WARNING") as logs:
            self.assertEqual(watcher.poll_once(), 0)

        relay_bytes = diagnostics.relay_path.read_bytes()
        relay = json.loads(relay_bytes)
        self.assertEqual(client.calls, [(('reviews',), 'awaiting:', 50, True)])
        self.assertEqual(relay["lane"], "operator-diagnostics")
        self.assertEqual(relay["issues"][0]["identifier"], "ENG-18")
        self.assertEqual(
            relay["issues"][0]["validation_flags"],
            ["route_unconfigured"],
        )
        self.assertNotIn(b"analytics", relay_bytes)
        self.assertNotIn(b"Needs:", relay_bytes)
        self.assertIn("tokens=analytics@host-a ", " ".join(logs.output))

    def test_unrouted_diagnostics_deduplicate_across_days_and_clear(self) -> None:
        config, diagnostics = self.diagnostics_config()
        payload = fixture("linear_active.json")
        payload["data"]["issues"]["nodes"][0]["labels"]["nodes"] = [
            {"name": "awaiting:analytics@host-a"}
        ]
        watcher = Watcher(
            config,
            client=FakeClient(payload, payload),
            now=self.clock,
        )

        self.assertEqual(watcher.poll_lane(diagnostics), 1)
        first = json.loads(diagnostics.relay_path.read_text(encoding="ascii"))
        self.assertTrue(first["issues"][0]["new"])
        self.assertNotIn("nudge", first["issues"][0])
        self.assertEqual(watcher.poll_lane(diagnostics), 0)

        self.clock.value = datetime(2026, 8, 20, 0, 1, tzinfo=timezone.utc)
        restarted = Watcher(
            config,
            client=FakeClient(payload, fixture("linear_empty.json")),
            now=self.clock,
        )
        self.assertEqual(restarted.poll_lane(diagnostics), 0)
        self.assertEqual(restarted.poll_lane(diagnostics), 1)
        cleared = json.loads(diagnostics.relay_path.read_text(encoding="ascii"))
        self.assertFalse(cleared["issues"][0]["pending"])
        state = json.loads(config.state_path.read_text(encoding="ascii"))
        self.assertEqual(state["lanes"][diagnostics.id]["issues"], {})

    def test_invalid_route_label_never_reaches_relay_or_log(self) -> None:
        config, diagnostics = self.diagnostics_config()
        payload = fixture("linear_active.json")
        unsafe = "awaiting:reviews@$(touch /tmp/ratatosk-must-not-exist)"
        payload["data"]["issues"]["nodes"][0]["labels"]["nodes"] = [
            {"name": unsafe}
        ]
        watcher = Watcher(config, client=FakeClient(payload), now=self.clock)

        with self.assertLogs("ratatosk.watcher", level="WARNING") as logs:
            self.assertEqual(watcher.poll_once(), 0)

        relay_bytes = diagnostics.relay_path.read_bytes()
        self.assertNotIn(unsafe.encode("ascii"), relay_bytes)
        self.assertNotIn("$(touch", " ".join(logs.output))
        self.assertIn("invalid_label_issues=1", " ".join(logs.output))

    def test_configuring_the_missing_lane_clears_diagnostics_and_routes_issue(self) -> None:
        config, diagnostics = self.diagnostics_config()
        payload = fixture("linear_active.json")
        payload["data"]["issues"]["nodes"][0]["labels"]["nodes"] = [
            {"name": "awaiting:analytics@host-a"}
        ]
        first = Watcher(config, client=FakeClient(payload), now=self.clock)
        self.assertEqual(first.poll_once(), 0)
        self.assertTrue(
            json.loads(diagnostics.relay_path.read_text(encoding="ascii"))["issues"][0][
                "pending"
            ]
        )

        analytics = replace(
            self.lane,
            id="analytics",
            relay_paths=(self.base / "analytics-relay.json",),
        )
        routed_config = replace(config, lanes=(self.lane, analytics))
        routed = Watcher(routed_config, client=FakeClient(payload), now=self.clock)

        self.assertEqual(routed.poll_once(), 0)
        routed_relay = json.loads(analytics.relay_paths[0].read_text(encoding="ascii"))
        diagnostic_relay = json.loads(diagnostics.relay_path.read_text(encoding="ascii"))
        self.assertEqual(routed_relay["issues"][0]["identifier"], "ENG-18")
        self.assertTrue(routed_relay["issues"][0]["pending"])
        self.assertFalse(diagnostic_relay["issues"][0]["pending"])


class HeartbeatTests(unittest.TestCase):
    """ENG-76: a heartbeat lists the lanes whose relays in its directory are current."""

    setUp = WatcherTests.setUp
    tearDown = WatcherTests.tearDown
    read_relay = WatcherTests.read_relay
    read_state = WatcherTests.read_state
    shared_lane = WatcherTests.shared_lane
    two_active_issues = WatcherTests.two_active_issues

    def heartbeat(self, directory: Path) -> dict[str, object]:
        path = directory / HEARTBEAT_NAME
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o640)
        return json.loads(path.read_text(encoding="ascii"))

    def test_each_successful_poll_writes_the_fixed_heartbeat_even_without_a_relay(self) -> None:
        # The lane holds nothing, so no relay is ever written; only the heartbeat proves the poll.
        client = FakeClient(fixture("linear_empty.json"), fixture("linear_empty.json"))
        watcher = Watcher(self.config, client=client, now=self.clock)
        self.assertEqual(watcher.poll_once(), 0)
        self.assertFalse(self.lane.relay_paths[0].exists())
        self.assertEqual(
            self.heartbeat(self.base),
            {"lanes": ["reviews"], "polled_at": "2026-08-19T14:00:00Z", "schema_version": 1},
        )
        # The file the watcher wrote passes the reader's own check, for its own lanes only.
        judge = lambda lane_id: check_heartbeat(  # noqa: E731
            self.base,
            lane_id=lane_id,
            expected_uid=os.geteuid(),
            expected_gid=os.getegid(),
            expected_mode=0o640,
            max_age_seconds=360,
            now=self.clock(),
        ).state
        self.assertEqual((judge("reviews"), judge("not-polled")), ("fresh", "unlisted"))
        self.clock.value = datetime(2026, 8, 19, 14, 2, tzinfo=timezone.utc)
        self.assertEqual(watcher.poll_once(), 0)
        self.assertEqual(self.heartbeat(self.base)["polled_at"], "2026-08-19T14:02:00Z")
        self.assertFalse(self.lane.relay_paths[0].exists())

    def test_heartbeat_follows_relay_publication_and_uses_relay_write_discipline(self) -> None:
        watcher = Watcher(self.config, client=FakeClient(fixture("linear_active.json")), now=self.clock)
        with mock.patch.object(watcher_module, "atomic_write", wraps=watcher_module.atomic_write) as write:
            self.assertEqual(watcher.poll_once(), 0)
        targets = [call.args[0] for call in write.call_args_list]
        self.assertEqual(targets[-1], self.base / HEARTBEAT_NAME)
        self.assertLess(targets.index(self.lane.relay_paths[0]), len(targets) - 1)
        kwargs = write.call_args_list[-1].kwargs
        self.assertEqual(kwargs["mode"], 0o640)
        self.assertEqual(kwargs["max_bytes"], 2048)
        self.assertIs(kwargs["fsync_parent"], False)

    def test_failed_snapshot_writes_no_heartbeat(self) -> None:
        watcher = Watcher(self.config, client=FakeClient(LinearError("proxy down")), now=self.clock)
        with self.assertLogs("ratatosk.watcher", level="ERROR"):
            self.assertEqual(watcher.poll_once(), 1)
        self.assertFalse((self.base / HEARTBEAT_NAME).exists())

    def test_a_failed_lane_is_left_out_and_a_broken_directory_gets_no_heartbeat(self) -> None:
        good = self.base / "good"
        bad = self.base / "bad"
        good.mkdir()
        lanes = (
            replace(self.lane, relay_paths=(good / "reviews.json",)),
            replace(self.lane, id="builds", relay_paths=(bad / "builds.json",)),
        )
        config = replace(self.config, lanes=lanes)
        payload = self.two_active_issues()
        payload["data"]["issues"]["nodes"][1]["labels"]["nodes"] = [{"name": "awaiting:builds@host-a"}]
        watcher = Watcher(config, client=FakeClient(payload, payload), now=self.clock)
        with self.assertLogs("ratatosk.watcher", level="WARNING") as logs:
            # The missing directory fails the relay and the heartbeat; that is one failure.
            self.assertEqual(watcher.poll_once(), 1)
        output = "\n".join(logs.output)
        self.assertIn("poll_failed lane=builds", output)
        self.assertIn("heartbeat_partial directory=1/2 omitted_lanes=1", output)  # sorted: bad before good
        self.assertNotIn("heartbeat_failed", output)
        self.assertNotIn(str(self.base), output)
        self.assertEqual(self.heartbeat(good)["lanes"], ["reviews"])
        # The directory appears; the owed record lands and the heartbeat follows it.
        bad.mkdir()
        self.assertEqual(watcher.poll_once(), 0)
        self.assertTrue((bad / "builds.json").exists())
        self.assertEqual(self.heartbeat(bad)["lanes"], ["builds"])

    def test_a_failed_lane_is_left_out_while_its_neighbours_stay_vouched(self) -> None:
        # Two lanes share one relay directory. One cannot publish; the other must not look silent.
        blocked = self.base / "builds.json"
        blocked.mkdir()  # a directory in the relay's place makes the atomic rename fail
        lanes = (
            self.lane,
            replace(self.lane, id="builds", relay_paths=(blocked,)),
        )
        config = replace(self.config, lanes=lanes)
        payload = self.two_active_issues()
        payload["data"]["issues"]["nodes"][1]["labels"]["nodes"] = [{"name": "awaiting:builds@host-a"}]
        watcher = Watcher(config, client=FakeClient(payload, payload), now=self.clock)
        with self.assertLogs("ratatosk.watcher", level="WARNING") as logs:
            self.assertEqual(watcher.poll_once(), 1)
        output = "\n".join(logs.output)
        self.assertIn("poll_failed lane=builds", output)
        self.assertIn("heartbeat_partial directory=1/1 omitted_lanes=1", output)
        self.assertEqual(self.heartbeat(self.base)["lanes"], ["reviews"])
        blocked.rmdir()
        self.assertEqual(watcher.poll_once(), 0)
        self.assertEqual(self.heartbeat(self.base)["lanes"], ["builds", "reviews"])

    def test_a_shared_lane_stays_vouched_where_its_relay_landed(self) -> None:
        # One profile's relay directory is missing. The other profile's relay is current,
        # so its heartbeat still lists the lane and its markers do not turn stale.
        config, lane = self.shared_lane()
        operator_relay, second_relay = lane.relay_paths
        operator_relay.parent.mkdir()
        client = FakeClient(*(fixture("linear_active.json") for _ in range(3)))
        watcher = Watcher(config, client=client, now=self.clock)
        for _ in range(2):  # the first publication, then the recovery retry
            with self.assertLogs("ratatosk.watcher", level="WARNING") as logs:
                self.assertEqual(watcher.poll_once(), 1)
            self.assertEqual(sum("heartbeat_partial" in line for line in logs.output), 1)
            self.assertNotIn("heartbeat_failed", "\n".join(logs.output))
            self.assertTrue(operator_relay.exists())
            self.assertEqual(self.heartbeat(operator_relay.parent)["lanes"], ["reviews"])
        second_relay.parent.mkdir()
        self.assertEqual(watcher.poll_once(), 0)
        for path in lane.relay_paths:
            self.assertEqual(self.heartbeat(path.parent)["lanes"], ["reviews"])

    def test_diagnostics_directory_gets_a_heartbeat(self) -> None:
        diagnostics = DiagnosticsConfig(
            id="operator-diagnostics",
            relay_path=self.base / "ops" / "operator-diagnostics.json",
            issue_limit=50,
        )
        diagnostics.relay_path.parent.mkdir()
        config = replace(self.config, diagnostics=diagnostics)
        watcher = Watcher(config, client=FakeClient(fixture("linear_empty.json")), now=self.clock)
        self.assertEqual(watcher.poll_once(), 0)
        self.assertEqual(self.heartbeat(self.base)["lanes"], ["reviews"])
        self.assertEqual(self.heartbeat(self.base / "ops")["lanes"], ["operator-diagnostics"])

    def test_heartbeat_failure_counts_and_never_blocks_relay_publication(self) -> None:
        real = watcher_module.atomic_write

        def failing(path, *args, **kwargs):  # type: ignore[no-untyped-def]
            if path.name == HEARTBEAT_NAME:
                raise OSError(28, "No space left on device")
            return real(path, *args, **kwargs)

        watcher = Watcher(self.config, client=FakeClient(fixture("linear_active.json")), now=self.clock)
        with mock.patch.object(watcher_module, "atomic_write", side_effect=failing):
            with self.assertLogs("ratatosk.watcher", level="ERROR") as logs:
                self.assertEqual(watcher.poll_once(), 1)
        self.assertEqual(logs.output, ["ERROR:ratatosk.watcher:heartbeat_failed directory=1/1 class=OSError"])
        self.assertEqual(self.read_relay()["sequence"], 1)
        self.assertIsNone(self.read_state()["lanes"]["reviews"]["pending_record"])

    def test_naive_clock_fails_the_heartbeat_with_one_token(self) -> None:
        watcher = Watcher(self.config, client=FakeClient(fixture("linear_empty.json")),
                          now=lambda: datetime(2026, 8, 19, 14, 0))
        with self.assertLogs("ratatosk.watcher", level="ERROR") as logs:
            # The lane fails on the same clock, so the poll counts two failures.
            self.assertEqual(watcher.poll_once(), 2)
        self.assertEqual(logs.output[-1], "ERROR:ratatosk.watcher:heartbeat_failed directory=all class=ValueError")
        self.assertFalse((self.base / HEARTBEAT_NAME).exists())

    def test_relay_path_may_not_take_the_heartbeat_name(self) -> None:
        lane = replace(self.lane, relay_paths=(self.base / HEARTBEAT_NAME,))
        with self.assertRaises(ConfigError):
            Watcher(replace(self.config, lanes=(lane,)), client=FakeClient(), now=self.clock)


if __name__ == "__main__":
    unittest.main()
