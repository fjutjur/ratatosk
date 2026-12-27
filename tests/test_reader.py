from __future__ import annotations

import grp
import json
import os
import pwd
import shutil
import subprocess
import tempfile
import unittest
from dataclasses import replace
from unittest import mock
from datetime import datetime, timedelta, timezone
from pathlib import Path

from ratatosk.common import DataError, atomic_write, canonical_json_bytes
from ratatosk.config import LogDelivery, ReaderConfig, ReaderLaneConfig, TmuxDelivery
from ratatosk.heartbeat import make_heartbeat
from ratatosk.reader import (
    DeliveryError,
    SessionAbsent,
    deliver_tmux_status,
    main as reader_main,
    process_all,
    process_lane,
    reconcile_without_relay,
)
from ratatosk.relay import (
    IssueEvent,
    make_relay_record,
    render_pending_status,
    validate_relay,
)


def valid_record(lane: str = "reviews", sequence: int = 1) -> dict[str, object]:
    return make_relay_record(
        lane,
        sequence,
        datetime(2026, 8, 19, 14, 0, tzinfo=timezone.utc),
        [IssueEvent("ENG-18", True, True)],
    )


class ReaderTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.base = Path(self.temporary.name)
        self.relay_path = self.base / "relay.json"
        self.receipt_path = self.base / "receipt.json"
        self.owner = pwd.getpwuid(os.geteuid()).pw_name
        self.group = grp.getgrgid(os.getegid()).gr_name
        self.delivery = TmuxDelivery(
            Path("/usr/bin/tmux"),
            "reviews",
            "ratatosk-test",
            None,
            5,
        )
        self.lane = ReaderLaneConfig(
            id="reviews",
            relay_path=self.relay_path,
            expected_owner=self.owner,
            expected_group=self.group,
            expected_mode=0o640,
            receipt_path=self.receipt_path,
            delivery=self.delivery,
        )
        self.config = ReaderConfig(16384, 1024, {"reviews": self.lane})

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def write_relay(self, record: object, mode: int = 0o640) -> None:
        atomic_write(
            self.relay_path,
            canonical_json_bytes(record),
            mode=mode,
            max_bytes=self.config.relay_max_bytes,
        )

    def test_valid_record_sets_only_exact_tmux_status_and_reconciles(self) -> None:
        self.write_relay(valid_record())
        calls: list[tuple[list[str], dict[str, object]]] = []

        def runner(args, **kwargs):  # type: ignore[no-untyped-def]
            calls.append((args, kwargs))
            return subprocess.CompletedProcess(args, 0)

        self.assertTrue(process_lane(self.config, self.lane, tmux_runner=runner))
        self.assertFalse(process_lane(self.config, self.lane, tmux_runner=runner))
        self.assertEqual(len(calls), 2)
        args, kwargs = calls[0]
        self.assertEqual(args[:3], ["/usr/bin/tmux", "-L", "ratatosk-test"])
        commands: list[list[str]] = [[]]
        for arg in args[3:]:
            if arg == ";":
                commands.append([])
            else:
                commands[-1].append(arg)
        # Every command in the sequence is the same exact, session-scoped set-option.
        for command in commands:
            self.assertEqual(command[:3], ["set-option", "-t", "=reviews:"])
            self.assertEqual(len(command), 5)
        written = {command[3]: command[4] for command in commands}
        self.assertEqual(len(written), len(commands))
        self.assertEqual(commands[-1][3:], ["@ratatosk_pending", "└──» pending: ENG-18 ─┐"])
        expected = {
            "@ratatosk_state": "pending",
            "@ratatosk_count": "1",
            "@ratatosk_id_1": "ENG-18",
            **{f"@ratatosk_id_{index}": "" for index in range(2, 25)},
            "@ratatosk_pending": "└──» pending: ENG-18 ─┐",
        }
        self.assertEqual(written, expected)
        self.assertEqual(calls[1][0], args)
        self.assertNotIn("TMUX", kwargs["env"])
        self.assertNotIn("TMUX_PANE", kwargs["env"])
        self.assertNotIn("shell", kwargs)
        receipt = json.loads(self.receipt_path.read_text(encoding="ascii"))
        self.assertEqual(receipt["schema_version"], 2)
        self.assertEqual(receipt["last_delivered_sequence"], 1)
        self.assertIsNone(receipt["in_progress_sequence"])
        self.assertEqual(receipt["ambiguous_sequences"], [])

    def test_relay_schema_1_is_rejected_and_nothing_is_delivered(self) -> None:
        record = {
            "schema_version": 1,
            "lane": "reviews",
            "sequence": 1,
            "generated_at": "2026-08-19T14:00:00Z",
            "issue_count": 1,
            "issues": [
                {
                    "identifier": "ENG-18",
                    "ask_date": "2026-08-20",
                    "new": True,
                    "pending": True,
                    "nudge": False,
                    "validation_flags": [],
                }
            ],
        }
        with self.assertRaisesRegex(DataError, "relay schema version is unsupported"):
            validate_relay(record, allowed_lane="reviews")
        for version in (True, 3, "2", None):
            with self.subTest(schema_version=version):
                with self.assertRaisesRegex(DataError, "relay schema version is unsupported"):
                    validate_relay(
                        {**valid_record(), "schema_version": version}, allowed_lane="reviews"
                    )
        # A flag from the deadline era is no longer a known flag.
        stale_flag = valid_record()
        stale_flag["issues"][0]["validation_flags"] = ["needs_missing"]  # type: ignore[index]
        with self.assertRaisesRegex(DataError, "validation flags are invalid"):
            validate_relay(stale_flag, allowed_lane="reviews")

        self.write_relay(record)
        runner = mock.Mock()
        with self.assertRaises(DataError):
            process_lane(self.config, self.lane, tmux_runner=runner)
        runner.assert_not_called()
        self.assertFalse(self.lane.receipt_path.exists())

    def test_one_reader_reconciles_multiple_sessions_and_contains_lane_failure(self) -> None:
        self.write_relay(valid_record())
        broken_relay = self.base / "broken-relay.json"
        atomic_write(
            broken_relay,
            b"{}\n",
            mode=0o640,
            max_bytes=self.config.relay_max_bytes,
        )
        broken = ReaderLaneConfig(
            id="broken",
            relay_path=broken_relay,
            expected_owner=self.owner,
            expected_group=self.group,
            expected_mode=0o640,
            receipt_path=self.base / "broken-receipt.json",
            delivery=TmuxDelivery(
                Path("/usr/bin/tmux"),
                "builds",
                "ratatosk-test",
                None,
                5,
            ),
        )
        waiting = ReaderLaneConfig(
            id="waiting",
            relay_path=self.base / "not-yet-published.json",
            expected_owner=self.owner,
            expected_group=self.group,
            expected_mode=0o640,
            receipt_path=self.base / "waiting-receipt.json",
            delivery=TmuxDelivery(
                Path("/usr/bin/tmux"),
                "billing",
                "ratatosk-test",
                None,
                5,
            ),
        )
        config = ReaderConfig(
            16384,
            1024,
            {"reviews": self.lane, "broken": broken, "waiting": waiting},
        )
        calls: list[list[str]] = []

        def runner(args, **_kwargs):  # type: ignore[no-untyped-def]
            calls.append(args)
            return subprocess.CompletedProcess(args, 0)

        delivered, failures = process_all(config, tmux_runner=runner)
        self.assertEqual((delivered, failures), (1, 1))
        self.assertEqual(len(calls), 1)
        self.assertEqual(
            calls[0][-3:],
            ["=reviews:", "@ratatosk_pending", "└──» pending: ENG-18 ─┐"],
        )

    def test_absent_session_or_server_waits_without_receipt_change(self) -> None:
        self.write_relay(valid_record())
        for stderr, reason in (
            (b"no such session: =reviews:\n", "no_session"),
            (b"no server running on /tmp/tmux-1000/default\n", "no_server"),
            (
                b"error connecting to /tmp/tmux-1000/default (No such file or directory)\n",
                "no_server",
            ),
            (
                b"couldn't create directory /tmp/tmux-1000 (Read-only file system)\n",
                "no_server",
            ),
        ):
            with self.subTest(reason=reason, stderr=stderr):

                def runner(args, output=stderr, **kwargs):  # type: ignore[no-untyped-def]
                    self.assertIs(kwargs["stderr"], subprocess.PIPE)
                    return subprocess.CompletedProcess(args, 1, stderr=output)

                with self.assertRaises(SessionAbsent) as caught:
                    process_lane(self.config, self.lane, tmux_runner=runner)
                self.assertEqual(caught.exception.reason, reason)
                self.assertFalse(self.receipt_path.exists())

    def test_other_tmux_failures_remain_delivery_errors(self) -> None:
        self.write_relay(valid_record())
        for stderr in (
            None,
            b"",
            b"no such session: =builds:\n",
            b"invalid option: @ratatosk_pending\n",
            b"protocol version mismatch (client 8, server 7)\n",
            b"error connecting to /tmp/tmux-1000/default (Permission denied)\n",
            b"couldn't create directory /tmp/tmux-1000 (Permission denied)\n",
            b"couldn't read directory /tmp/tmux-1000 (Permission denied)\n",
            b"directory /tmp/tmux-1000 has unsafe permissions\n",
            b"no such session: =reviews:\nno such session: =reviews:\n",
        ):
            with self.subTest(stderr=stderr):

                def runner(args, output=stderr, **_kwargs):  # type: ignore[no-untyped-def]
                    return subprocess.CompletedProcess(args, 1, stderr=output)

                with self.assertRaises(DeliveryError):
                    process_lane(self.config, self.lane, tmux_runner=runner)

        def timeout(args, **_kwargs):  # type: ignore[no-untyped-def]
            raise subprocess.TimeoutExpired(args, 5)

        with self.assertRaises(DeliveryError):
            process_lane(self.config, self.lane, tmux_runner=timeout)
        self.assertFalse(self.receipt_path.exists())

    def test_waiting_session_does_not_fail_profile_and_delivers_later(self) -> None:
        self.write_relay(valid_record())
        session_exists = False

        def runner(args, **_kwargs):  # type: ignore[no-untyped-def]
            if session_exists:
                return subprocess.CompletedProcess(args, 0)
            return subprocess.CompletedProcess(args, 1, stderr=b"no such session: =reviews:\n")

        with self.assertLogs("ratatosk.reader", "INFO") as logs:
            self.assertEqual(process_all(self.config, tmux_runner=runner), (0, 0))
        self.assertEqual(
            logs.output,
            ["INFO:ratatosk.reader:reader_waiting lane=reviews reason=no_session"],
        )
        self.assertFalse(self.receipt_path.exists())

        session_exists = True
        self.assertEqual(process_all(self.config, tmux_runner=runner), (1, 0))
        receipt = json.loads(self.receipt_path.read_text(encoding="ascii"))
        self.assertEqual(receipt["last_delivered_sequence"], 1)

    def test_single_lane_run_exits_zero_only_while_waiting(self) -> None:
        argv = ["--config", "unused.json", "--lane", "reviews"]
        with mock.patch("ratatosk.reader.load_reader_config", return_value=self.config):
            for error, status in ((SessionAbsent("no_server"), 0), (DeliveryError("fault"), 1)):
                with self.subTest(error=type(error).__name__):
                    with mock.patch("ratatosk.reader.process_lane", side_effect=error):
                        with self.assertLogs("ratatosk.reader", "INFO"):
                            self.assertEqual(reader_main(argv), status)

    def test_crash_before_tmux_status_retries_idempotently(self) -> None:
        self.write_relay(valid_record())
        calls: list[str] = []

        def runner(args, **_kwargs):  # type: ignore[no-untyped-def]
            calls.append(args[-1])
            return subprocess.CompletedProcess(args, 0)

        def crash() -> None:
            raise RuntimeError("fault before tmux")

        with self.assertRaises(RuntimeError):
            process_lane(
                self.config,
                self.lane,
                tmux_runner=runner,
                before_delivery=crash,
            )
        self.assertEqual(calls, [])
        self.assertFalse(self.receipt_path.exists())

        self.assertTrue(process_lane(self.config, self.lane, tmux_runner=runner))
        self.assertEqual(calls, ["└──» pending: ENG-18 ─┐"])
        recovered = json.loads(self.receipt_path.read_text(encoding="ascii"))
        self.assertEqual(recovered["last_delivered_sequence"], 1)
        self.assertIsNone(recovered["in_progress_sequence"])
        self.assertEqual(recovered["ambiguous_sequences"], [])
        self.assertFalse(process_lane(self.config, self.lane, tmux_runner=runner))
        self.assertEqual(calls, ["└──» pending: ENG-18 ─┐", "└──» pending: ENG-18 ─┐"])

    def test_allowlisted_socket_directory_is_passed_in_sanitized_environment(self) -> None:
        delivery = TmuxDelivery(
            Path("/usr/bin/tmux"),
            "reviews",
            "ratatosk-test",
            Path("/dev/shm"),
            5,
        )
        calls: list[dict[str, object]] = []

        def runner(args, **kwargs):  # type: ignore[no-untyped-def]
            calls.append(kwargs)
            return subprocess.CompletedProcess(args, 0)

        deliver_tmux_status(
            delivery,
            "└──» pending: ENG-18 ─┐",
            runner=runner,
        )
        self.assertEqual(calls[0]["env"]["TMUX_TMPDIR"], "/dev/shm")
        self.assertEqual(
            set(calls[0]["env"]),
            {"HOME", "LANG", "PATH", "TMUX_TMPDIR"},
        )

    def test_crash_after_tmux_status_replays_same_safe_state(self) -> None:
        self.write_relay(valid_record())
        calls: list[str] = []

        def runner(args, **_kwargs):  # type: ignore[no-untyped-def]
            calls.append(args[-1])
            return subprocess.CompletedProcess(args, 0)

        def crash() -> None:
            raise RuntimeError("fault after tmux")

        with self.assertRaises(RuntimeError):
            process_lane(
                self.config,
                self.lane,
                tmux_runner=runner,
                after_delivery=crash,
            )
        self.assertEqual(
            calls,
            ["└──» pending: ENG-18 ─┐"],
        )

        self.assertTrue(process_lane(self.config, self.lane, tmux_runner=runner))
        self.assertEqual(
            calls,
            [
                "└──» pending: ENG-18 ─┐",
                "└──» pending: ENG-18 ─┐",
            ],
        )
        self.assertFalse(process_lane(self.config, self.lane, tmux_runner=runner))
        self.assertEqual(
            calls,
            [
                "└──» pending: ENG-18 ─┐",
                "└──» pending: ENG-18 ─┐",
                "└──» pending: ENG-18 ─┐",
            ],
        )

    def test_pending_status_lists_ids_and_clears_at_zero(self) -> None:
        record = make_relay_record(
            "reviews",
            1,
            datetime(2026, 8, 19, 14, 0, tzinfo=timezone.utc),
            [
                IssueEvent(identifier, True, True)
                for identifier in ("UI-471", "OPS-2", "API-4", "ENG-13")
            ],
        )
        self.write_relay(record)
        calls: list[str] = []

        def runner(args, **_kwargs):  # type: ignore[no-untyped-def]
            calls.append(args[-1])
            return subprocess.CompletedProcess(args, 0)

        self.assertTrue(process_lane(self.config, self.lane, tmux_runner=runner))
        self.assertEqual(
            calls,
            ["└──» pending: API-4, ENG-13, OPS-2, UI-471 ─┐"],
        )

        cleared = make_relay_record(
            "reviews",
            2,
            datetime(2026, 8, 19, 14, 1, tzinfo=timezone.utc),
            [IssueEvent("UI-471", False, False)],
        )
        self.write_relay(cleared)
        self.assertTrue(process_lane(self.config, self.lane, tmux_runner=runner))
        self.assertEqual(calls[-1], "")
        self.assertFalse(process_lane(self.config, self.lane, tmux_runner=runner))
        self.assertEqual(calls[-1], "")

    def test_pending_status_summarizes_overflow_after_80_body_bytes(self) -> None:
        record = make_relay_record(
            "reviews",
            1,
            datetime(2026, 8, 19, 14, 0, tzinfo=timezone.utc),
            [
                IssueEvent(
                    f"ABCDEFGHIJKLMNOP-{number}",
                    True,
                    True,
                )
                for number in range(1, 11)
            ],
        )
        validated = validate_relay(record, allowed_lane="reviews")
        marker = render_pending_status(validated)
        self.assertLessEqual(len(marker.encode("utf-8")), 108)
        body = marker.removeprefix("└──» pending: ").removesuffix(" ─┐")
        self.assertLessEqual(len(body.encode("ascii")), 80)
        self.assertEqual(
            marker,
            "└──» pending: ABCDEFGHIJKLMNOP-1, ABCDEFGHIJKLMNOP-10, "
            "ABCDEFGHIJKLMNOP-2 +7 ─┐",
        )

    def test_pending_status_keeps_seven_short_ids_visible(self) -> None:
        identifiers = (
            "OPS-13",
            "OPS-14",
            "OPS-15",
            "UI-319",
            "UI-347",
            "UI-422",
            "UI-447",
        )
        record = make_relay_record(
            "platform-reviews",
            1,
            datetime(2026, 8, 25, 8, 0, tzinfo=timezone.utc),
            [
                IssueEvent(identifier, True, True)
                for identifier in identifiers
            ],
        )

        marker = render_pending_status(
            validate_relay(record, allowed_lane="platform-reviews")
        )

        self.assertEqual(
            marker,
            "└──» pending: OPS-13, OPS-14, OPS-15, UI-319, UI-347, UI-422, "
            "UI-447 ─┐",
        )
        self.assertLessEqual(len(marker.encode("utf-8")), 108)

    def test_unrouted_status_is_bounded_and_cannot_mix_with_route_work(self) -> None:
        record = make_relay_record(
            "reviews",
            1,
            datetime(2026, 8, 19, 14, 0, tzinfo=timezone.utc),
            [
                IssueEvent(
                    "ENG-20",
                    True,
                    True,
                    ("route_unconfigured",),
                )
            ],
        )
        validated = validate_relay(record, allowed_lane="reviews")
        self.assertEqual(render_pending_status(validated), "└──» unrouted: 1 ─┐")

        mixed = make_relay_record(
            "reviews",
            2,
            datetime(2026, 8, 19, 14, 1, tzinfo=timezone.utc),
            [
                IssueEvent(
                    "ENG-20",
                    True,
                    True,
                    ("route_unconfigured",),
                ),
                IssueEvent("ENG-18", True, True),
            ],
        )
        with self.assertRaisesRegex(DataError, "cannot share one relay"):
            render_pending_status(validate_relay(mixed, allowed_lane="reviews"))

    def test_interrupted_log_delivery_is_ambiguous_and_not_replayed(self) -> None:
        log_path = self.base / "interrupted.log"
        log_path.touch(mode=0o600)
        lane = replace(
            self.lane,
            delivery=LogDelivery(log_path, self.owner, self.group, 0o600, 4096),
        )
        config = ReaderConfig(16384, 1024, {"reviews": lane})
        self.write_relay(valid_record())

        def crash() -> None:
            raise RuntimeError("fault before log append")

        with self.assertRaises(RuntimeError):
            process_lane(config, lane, before_delivery=crash)
        self.assertTrue(process_lane(config, lane))
        self.assertEqual(
            log_path.read_text(encoding="ascii"),
            "Ratatosk lane=reviews seq=1 validation=delivery_ambiguous\n",
        )
        self.assertFalse(process_lane(config, lane))

    def test_non_allowlisted_lane_and_unknown_fields_fail_closed(self) -> None:
        record = valid_record(lane="owner")
        record["raw_message"] = "$(touch /tmp/ratatosk-must-not-exist)"
        self.write_relay(record)
        with self.assertRaises(DataError):
            process_lane(self.config, self.lane)

    def test_control_bearing_identifier_fails_before_delivery(self) -> None:
        record = valid_record()
        record["issues"][0]["identifier"] = "ENG-18\u001b"
        self.write_relay(record)
        with self.assertRaises(DataError):
            process_lane(self.config, self.lane)

    def test_schema_version_and_count_mismatch_fail_closed(self) -> None:
        record = valid_record()
        record["schema_version"] = 3
        self.write_relay(record)
        with self.assertRaises(DataError):
            process_lane(self.config, self.lane)

        record = valid_record()
        record["issue_count"] = 2
        self.write_relay(record)
        with self.assertRaises(DataError):
            process_lane(self.config, self.lane)

    def test_mode_and_symlink_metadata_fail_closed(self) -> None:
        self.write_relay(valid_record(), mode=0o600)
        with self.assertRaises(DataError):
            process_lane(self.config, self.lane)

    def test_owner_mismatch_fails_closed(self) -> None:
        self.write_relay(valid_record())
        other_owner = "root" if self.owner != "root" else "nobody"
        lane = replace(
            self.lane,
            expected_owner=other_owner,
            expected_group=self.group,
        )
        with self.assertRaises(DataError):
            process_lane(self.config, lane)

        self.relay_path.unlink()
        target = self.base / "target.json"
        target.write_bytes(canonical_json_bytes(valid_record()))
        target.chmod(0o640)
        self.relay_path.symlink_to(target)
        with self.assertRaises(DataError):
            process_lane(self.config, self.lane)

    def test_relay_size_cap_fails_closed(self) -> None:
        self.write_relay(valid_record())
        tiny_config = ReaderConfig(32, 1024, {"reviews": self.lane})
        with self.assertRaises(DataError):
            process_lane(tiny_config, self.lane)

    def test_log_backend_is_bounded_and_contains_only_rendered_tokens(self) -> None:
        log_path = self.base / "display.log"
        log_path.touch(mode=0o600)
        delivery = LogDelivery(log_path, self.owner, self.group, 0o600, 4096)
        lane = ReaderLaneConfig(
            id=self.lane.id,
            relay_path=self.relay_path,
            expected_owner=self.owner,
            expected_group=self.group,
            expected_mode=0o640,
            receipt_path=self.receipt_path,
            delivery=delivery,
        )
        config = ReaderConfig(16384, 1024, {"reviews": lane})
        self.write_relay(valid_record())
        self.assertTrue(process_lane(config, lane))
        self.assertEqual(
            log_path.read_text(encoding="ascii"),
            "Ratatosk lane=reviews seq=1 count=1 | +ENG-18\n",
        )
        self.assertFalse(process_lane(config, lane))

        self.write_relay(valid_record(sequence=2))
        capped = LogDelivery(log_path, self.owner, self.group, 0o600, log_path.stat().st_size)
        lane = ReaderLaneConfig(**{**lane.__dict__, "delivery": capped})
        with self.assertRaises(DeliveryError):
            process_lane(config, lane)


POLLED = datetime(2026, 12, 11, 9, 0, tzinfo=timezone.utc)


def written_options(calls: list[list[str]]) -> dict[str, str]:
    """Map each option of the last tmux invocation to its value."""
    args = calls[-1][3:]
    commands: list[list[str]] = [[]]
    for arg in args:
        if arg == ";":
            commands.append([])
        else:
            commands[-1].append(arg)
    for command in commands:
        assert command[:3] == ["set-option", "-t", "=reviews:"] and len(command) == 5, command
    return {command[3]: command[4] for command in commands}


class StaleWatcherTests(unittest.TestCase):
    """ENG-76: the reader marks a silent watcher instead of showing its last relay as current."""

    tearDown = ReaderTests.tearDown
    write_relay = ReaderTests.write_relay

    def setUp(self) -> None:
        ReaderTests.setUp(self)  # type: ignore[arg-type]
        self.config = replace(self.config, heartbeat_max_age_seconds=360)
        self.calls: list[list[str]] = []
        self.clock_value = POLLED + timedelta(seconds=60)

    def runner(self, args, **_kwargs):  # type: ignore[no-untyped-def]
        self.calls.append(args)
        return subprocess.CompletedProcess(args, 0)

    def clock(self) -> datetime:
        return self.clock_value

    def write_heartbeat(
        self, when: datetime = POLLED, mode: int = 0o640, lanes: tuple[str, ...] = ("reviews",)
    ) -> None:
        atomic_write(
            self.base / "_heartbeat.json", make_heartbeat(when, lanes), mode=mode, max_bytes=2048
        )

    def run_all(self) -> tuple[int, int]:
        return process_all(self.config, tmux_runner=self.runner, clock=self.clock)

    def test_fresh_heartbeat_keeps_the_pending_marker_and_publishes_stale_zero(self) -> None:
        self.write_relay(valid_record())
        self.write_heartbeat()
        self.assertEqual(self.run_all(), (1, 0))
        options = written_options(self.calls)
        self.assertEqual(options["@ratatosk_pending"], "└──» pending: ENG-18 ─┐")
        self.assertEqual(options["@ratatosk_stale"], "0")
        self.assertEqual(list(options)[-1], "@ratatosk_pending")

    def test_stale_heartbeat_keeps_ids_and_marks_them_stale(self) -> None:
        self.write_relay(valid_record())
        self.write_heartbeat()
        self.clock_value = POLLED + timedelta(days=2)
        with self.assertLogs("ratatosk.reader", "WARNING") as logs:
            self.assertEqual(self.run_all(), (1, 0))
        self.assertEqual(logs.output, ["WARNING:ratatosk.reader:reader_watcher_silent lane=reviews heartbeat=stale"])
        options = written_options(self.calls)
        self.assertEqual(options["@ratatosk_pending"], "└──» stale: ENG-18 ─┐")
        self.assertEqual((options["@ratatosk_state"], options["@ratatosk_id_1"], options["@ratatosk_stale"]),
                         ("pending", "ENG-18", "1"))
        # The watcher recovers; the next run, started by the heartbeat write, clears the mark.
        self.write_heartbeat(self.clock_value)
        self.assertEqual(self.run_all(), (0, 0))
        self.assertEqual(written_options(self.calls)["@ratatosk_pending"], "└──» pending: ENG-18 ─┐")

    def test_missing_or_invalid_heartbeat_is_stale(self) -> None:
        cleared = make_relay_record(
            "reviews", 2, datetime(2026, 8, 19, 14, 1, tzinfo=timezone.utc), [IssueEvent("ENG-18", False, False)]
        )
        self.write_relay(cleared)
        for state, prepare in (
            ("missing", lambda: None),
            ("invalid", lambda: self.write_heartbeat(mode=0o644)),
            ("invalid", lambda: self.write_heartbeat(POLLED + timedelta(days=1))),
        ):
            with self.subTest(state=state):
                prepare()
                with self.assertLogs("ratatosk.reader", "WARNING") as logs:
                    self.assertEqual(self.run_all()[1], 0)
                self.assertIn(f"heartbeat={state}", logs.output[0])
                options = written_options(self.calls)
                self.assertEqual(options["@ratatosk_pending"], "└── stale ─┐")
                self.assertEqual((options["@ratatosk_state"], options["@ratatosk_stale"]), ("clear", "1"))

    def test_lane_without_a_relay_shows_stale_or_clear_from_the_heartbeat(self) -> None:
        # A lane that never held an issue has no relay. ENG-76 hid two silent days this way.
        with self.assertLogs("ratatosk.reader", "INFO") as logs:
            self.assertEqual(self.run_all(), (0, 0))
        self.assertIn("INFO:ratatosk.reader:reader_ok lane=reviews delivered=no relay=none", logs.output)
        options = written_options(self.calls)
        self.assertEqual(options["@ratatosk_pending"], "└── stale ─┐")
        self.assertEqual((options["@ratatosk_state"], options["@ratatosk_count"], options["@ratatosk_stale"]),
                         ("clear", "0", "1"))
        # A fresh heartbeat proves the lane holds nothing, and replaces the stale marker.
        self.write_heartbeat()
        self.assertEqual(self.run_all(), (0, 0))
        options = written_options(self.calls)
        self.assertEqual((options["@ratatosk_pending"], options["@ratatosk_stale"]), ("", "0"))
        self.assertFalse(self.receipt_path.exists())

    def test_a_heartbeat_that_omits_the_lane_does_not_vouch_for_it(self) -> None:
        # The running watcher does not know this lane yet (a lane added, watcher not
        # restarted), or its relay here is not current. Fresh for others is not fresh for us.
        self.write_heartbeat(self.clock_value, lanes=("builds",))
        with self.assertLogs("ratatosk.reader", "WARNING") as logs:
            self.assertEqual(self.run_all(), (0, 0))
        self.assertEqual(
            logs.output,
            ["WARNING:ratatosk.reader:reader_watcher_silent lane=reviews heartbeat=unlisted"],
        )
        options = written_options(self.calls)
        self.assertEqual((options["@ratatosk_pending"], options["@ratatosk_stale"]), ("└── stale ─┐", "1"))
        self.write_relay(valid_record())
        with self.assertLogs("ratatosk.reader", "WARNING"):
            self.assertEqual(self.run_all()[1], 0)
        options = written_options(self.calls)
        self.assertEqual((options["@ratatosk_pending"], options["@ratatosk_stale"]), ("└──» stale: ENG-18 ─┐", "1"))
        # The restarted watcher lists the lane; the marker returns.
        self.write_heartbeat(self.clock_value, lanes=("builds", "reviews"))
        self.assertEqual(self.run_all()[1], 0)
        options = written_options(self.calls)
        self.assertEqual((options["@ratatosk_pending"], options["@ratatosk_stale"]), ("└──» pending: ENG-18 ─┐", "0"))

    def test_lane_without_a_relay_waits_for_an_absent_session_and_contains_faults(self) -> None:
        def absent(args, **_kwargs):  # type: ignore[no-untyped-def]
            return subprocess.CompletedProcess(args, 1, stderr=b"no such session: =reviews:\n")

        with self.assertLogs("ratatosk.reader", "INFO") as logs:
            self.assertEqual(process_all(self.config, tmux_runner=absent, clock=self.clock), (0, 0))
        self.assertIn("INFO:ratatosk.reader:reader_waiting lane=reviews reason=no_session", logs.output)

        def broken(args, **_kwargs):  # type: ignore[no-untyped-def]
            return subprocess.CompletedProcess(args, 1, stderr=b"unexpected\n")

        with self.assertLogs("ratatosk.reader", "ERROR"):
            self.assertEqual(process_all(self.config, tmux_runner=broken, clock=self.clock), (0, 1))

    def test_relay_that_lands_during_the_check_is_left_to_its_own_run(self) -> None:
        self.write_relay(valid_record())
        self.assertFalse(reconcile_without_relay(self.config, self.lane, tmux_runner=self.runner, clock=self.clock))
        self.assertEqual(self.calls, [])

    def test_without_a_bound_nothing_changes(self) -> None:
        config = replace(self.config, heartbeat_max_age_seconds=None)
        with self.assertLogs("ratatosk.reader", "INFO") as logs:
            self.assertEqual(process_all(config, tmux_runner=self.runner, clock=self.clock), (0, 0))
        self.assertIn("INFO:ratatosk.reader:reader_waiting lane=reviews", logs.output)
        self.assertFalse(Path(str(self.receipt_path) + ".lock").exists())
        self.write_relay(valid_record())
        self.clock_value = POLLED + timedelta(days=2)
        self.assertEqual(process_all(config, tmux_runner=self.runner, clock=self.clock), (1, 0))
        options = written_options(self.calls)
        self.assertNotIn("@ratatosk_stale", options)
        self.assertEqual(options["@ratatosk_pending"], "└──» pending: ENG-18 ─┐")

    def test_log_lanes_ignore_the_heartbeat(self) -> None:
        log_path = self.base / "display.log"
        log_path.write_bytes(b"")
        log_path.chmod(0o600)
        lane = replace(
            self.lane,
            delivery=LogDelivery(log_path, self.owner, self.group, 0o600, 4096),
        )
        config = replace(self.config, lanes={"reviews": lane})
        self.clock_value = POLLED + timedelta(days=2)
        self.assertEqual(process_all(config, tmux_runner=self.runner, clock=self.clock), (0, 0))
        self.write_relay(valid_record())
        self.assertEqual(process_all(config, tmux_runner=self.runner, clock=self.clock), (1, 0))
        self.assertEqual(self.calls, [])
        self.assertNotIn("stale", log_path.read_text(encoding="ascii"))

@unittest.skipUnless(
    os.environ.get("RATATOSK_TMUX_INTEGRATION") == "1" and shutil.which("tmux"),
    "set RATATOSK_TMUX_INTEGRATION=1 to exercise only the isolated ratatosk-test socket",
)
class IsolatedTmuxIntegrationTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.base = Path(self.temporary.name)
        self.relay_path = self.base / "relay.json"
        self.receipt_path = self.base / "receipt.json"
        self.second_relay_path = self.base / "builds-relay.json"
        self.second_receipt_path = self.base / "builds-receipt.json"
        owner = pwd.getpwuid(os.geteuid()).pw_name
        group = grp.getgrgid(os.getegid()).gr_name
        self.socket_directory = Path(os.environ.get("TMPDIR", "/dev/shm"))
        self.delivery = TmuxDelivery(
            Path(shutil.which("tmux")),
            "reviews",
            "ratatosk-test",
            self.socket_directory,
            5,
        )
        self.lane = ReaderLaneConfig(
            id="reviews",
            relay_path=self.relay_path,
            expected_owner=owner,
            expected_group=group,
            expected_mode=0o640,
            receipt_path=self.receipt_path,
            delivery=self.delivery,
        )
        self.second_lane = ReaderLaneConfig(
            id="builds",
            relay_path=self.second_relay_path,
            expected_owner=owner,
            expected_group=group,
            expected_mode=0o640,
            receipt_path=self.second_receipt_path,
            delivery=TmuxDelivery(
                Path(shutil.which("tmux")),
                "builds",
                "ratatosk-test",
                self.socket_directory,
                5,
            ),
        )
        self.config = ReaderConfig(
            16384,
            1024,
            {"reviews": self.lane, "builds": self.second_lane},
        )
        tmux_environment = {**os.environ, "TMUX_TMPDIR": str(self.socket_directory)}
        for session in ("reviews", "builds"):
            subprocess.run(
                [
                    "tmux",
                    "-L",
                    "ratatosk-test",
                    "new-session",
                    "-d",
                    "-s",
                    session,
                    "sleep 30",
                ],
                check=True,
                env=tmux_environment,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            for option, value in (("status-left", "#S "), ("status-right", "RIGHT")):
                subprocess.run(
                    [
                        "tmux",
                        "-L",
                        "ratatosk-test",
                        "set-option",
                        "-t",
                        f"={session}:",
                        option,
                        value,
                    ],
                    check=True,
                    env=tmux_environment,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
        status_format = (
            "#[align=left]#{E:status-left}"
            "#[list=on align=left]"
            "#{W:#{E:window-status-format},#{E:window-status-current-format}}"
            "#[nolist align=absolute-centre]"
            "#[fg=black,bg=yellow,bold]#{@ratatosk_pending}#[default]"
            "#[align=right]#{E:status-right}"
        )
        subprocess.run(
            [
                "tmux",
                "-L",
                "ratatosk-test",
                "set-option",
                "-t",
                "=reviews:",
                "status-format[0]",
                "#[align=absolute-centre]└──» pending: PREVIEW ─┐",
            ],
            check=True,
            env=tmux_environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        subprocess.run(
            [
                "tmux",
                "-L",
                "ratatosk-test",
                "set-option",
                "-g",
                "status-format[0]",
                status_format,
            ],
            check=True,
            env=tmux_environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        # Replace the indexed session preview with the complete real format.
        # Unsetting only index zero leaves an empty session array that shadows
        # the valid global format and makes the whole status line disappear.
        for session in ("reviews", "builds"):
            subprocess.run(
                [
                    "tmux",
                    "-L",
                    "ratatosk-test",
                    "set-option",
                    "-t",
                    f"={session}:",
                    "status-format[0]",
                    status_format,
                ],
                check=True,
                env=tmux_environment,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

    def tearDown(self) -> None:
        tmux_environment = {**os.environ, "TMUX_TMPDIR": str(self.socket_directory)}
        subprocess.run(
            ["tmux", "-L", "ratatosk-test", "kill-server"],
            check=False,
            env=tmux_environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self.temporary.cleanup()

    def write_relay(self, record: object, path: Path | None = None) -> None:
        atomic_write(
            path or self.relay_path,
            canonical_json_bytes(record),
            mode=0o640,
            max_bytes=self.config.relay_max_bytes,
        )

    def read_status_option(self, session: str) -> str:
        tmux_environment = {**os.environ, "TMUX_TMPDIR": str(self.socket_directory)}
        result = subprocess.run(
            [
                "tmux",
                "-L",
                "ratatosk-test",
                "show-options",
                "-v",
                "-t",
                f"={session}:",
                "@ratatosk_pending",
            ],
            check=True,
            capture_output=True,
            env=tmux_environment,
            stdin=subprocess.DEVNULL,
            text=True,
        )
        return result.stdout.rstrip("\n")

    def read_expanded_status_format(self, session: str) -> str:
        tmux_environment = {**os.environ, "TMUX_TMPDIR": str(self.socket_directory)}
        result = subprocess.run(
            [
                "tmux",
                "-L",
                "ratatosk-test",
                "display-message",
                "-p",
                "-t",
                f"={session}:",
                "#{E:status-format[0]}",
            ],
            check=True,
            capture_output=True,
            env=tmux_environment,
            stdin=subprocess.DEVNULL,
            text=True,
        )
        return result.stdout.strip()

    def test_real_status_uses_only_isolated_socket(self) -> None:
        self.write_relay(valid_record())
        self.write_relay(valid_record(lane="builds"), self.second_relay_path)
        self.assertEqual(process_all(self.config), (2, 0))
        for session in ("reviews", "builds"):
            self.assertEqual(self.read_status_option(session), "└──» pending: ENG-18 ─┐")
            pending_status = self.read_expanded_status_format(session)
            self.assertIn("#[nolist align=absolute-centre]", pending_status)
            self.assertIn("#[fg=black,bg=yellow,bold]└──» pending: ENG-18 ─┐", pending_status)
            self.assertIn("#[align=right]RIGHT", pending_status)

        cleared = make_relay_record(
            "reviews",
            2,
            datetime(2026, 8, 19, 14, 1, tzinfo=timezone.utc),
            [IssueEvent("ENG-18", False, False)],
        )
        self.write_relay(cleared)
        second_cleared = make_relay_record(
            "builds",
            2,
            datetime(2026, 8, 19, 14, 1, tzinfo=timezone.utc),
            [IssueEvent("ENG-18", False, False)],
        )
        self.write_relay(second_cleared, self.second_relay_path)
        self.assertEqual(process_all(self.config), (2, 0))
        for session in ("reviews", "builds"):
            self.assertEqual(self.read_status_option(session), "")
            cleared_status = self.read_expanded_status_format(session)
            self.assertNotIn("pending:", cleared_status)
            self.assertIn(
                "#[nolist align=absolute-centre]#[fg=black,bg=yellow,bold]#[default]",
                cleared_status,
            )
            self.assertIn("#[align=right]RIGHT", cleared_status)

    def test_stale_watcher_marks_the_real_status_on_the_isolated_socket(self) -> None:
        # one lane with a two-day-old relay, one lane that never had a relay.
        config = replace(self.config, heartbeat_max_age_seconds=360)
        self.write_relay(valid_record())
        atomic_write(
            self.base / "_heartbeat.json",
            make_heartbeat(POLLED, ["builds", "reviews"]),
            mode=0o640,
            max_bytes=2048,
        )
        late = lambda: POLLED + timedelta(days=2)  # noqa: E731
        self.assertEqual(process_all(config, clock=late), (1, 0))
        self.assertEqual(self.read_status_option("reviews"), "└──» stale: ENG-18 ─┐")
        self.assertEqual(self.read_status_option("builds"), "└── stale ─┐")
        on_time = lambda: POLLED + timedelta(seconds=30)  # noqa: E731
        self.assertEqual(process_all(config, clock=on_time), (0, 0))
        self.assertEqual(self.read_status_option("reviews"), "└──» pending: ENG-18 ─┐")
        self.assertEqual(self.read_status_option("builds"), "")

    def test_absent_session_and_server_wait_then_deliver(self) -> None:
        tmux_environment = {**os.environ, "TMUX_TMPDIR": str(self.socket_directory)}
        absent_relay_path = self.base / "billing-relay.json"
        absent = replace(
            self.lane,
            id="billing",
            relay_path=absent_relay_path,
            receipt_path=self.base / "billing-receipt.json",
            delivery=replace(self.delivery, session="billing"),
        )
        config = ReaderConfig(16384, 1024, {"reviews": self.lane, "billing": absent})
        self.write_relay(valid_record())
        self.write_relay(valid_record(lane="billing"), absent_relay_path)

        with self.assertLogs("ratatosk.reader", "INFO") as logs:
            self.assertEqual(process_all(config), (1, 0))
        self.assertIn(
            "INFO:ratatosk.reader:reader_waiting lane=billing reason=no_session",
            logs.output,
        )

        subprocess.run(
            ["tmux", "-L", "ratatosk-test", "new-session", "-d", "-s", "billing", "sleep 30"],
            check=True,
            env=tmux_environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self.assertEqual(process_all(config), (1, 0))
        self.assertEqual(self.read_status_option("billing"), "└──» pending: ENG-18 ─┐")

        subprocess.run(
            ["tmux", "-L", "ratatosk-test", "kill-server"],
            check=True,
            env=tmux_environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        with self.assertLogs("ratatosk.reader", "INFO") as logs:
            self.assertEqual(process_all(config), (0, 0))
        for lane_id in ("billing", "reviews"):
            self.assertIn(
                f"INFO:ratatosk.reader:reader_waiting lane={lane_id} reason=no_server",
                logs.output,
            )


if __name__ == "__main__":
    unittest.main()
