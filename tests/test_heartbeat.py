from __future__ import annotations

import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from ratatosk import heartbeat
from ratatosk.common import DataError, atomic_write
from ratatosk.config import HEARTBEAT_NAME, LANE_RE
from ratatosk.heartbeat import (
    HEARTBEAT_MAX_BYTES,
    HEARTBEAT_MAX_LANES,
    Liveness,
    check_heartbeat,
    default_max_age,
    heartbeat_path,
    make_heartbeat,
    validate_heartbeat,
)


POLLED = datetime(2026, 12, 11, 9, 0, 0, tzinfo=timezone.utc)


class HeartbeatSchemaTests(unittest.TestCase):
    def test_canonical_file_is_a_version_a_timestamp_and_sorted_lanes(self) -> None:
        raw = make_heartbeat(POLLED, {"reviews", "builds"})
        self.assertEqual(
            raw,
            b'{"lanes":["builds","reviews"],"polled_at":"2026-12-11T09:00:00Z","schema_version":1}\n',
        )
        self.assertEqual(
            validate_heartbeat(json.loads(raw)), (POLLED, frozenset({"builds", "reviews"}))
        )
        self.assertEqual(
            make_heartbeat(POLLED, ()),
            b'{"lanes":[],"polled_at":"2026-12-11T09:00:00Z","schema_version":1}\n',
        )

    def test_the_largest_heartbeat_fits_the_cap(self) -> None:
        # 32 route lanes and the diagnostics lane, each with the longest valid id.
        lanes = [f"{index:02d}" + "a" * 30 for index in range(HEARTBEAT_MAX_LANES)]
        self.assertTrue(all(LANE_RE.fullmatch(lane) for lane in lanes))
        raw = make_heartbeat(POLLED, lanes)
        self.assertLessEqual(len(raw), HEARTBEAT_MAX_BYTES)
        with self.assertRaisesRegex(DataError, "heartbeat lanes are invalid"):
            make_heartbeat(POLLED, [*lanes, "one-more"])
        with self.assertRaisesRegex(DataError, "heartbeat lanes are invalid"):
            make_heartbeat(POLLED, ["Not A Lane"])

    def test_local_clock_is_written_as_utc(self) -> None:
        oslo = timezone(timedelta(hours=1))
        raw = make_heartbeat(datetime(2026, 12, 11, 10, 0, 0, 999999, tzinfo=oslo), ["builds"])
        self.assertIn(b'"2026-12-11T09:00:00Z"', raw)
        with self.assertRaises(ValueError):
            make_heartbeat(datetime(2026, 12, 11, 9, 0, 0), ["builds"])

    def test_schema_fails_closed(self) -> None:
        for value in (
            [],
            {"schema_version": 1, "lanes": []},
            {"schema_version": 1, "polled_at": "2026-12-11T09:00:00Z"},
            {"schema_version": 1, "polled_at": "2026-12-11T09:00:00Z", "lanes": [], "lane": "x"},
            {"schema_version": 2, "polled_at": "2026-12-11T09:00:00Z", "lanes": []},
            {"schema_version": True, "polled_at": "2026-12-11T09:00:00Z", "lanes": []},
            {"schema_version": 1.0, "polled_at": "2026-12-11T09:00:00Z", "lanes": []},
            {"schema_version": 1, "polled_at": "2026-12-11 09:00:00Z", "lanes": []},
            {"schema_version": 1, "polled_at": "2026-12-11T09:00:00+00:00", "lanes": []},
            {"schema_version": 1, "polled_at": "2026-02-30T09:00:00Z", "lanes": []},
            {"schema_version": 1, "polled_at": "2026-12-11T09:00:00Z\n", "lanes": []},
            {"schema_version": 1, "polled_at": 1765443600, "lanes": []},
            {"schema_version": 1, "polled_at": "2026-12-11T09:00:00Z", "lanes": "builds"},
            {"schema_version": 1, "polled_at": "2026-12-11T09:00:00Z", "lanes": ["b", "a"]},
            {"schema_version": 1, "polled_at": "2026-12-11T09:00:00Z", "lanes": ["a", "a"]},
            {"schema_version": 1, "polled_at": "2026-12-11T09:00:00Z", "lanes": ["a", 1]},
            {"schema_version": 1, "polled_at": "2026-12-11T09:00:00Z", "lanes": ["ENG-1"]},
            {"schema_version": 1, "polled_at": "2026-12-11T09:00:00Z", "lanes": ["a\x1b[31m"]},
            {"schema_version": 1, "polled_at": "2026-12-11T09:00:00Z", "lanes": ["_heartbeat"]},
        ):
            with self.subTest(value=value):
                with self.assertRaises(DataError):
                    validate_heartbeat(value)

    def test_name_cannot_be_a_lane_relay(self) -> None:
        self.assertIsNone(LANE_RE.fullmatch(HEARTBEAT_NAME.removesuffix(".json")))
        self.assertEqual(heartbeat_path(Path("/run/ratatosk/relay/operator/builds.json")),
                         Path("/run/ratatosk/relay/operator") / HEARTBEAT_NAME)

    def test_default_bound_is_three_polls(self) -> None:
        self.assertEqual(default_max_age(60), 180)
        self.assertEqual(default_max_age(300), 900)

    def test_notes_are_fixed_text_and_the_validated_time(self) -> None:
        self.assertEqual(Liveness("stale", POLLED).note(),
                         "watcher has not polled since 2026-12-11 09:00:00 UTC")
        self.assertEqual(Liveness("unlisted", POLLED).note(),
                         "watcher poll at 2026-12-11 09:00:00 UTC did not cover this lane")
        self.assertFalse(Liveness("unlisted", POLLED).fresh)
        self.assertEqual(Liveness("missing").note(), "watcher has written no heartbeat")
        self.assertEqual(Liveness("invalid").note(), "watcher heartbeat is invalid")


class CheckHeartbeatTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.base = Path(self.temporary.name)
        self.path = self.base / HEARTBEAT_NAME

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def write(self, raw: bytes, mode: int = 0o640) -> None:
        atomic_write(self.path, raw, mode=mode, max_bytes=4096)

    def check(self, now: datetime, max_age: int = 360, **overrides: int) -> Liveness:
        arguments = {
            "expected_uid": os.geteuid(),
            "expected_gid": os.getegid(),
            "expected_mode": 0o640,
            **overrides,
        }
        return check_heartbeat(
            self.base, lane_id="builds", max_age_seconds=max_age, now=now, **arguments
        )

    def test_missing_fresh_and_stale(self) -> None:
        self.assertEqual(self.check(POLLED), Liveness("missing"))
        self.write(make_heartbeat(POLLED, ["builds"]))
        self.assertEqual(self.check(POLLED + timedelta(seconds=360)), Liveness("fresh", POLLED))
        self.assertEqual(self.check(POLLED + timedelta(seconds=361)), Liveness("stale", POLLED))

    def test_a_recent_heartbeat_vouches_only_for_the_lanes_it_lists(self) -> None:
        # The running watcher does not know the lane, or the lane's relay here is not current.
        self.write(make_heartbeat(POLLED, ["reviews"]))
        self.assertEqual(self.check(POLLED), Liveness("unlisted", POLLED))
        self.write(make_heartbeat(POLLED, []))
        self.assertEqual(self.check(POLLED), Liveness("unlisted", POLLED))
        # An old heartbeat is stale first: the watcher is silent for every lane.
        self.assertEqual(self.check(POLLED + timedelta(seconds=361)), Liveness("stale", POLLED))

    def test_timestamp_ahead_by_more_than_the_bound_is_invalid(self) -> None:
        # A backward clock step must not let a dead watcher look alive until the clock catches up.
        self.write(make_heartbeat(POLLED, ["builds"]))
        self.assertTrue(self.check(POLLED - timedelta(seconds=360)).fresh)
        self.assertEqual(self.check(POLLED - timedelta(seconds=361)), Liveness("invalid"))

    def test_metadata_is_checked_like_a_relay(self) -> None:
        self.write(make_heartbeat(POLLED, ["builds"]), mode=0o644)
        self.assertEqual(self.check(POLLED), Liveness("invalid"))
        self.write(make_heartbeat(POLLED, ["builds"]))
        self.assertEqual(self.check(POLLED, expected_uid=os.geteuid() + 1), Liveness("invalid"))
        self.path.unlink()
        target = self.base / "elsewhere.json"
        atomic_write(target, make_heartbeat(POLLED, ["builds"]), mode=0o640, max_bytes=4096)
        self.path.symlink_to(target)
        self.assertEqual(self.check(POLLED), Liveness("invalid"))

    def test_content_fails_closed(self) -> None:
        for raw in (
            b"{}",
            b"not json",
            b'{"polled_at":"2026-12-11T09:00:00Z","schema_version":1}',
            b'{"lanes":["builds"],"polled_at":"2026-12-11T09:00:00Z","schema_version":1,"schema_version":1}',
            b'{"lanes":["builds"],"polled_at":"2026-12-11T09:00:00Z","schema_version":1}'
            + b" " * HEARTBEAT_MAX_BYTES,
        ):
            with self.subTest(raw=raw[:40]):
                self.write(raw)
                self.assertEqual(self.check(POLLED), Liveness("invalid"))

    def test_permission_denied_directory_propagates(self) -> None:
        with mock.patch.object(heartbeat.os, "lstat", side_effect=PermissionError(13, "denied")):
            with self.assertRaises(PermissionError):
                self.check(POLLED)
        with mock.patch.object(heartbeat.os, "lstat", side_effect=OSError(5, "io")):
            self.assertEqual(self.check(POLLED), Liveness("invalid"))

    def test_naive_clock_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            self.check(datetime(2026, 12, 11, 9, 0, 0))


if __name__ == "__main__":
    unittest.main()
