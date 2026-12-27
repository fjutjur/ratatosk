"""Regression tests for agent state reads and CLI diagnostics."""

import errno
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from ratatosk import __version__, agent, installer
from ratatosk.common import ConfigError, DataError


WHEN = datetime(2026, 12, 27, 18, 5, tzinfo=timezone.utc)
WRITE_HINT = (
    "state directory is not writable; rerun with write access to the existing Ratatosk state directory"
)


class AgentTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.state = self.root / "state"
        self.path = agent.ledger_path(self.state, self.root)
        self.identity = agent.Identity(self.root, "reviews", "host-a", "route:", (), frozenset())

    def run_cli(self, *args: str) -> tuple[int, str, str]:
        stdout, stderr = io.StringIO(), io.StringIO()
        with (
            mock.patch.object(agent, "default_state_dir", return_value=self.state),
            mock.patch.object(agent, "load_identity", return_value=self.identity),
            mock.patch.object(agent, "current_session", return_value=""),
            mock.patch.object(agent, "_now", return_value=WHEN),
            mock.patch.object(agent, "AgentLinear") as linear,
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            linear.return_value.scan.return_value = []
            status = installer.main(list(args))
        return status, stdout.getvalue(), stderr.getvalue()

    def seed_route(self) -> None:
        op = {
            "kind": "route", "session": "", "state": "verified", "issue": "REV-422",
            "created": "2026-12-27T18:00:00.000Z",
            "routes": [{"to": "builds @ host-a", "needs": "run the build"}],
        }
        self.path.parent.mkdir(parents=True)
        ledger = {"schema_version": agent.LEDGER_SCHEMA_VERSION, "ops": {"a": op}, "stops": {}}
        self.path.write_text(json.dumps(ledger))

    def seed_protocol_update(self) -> Path:
        (self.root / agent.IDENTITY_NAME).touch()
        with mock.patch.object(agent, "load_identity", return_value=self.identity):
            agent.record_protocol_read(self.state, self.root, when=WHEN)
        self.assertIsNotNone(agent.pending_protocol_update(self.state, self.root, now=WHEN))
        return agent.protocol_state_path(self.state, self.root)

    def test_missing_ledger_does_not_create_state(self) -> None:
        self.assertEqual(
            agent.ledger_read(self.state, self.root),
            {"schema_version": agent.LEDGER_SCHEMA_VERSION, "ops": {}, "stops": {}},
        )
        self.assertFalse(self.state.exists())

    def test_missing_pending_update_does_not_create_state(self) -> None:
        self.assertIsNone(agent.pending_protocol_update(self.state, self.root, "session-1"))
        self.assertFalse(self.state.exists())

    def test_unread_warning_without_session_does_not_create_state(self) -> None:
        warning = agent.protocol_warning(self.state, self.root, installed=("2026-12-24", "a" * 64))
        self.assertEqual(
            warning, "warning: protocol 2026-12-24 is unread in this checkout; run: ratatoskctl protocol"
        )
        self.assertFalse(self.state.exists())

    def test_unread_warning_still_records_live_session(self) -> None:
        agent.protocol_warning(self.state, self.root, "session-1")
        state = json.loads(agent.protocol_state_path(self.state, self.root).read_text())
        self.assertIn("session-1", state["sessions"])

    def test_denied_protocol_lookup_does_not_imply_unread(self) -> None:
        self.seed_protocol_update()
        with mock.patch.object(os, "lstat", side_effect=PermissionError(errno.EACCES, "blocked")):
            self.assertIsNone(agent.pending_protocol_update(self.state, self.root, now=WHEN))
            self.assertIsNone(agent.protocol_warning(self.state, self.root, when=WHEN))

    def test_close_scan_shows_pending_route_when_lock_is_unwritable(self) -> None:
        self.seed_route()
        linear = mock.Mock()
        linear.scan.return_value = []
        for code in (errno.EROFS, errno.EACCES, errno.EPERM):
            error = OSError(code, "blocked")
            with self.subTest(code=code), mock.patch.object(agent, "_flock", side_effect=error) as lock:
                result = agent.scan(
                    self.identity, linear, phase="close", details=False, when=WHEN,
                    state_dir=self.state, settings_path=self.root / "settings.json",
                )
                lock.assert_called_once_with(self.path.with_suffix(".lock"))
                self.assertTrue(result["ok"])
                self.assertIn("REV-422", result["receipt"])
                self.assertFalse(self.path.with_suffix(".lock").exists())

    def test_inaccessible_ledger_directory_withholds_close_frame(self) -> None:
        self.seed_route()
        for contents in ("verified", "truncated"):
            with self.subTest(contents=contents):
                if contents == "truncated":
                    self.path.write_text("{")
                self.path.parent.chmod(0o000)
                try:
                    with self.assertRaises(PermissionError):
                        agent.ledger_read(self.state, self.root)
                    status, stdout, stderr = self.run_cli("scan", "--phase", "close", "--json")
                    self.assertEqual(status, 2)
                    self.assertEqual(stdout, "")
                    self.assertIn("INCOMPLETE", stderr)
                    self.assertNotIn("checked", stderr)
                finally:
                    self.path.parent.chmod(0o700)

    def test_non_directory_ledger_parent_is_not_a_missing_ledger(self) -> None:
        self.state.mkdir()
        self.path.parent.touch()
        with self.assertRaises(NotADirectoryError):
            agent.ledger_read(self.state, self.root)

    def test_read_only_protocol_update_expires_in_memory(self) -> None:
        path = self.seed_protocol_update()
        before = path.read_bytes()
        with mock.patch.object(agent, "_flock", side_effect=OSError(errno.EROFS, "read-only")):
            for days, visible in ((7, True), (8, False)):
                with self.subTest(days=days):
                    update = agent.pending_protocol_update(
                        self.state, self.root, now=WHEN + timedelta(days=days)
                    )
                    self.assertEqual(update is not None, visible)
        self.assertEqual(path.read_bytes(), before)

    def test_corrupt_read_only_ledger_fails_closed(self) -> None:
        self.path.parent.mkdir(parents=True)
        self.path.write_text("{")
        with mock.patch.object(agent, "_flock", side_effect=OSError(errno.EROFS, "read-only")):
            with self.assertRaisesRegex(agent.Incomplete, "corrupt"):
                agent.ledger_read(self.state, self.root)

    def test_unrelated_lock_error_propagates(self) -> None:
        self.path.parent.mkdir(parents=True)
        self.path.touch()
        with mock.patch.object(agent, "_flock", side_effect=OSError(errno.EIO, "I/O error")):
            with self.assertRaisesRegex(OSError, "I/O error"):
                agent.ledger_read(self.state, self.root)

    def test_read_error_after_lock_is_not_retried(self) -> None:
        self.path.parent.mkdir(parents=True)
        self.path.touch()
        error = PermissionError(errno.EACCES, "blocked")
        with mock.patch.object(agent, "_load_ledger", side_effect=error) as load:
            with self.assertRaises(PermissionError):
                agent.ledger_read(self.state, self.root)
            load.assert_called_once_with(self.path)

    def test_frame_ack_preserves_route_and_protocol_on_read_only_state(self) -> None:
        self.seed_route()
        protocol = self.seed_protocol_update()
        ledger_before, protocol_before = self.path.read_bytes(), protocol.read_bytes()

        def check_ack() -> None:
            status, stdout, stderr = self.run_cli("frame", "--ack", "--json")
            self.assertEqual(status, 2)
            self.assertEqual(stdout, "")
            self.assertIn("INCOMPLETE", stderr)
            self.assertIn(WRITE_HINT, stderr)
            self.assertNotIn(str(self.state), stderr)
            self.assertEqual(self.path.read_bytes(), ledger_before)
            self.assertEqual(protocol.read_bytes(), protocol_before)

        directories = (self.state, self.path.parent, protocol.parent)
        try:
            for directory in directories:
                directory.chmod(0o500)
            check_ack()
        finally:
            for directory in directories:
                directory.chmod(0o700)

        error = OSError(errno.EROFS, "read-only", str(self.path))
        with mock.patch.object(os, "replace", side_effect=error) as replace:
            check_ack()
            replace.assert_called_once()

    def test_unreadable_body_does_not_blame_state_directory(self) -> None:
        body = self.root / "state-body.txt"
        body.write_text("Done.\nNeeds: none")
        body.chmod(0o000)
        try:
            status, stdout, stderr = self.run_cli("clear", "--issue", "REV-422", "--body", str(body))
        finally:
            body.chmod(0o600)
        self.assertIn(status, (1, 2))
        self.assertEqual(stdout, "")
        self.assertIn("comment body" if status == 1 else body.name, stderr)
        self.assertNotIn("state directory", stderr)

    def test_write_failures_suggest_access_to_existing_state(self) -> None:
        for command, code in (("route", errno.EPERM), ("clear", errno.EACCES)):
            error = OSError(code, "blocked", str(self.path))
            with (
                self.subTest(command=command),
                mock.patch.object(agent, "read_body", return_value="Needs: none"),
                mock.patch.object(agent, command, side_effect=error),
            ):
                extra = ["--to", "owner", "--needs", "review"] if command == "route" else []
                status, _, stderr = self.run_cli(command, "--issue", "REV-422", "--body", "-", *extra)
                self.assertEqual(status, 2)
                self.assertIn("INCOMPLETE", stderr)
                self.assertIn(WRITE_HINT, stderr)

    def test_scan_permission_error_does_not_suggest_writable_state(self) -> None:
        stderr = io.StringIO()
        with mock.patch.object(agent, "load_identity", side_effect=PermissionError(errno.EACCES, "blocked")):
            with redirect_stderr(stderr):
                self.assertEqual(agent.run(mock.Mock(command="scan")), 2)
        self.assertNotIn("state directory", stderr.getvalue())

    def test_reader_open_failure_wrapped_by_config_loader(self) -> None:
        (self.root / "reader.json").touch()
        with mock.patch("ratatosk.common.os.open", side_effect=PermissionError(errno.EACCES, "blocked")):
            with self.assertRaises(agent.RelayUnavailable) as caught:
                agent.relay_inbound(self.identity, self.root)
        self.assertEqual(
            str(caught.exception), "one or more reader configurations are unreadable by this process"
        )

    def test_unreadable_profile_and_unrelated_lane(self) -> None:
        (self.root / "first.json").touch()
        (self.root / "second.json").touch()
        other = mock.Mock(lanes={"builds": mock.Mock()})
        profiles = [OSError(errno.EIO, "blocked"), other]
        with mock.patch.object(agent, "load_reader_config", side_effect=profiles):
            with self.assertRaisesRegex(agent.RelayUnavailable, "one or more reader configurations"):
                agent.relay_inbound(self.identity, self.root)

    def test_invalid_or_unrelated_profiles_keep_missing_lane_message(self) -> None:
        (self.root / "reader.json").touch()
        other = mock.Mock(lanes={"builds": mock.Mock()})
        for result in (ConfigError("invalid"), DataError("invalid"), other):
            with self.subTest(result=result), mock.patch.object(agent, "load_reader_config", side_effect=[result]):
                with self.assertRaisesRegex(agent.RelayUnavailable, "no readable reader lane for reviews"):
                    agent.relay_inbound(self.identity, self.root)

    def test_matching_lane_takes_precedence_over_unreadable_profile(self) -> None:
        (self.root / "first.json").touch()
        (self.root / "second.json").touch()
        lane = mock.Mock(receipt_path=self.root / "receipt", relay_path=self.root / "relay")
        config = mock.Mock(lanes={"reviews": lane})
        with (
            mock.patch.object(agent, "load_reader_config", side_effect=[PermissionError(), config]),
            mock.patch.object(os, "lstat", side_effect=PermissionError()),
            self.assertRaisesRegex(agent.RelayUnavailable, "no relay for reviews is readable"),
        ):
            agent.relay_inbound(self.identity, self.root)


class ReceiptTests(unittest.TestCase):
    request = b'{"schema_version": 2, "mode": "checked", "routes": []}'

    def test_top_level_version(self) -> None:
        output = io.StringIO()
        with redirect_stdout(output), self.assertRaises(SystemExit) as caught:
            installer.main(["--version"])
        self.assertEqual(caught.exception.code, 0)
        self.assertEqual(output.getvalue().strip(), f"ratatoskctl {__version__}")
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as caught:
            installer.main(["-V"])
        self.assertEqual(caught.exception.code, 2)

    def test_receipt_help_shows_stdin_invocation(self) -> None:
        output = io.StringIO()
        with redirect_stdout(output), self.assertRaises(SystemExit) as caught:
            installer.main(["receipt", "--help"])
        self.assertEqual(caught.exception.code, 0)
        self.assertIn("--input FILE|-", output.getvalue())
        self.assertIn("ratatoskctl receipt --input -", " ".join(output.getvalue().split()))

    def test_missing_input_shows_file_or_stdin_usage(self) -> None:
        stderr = io.StringIO()
        with redirect_stderr(stderr), self.assertRaises(SystemExit) as caught:
            installer.main(["receipt"])
        self.assertEqual(caught.exception.code, 2)
        self.assertIn("--input FILE|-", stderr.getvalue())

    def test_inline_json_gets_guidance_without_echoing_input(self) -> None:
        for size in (1, 512):
            value = "  " + json.dumps({"private": "x" * size})
            output = io.StringIO()
            with self.subTest(size=size), redirect_stdout(output):
                self.assertEqual(installer.main(["receipt", "--input", value, "--json"]), 2)
                error = json.loads(output.getvalue())
                self.assertEqual(error["error_class"], "DataError")
                self.assertIn("ratatoskctl receipt --input -", error["error"])
                self.assertNotIn("private", output.getvalue())
                self.assertNotIn("Errno", output.getvalue())

    def test_receipt_from_stdin(self) -> None:
        output = io.StringIO()
        with (
            mock.patch("sys.stdin", buffer=io.BytesIO(self.request)),
            mock.patch.object(agent, "host_zone", return_value=timezone.utc),
            redirect_stdout(output),
        ):
            self.assertEqual(installer.main(["receipt", "--input", "-"]), 0)
        self.assertIn("Ratatosk checked", output.getvalue())

    def test_existing_brace_named_file_is_read(self) -> None:
        output = io.StringIO()
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.addCleanup(os.chdir, Path.cwd())
        os.chdir(directory.name)
        path = Path("{receipt}.json")
        path.write_bytes(self.request)
        with mock.patch.object(agent, "host_zone", return_value=timezone.utc), redirect_stdout(output):
            self.assertEqual(installer.main(["receipt", "--input", str(path)]), 0)
        self.assertIn("Ratatosk checked", output.getvalue())


class FinalNeedsTests(unittest.TestCase):
    def test_missing_or_indented_line(self) -> None:
        message = r"the comment must end with a 'Needs: \.\.\.' line at column 0"
        for body in ("", "Please review.", "Done.\n Needs: none"):
            with self.subTest(body=body), self.assertRaisesRegex(agent.Refused, message):
                agent._final_needs(body)

    def test_duplicate_lines_report_count(self) -> None:
        with self.assertRaisesRegex(agent.Refused, r"exactly one 'Needs:' line \(found 3\)"):
            agent._final_needs("Needs: review\nNeeds: build\nNeeds: none")

    def test_trailing_text(self) -> None:
        with self.assertRaisesRegex(agent.Refused, "the 'Needs:' line must be the final line of the comment"):
            agent._final_needs("Needs: review\n\nMore text.")

    def test_trailing_blank_lines_are_allowed(self) -> None:
        self.assertEqual(agent._final_needs("Done.\nNeeds: none\n\n"), "none")
