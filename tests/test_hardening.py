"""Offline regression tests for handoffs, file descriptors and input contracts."""

from __future__ import annotations

import fcntl
import io
import json
import os
import signal
import stat
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from ratatosk import agent, agent_linear, common, config, egress_proxy, installer, linear, tmux_format
from ratatosk.agent_linear import LinearAgentError
from tests.test_agent import ROOT, SESSION, WHEN, AgentTestCase

ME = "awaiting:builds@host-a"
PEER = "awaiting:ops@host-b"
OWNER = "awaiting:owner"
ISSUE = "ENG-1"
FIRST = ("2026-10-01", "a" * 64)
SECOND = ("2026-10-02", "b" * 64)


class LocalCase(AgentTestCase):
    def setUp(self):
        self.enterContext(patch.object(agent, "_now", lambda: WHEN))
        super().setUp()
        self.protocol_path = agent.protocol_state_path(self.state, self.repo)
        self.ledger_path = agent.ledger_path(self.state, self.repo)

    def read_version(self, version=FIRST, session=SESSION, when=WHEN):
        return agent.record_protocol_read(self.state, self.repo, session, installed=version,
                                          host_file=self.host_file, when=when)

    def close_scan(self, when=WHEN):
        return agent.scan(self.identity, self.linear, phase="close", details=False,
                          settings_path=self.settings, state_dir=self.state, session=SESSION,
                          when=when, installed_protocol=FIRST)


class ClearTests(LocalCase):
    def setUp(self):
        super().setUp()
        self.body_file = self.repo / "reply"
        self.body_file.write_text("Done.\nNeeds: none\n")
        self.fake.add_issue(ISSUE, labels=[ME, PEER])
        self.enterContext(patch.object(agent, "default_state_dir", lambda: self.state))
        self.enterContext(patch.object(agent, "load_identity", lambda cwd: self.identity))
        self.enterContext(patch.object(agent, "AgentLinear", lambda: self.linear))
        self.enterContext(patch.object(agent, "current_session", lambda: SESSION))
        self.enterContext(patch.object(agent, "READBACK_DELAYS", (0, 0, 0)))

    def invoke(self, owner=False):
        args = SimpleNamespace(command="clear", issue=ISSUE, owner=owner, body=str(self.body_file), json=True)
        with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
            status = agent.run(args)
        return status, out.getvalue() + err.getvalue()

    def peer_leaves(self):
        self.fake.op_RatatoskAgentLabelRemove({"id": "uuid-" + ISSUE,
                                               "labelId": self.fake.catalog[PEER]["id"]})

    def new_ask(self, when=WHEN + timedelta(seconds=1)):
        comment = self.fake.comment(ISSUE, "To: builds @ host-a\nNeeds: review the draft")
        comment["createdAt"] = agent._iso(when)

    def lost(self, change=None, owner=False):
        def after_commit():
            if change:
                change()
            raise LinearAgentError("response lost after removal")
        self.fake.on_remove = after_commit
        code, message = self.invoke(owner)
        self.assertEqual(code, 2, message)
        self.assertNotIn(OWNER if owner else ME, self.fake.names(ISSUE))
        self.assertEqual(self.operation()["state"], "posted")

    def operation(self):
        op, = self.ledger()["ops"].values()
        return op

    def assert_restored(self):
        status, message = self.invoke()
        self.assertEqual(status, 2, message)
        self.assertIn("restored " + ME, message)
        self.assertIn(ME, self.fake.names(ISSUE))
        self.assertEqual(self.operation()["state"], "posted")
        self.assertEqual(self.fake.mutations.count(("comment", ISSUE)), 1)

    def test_preflight_refusal_preserves_intent_without_remote_writes(self):
        for labels, owner in (([PEER], False), ([ME], True), ([ME], False), ([ME, OWNER], False)):
            with self.subTest(labels=labels, owner=owner):
                self.fake.add_issue(ISSUE, labels=labels)
                self.assertEqual(self.invoke(owner)[0], 1)
                self.assertEqual({op["state"] for op in self.ledger()["ops"].values()}, {"intent"})
                self.assertEqual(self.fake.mutations, [])

    def test_refused_clear_retry_sees_ask_before_onward_route(self):
        self.fake.add_issue(ISSUE, labels=[ME])
        code, message = self.invoke()
        self.assertEqual(code, 1)
        self.assertIn("Route the next step first", message)
        self.assertEqual(self.fake.mutations, [])
        self.new_ask(WHEN + timedelta(seconds=1))
        with patch.object(agent, "_now", lambda: WHEN + timedelta(seconds=2)):
            self.route(to=("ops @ host-b",), body="To: ops @ host-b\nNeeds: review the draft", needs="review")
        before = self.fake.mutations.copy()
        with patch.object(agent, "_now", lambda: WHEN + timedelta(seconds=4)):
            code, message = self.invoke()
        self.assertEqual(code, 1)
        self.assertIn("newer ask", message)
        self.assertEqual(before, self.fake.mutations)
        self.assertIn(ME, self.fake.names(ISSUE))
        clear, = (op for op in self.ledger()["ops"].values() if op["kind"] == "clear")
        self.assertEqual((clear["state"], clear["created"]), ("intent", agent._iso(WHEN)))

    def test_ask_in_first_millisecond_of_pending_route(self):
        self.fake.add_issue(ISSUE, labels=[ME])
        self.route(to=("ops @ host-b",), body="To: ops @ host-b\nNeeds: review the draft", needs="review")
        self.new_ask(WHEN)
        with patch.object(agent, "_now", lambda: WHEN + timedelta(seconds=1)):
            code, message = self.invoke()
        self.assertEqual(code, 1)
        self.assertIn("newer ask", message)
        self.assertIn(ME, self.fake.names(ISSUE))
        self.assertEqual(len(self.pending()), 1)

    def test_retry_after_unverified_comment_reuses_intent(self):
        create = self.linear.create_comment

        def lost_reply(issue_id, body):
            create(issue_id, body)
            self.fake.issues[ISSUE]["comments"][0]["createdAt"] = agent._iso(WHEN)
            raise LinearAgentError("response lost after posting")

        with patch.object(self.linear, "create_comment", lost_reply):
            self.assertEqual(self.invoke()[0], 2)
        self.assertEqual(self.operation()["state"], "intent")
        self.assertIsNone(self.operation()["comment"])
        code, message = self.invoke()
        self.assertEqual(code, 0, message)
        self.assertIs(json.loads(message)["comment_reused"], True)
        self.assertEqual(self.operation()["state"], "done")
        self.assertEqual(self.fake.mutations.count(("comment", ISSUE)), 1)

    def test_preflight_ask_in_clear_millisecond_preserves_intent(self):
        self.new_ask(WHEN)
        self.assertEqual(self.invoke()[0], 1)
        self.assertEqual(self.operation()["state"], "intent")
        self.assertEqual(self.fake.mutations, [])

    def test_clear_ignores_previous_millisecond_and_own_route(self):
        self.new_ask(WHEN - timedelta(milliseconds=1))
        self.route(to=("ops @ host-b",), needs="review",
                   body="builds @ host-a to ops @ host-b\nNeeds: review the draft")
        self.fake.issues[ISSUE]["comments"][-1]["createdAt"] = agent._iso(WHEN)
        code, message = self.invoke()
        self.assertEqual(code, 0, message)
        self.assertIs(json.loads(message)["comment_reused"], False)
        self.assertNotIn(ME, self.fake.names(ISSUE))

    def test_peer_leaves(self):
        self.fake.on_remove = self.peer_leaves
        self.assert_restored()

    def test_new_ask(self):
        self.fake.on_remove = self.new_ask
        self.assert_restored()

    def test_ask_in_clear_millisecond(self):
        self.fake.on_remove = lambda: self.new_ask(WHEN)
        self.assert_restored()

    def test_lost_reply_with_ask_in_clear_millisecond(self):
        self.lost(lambda: self.new_ask(WHEN))
        with patch.object(agent, "_now", lambda: WHEN + timedelta(seconds=4)):
            self.assert_restored()

    def test_restore_error(self):
        self.fake.on_remove = self.peer_leaves
        self.fake.fail_add.add(ME)
        code, message = self.invoke()
        self.assertEqual(code, 2)
        self.assertIn("could not be restored", message)
        self.assertNotIn(ME, self.fake.names(ISSUE))
        self.assertEqual(self.operation()["state"], "posted")

    def test_restore_unconfirmed(self):
        self.fake.on_remove = self.peer_leaves
        with patch.object(self.linear, "add_label", return_value=None):
            code, message = self.invoke()
        self.assertEqual(code, 2)
        self.assertIn("could not be restored", message)
        self.assertEqual(self.operation()["state"], "posted")

    def test_retry_after_peer_leaves(self):
        self.lost(self.peer_leaves)
        self.assert_restored()

    def test_retry_after_ask(self):
        self.lost(self.new_ask)
        self.assert_restored()

    def test_retry_restore_failed(self):
        self.lost(self.peer_leaves)
        self.fake.fail_add.add(ME)
        code, message = self.invoke()
        self.assertEqual(code, 2, message)
        self.assertIn("could not be restored", message)
        self.assertEqual(self.operation()["state"], "posted")
        self.fake.fail_add.clear()
        self.assert_restored()

    def test_retry_ask_read_unavailable(self):
        self.lost()
        with patch.object(self.linear, "comments_after", side_effect=LinearAgentError("unavailable")):
            code, message = self.invoke()
        self.assertEqual(code, 2, message)
        self.assertEqual(self.operation()["state"], "posted")
        self.assertEqual(self.invoke()[0], 0)
        self.assertEqual(self.fake.mutations.count(("comment", ISSUE)), 1)

    def test_retry_stable(self):
        self.lost()
        prior = self.fake.mutations.copy()
        code, message = self.invoke()
        self.assertEqual(code, 0, message)
        self.assertIs(json.loads(message)["comment_reused"], True)
        self.assertEqual(self.operation()["state"], "done")
        self.assertEqual(self.fake.mutations, prior)

    def test_owner_retry(self):
        self.fake.add_issue(ISSUE, labels=[ME, OWNER])
        self.lost(owner=True)
        prior = self.fake.mutations.copy()
        status, message = self.invoke(owner=True)
        self.assertEqual(status, 0, message)
        self.assertEqual(self.fake.names(ISSUE), {ME})
        self.assertEqual(self.operation()["state"], "done")
        self.assertEqual(self.fake.mutations, prior)

    def test_owner_retry_requires_caller_to_still_hold_issue(self):
        self.fake.add_issue(ISSUE, labels=[ME, PEER, OWNER])
        self.lost(owner=True)
        self.fake.op_RatatoskAgentLabelRemove({"id": "uuid-" + ISSUE, "labelId": self.fake.catalog[ME]["id"]})
        prior = self.fake.mutations.copy()
        self.assertEqual(self.invoke(owner=True)[0], 2)
        self.assertEqual(self.operation()["state"], "posted")
        self.assertEqual(self.fake.mutations, prior)

    def test_retry_resolve_failure_is_incomplete(self):
        self.lost(self.peer_leaves)
        with patch.object(self.linear, "resolve_label", side_effect=LinearAgentError("unavailable")):
            self.assertEqual(self.invoke()[0], 2)
        self.assertEqual(self.operation()["state"], "posted")
        self.assert_restored()

    def test_inbound_ask_line_endings(self):
        for separator in ("\r\n", "\r", "\u2028", "\u2029"):
            with self.subTest(separator=separator):
                self.fake.add_issue(ISSUE, labels=[ME, PEER])
                body = f"To: builds @ host-a{separator}Needs: review the draft"
                self.fake.comment(ISSUE, body)["createdAt"] = agent._iso(WHEN + timedelta(seconds=1))
                with self.assertRaisesRegex(agent.Refused, "newer ask"):
                    self.clear()

    def test_source_only(self):
        def outbound():
            note = self.fake.comment(ISSUE, "Source: builds @ host-a\nNeeds: ops @ host-b to review")
            note["createdAt"] = agent._iso(WHEN + timedelta(seconds=1))
        self.fake.on_remove = outbound
        self.assertEqual(self.invoke()[0], 0)
        self.assertEqual(self.fake.names(ISSUE), {PEER})


class StateTests(LocalCase):
    def test_concurrent_updates(self):
        keys = {"s" + str(i) for i in range(4)}
        start = threading.Barrier(len(keys), timeout=2)

        def writer(key):
            start.wait()
            agent.ledger_update(self.state, self.repo,
                                lambda data: data["stops"].update({key: agent._iso(WHEN)}))
            start.wait()
            self.assertIsNotNone(self.read_version(session=key))

        with ThreadPoolExecutor(max_workers=len(keys)) as pool:
            list(pool.map(writer, keys))
        for path, field in [(self.ledger_path, "stops"), (self.protocol_path, "sessions")]:
            self.assertEqual(set(json.loads(path.read_bytes())[field]), keys)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertTrue(path.with_suffix(".lock").is_file())
            self.assertNotEqual(path.stat().st_ino, path.with_suffix(".lock").stat().st_ino)

    def test_flock_held_through_rename(self):
        replace = os.replace
        observed = []

        def observe(src, dest):
            path = Path(dest)
            if path in (self.ledger_path, self.protocol_path):
                self.assertEqual(Path(src).parent, path.parent)
                with path.with_suffix(".lock").open("rb") as other:
                    with self.assertRaises(BlockingIOError):
                        fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
                observed.append(path)
            return replace(src, dest)

        with patch.object(os, "replace", observe):
            self.read_version()
            agent.ledger_update(self.state, self.repo,
                                lambda data: data["stops"].update({SESSION: agent._iso(WHEN)}))
        self.assertEqual(observed, [self.protocol_path, self.ledger_path])
        for path in observed:
            with path.with_suffix(".lock").open("rb") as other:
                fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_corrupt_state(self):
        for path in (self.ledger_path, self.protocol_path):
            path.parent.mkdir(parents=True)
            path.write_bytes(b'{"schema_version":')
        with self.assertRaises(agent.Incomplete):
            self.ledger()
        self.assertEqual(self.ledger_path.read_bytes(), b'{"schema_version":')
        self.assertTrue(self.read_version()["updated"])
        self.assertEqual(json.loads(self.protocol_path.read_bytes())["protocol_sha256"], FIRST[1])

    def test_expiry_compares_instants_across_utc_offsets(self):
        self.fake.add_issue(ISSUE)
        self.route()
        ledger = self.ledger()
        op, = ledger["ops"].values()
        op["created"] = "2026-10-06T10:00:00-04:00"
        ledger["stops"][SESSION] = "2026-10-06T14:00:00Z"
        self.ledger_path.write_text(json.dumps(ledger))
        boundary = WHEN + timedelta(days=7)
        self.assertIn(ISSUE, self.close_scan(boundary)["receipt"])
        frame = agent.frame(self.identity, state_dir=self.state, session=SESSION, ack=False, when=boundary)
        self.assertIn(ISSUE, frame["receipt"])
        self.assertEqual(self.ledger(), ledger)

    def test_invalid_ledger_timestamps_block_close_and_frame_without_changes(self):
        self.fake.add_issue(ISSUE)
        self.route()
        original = self.ledger_path.read_bytes()
        for field, stamp in (("created", None), ("created", 1), ("created", "2026-10-06"),
                             ("created", "2026-10-06T14:00:00"), ("created", "2026-02-30T14:00:00Z"),
                             ("stops", False), ("stops", "invalid")):
            with self.subTest(field=field, stamp=stamp):
                ledger = json.loads(original)
                op, = ledger["ops"].values()
                if field == "stops":
                    ledger["stops"][SESSION] = stamp
                elif stamp is None:
                    del op["created"]
                else:
                    op["created"] = stamp
                raw = json.dumps(ledger).encode()
                self.ledger_path.write_bytes(raw)
                with self.assertRaisesRegex(agent.Incomplete, "corrupt .*invalid ledger timestamp"):
                    self.close_scan()
                self.assertEqual(self.ledger_path.read_bytes(), raw)
                with self.assertRaisesRegex(agent.Incomplete, "corrupt .*invalid ledger timestamp"):
                    agent.frame(self.identity, state_dir=self.state, session=SESSION, ack=False, when=WHEN)
                self.assertEqual(self.ledger_path.read_bytes(), raw)
                self.assertFalse((self.state / "misses.log").exists())

    def test_read_and_ack(self):
        receipt = self.read_version()["receipt"]
        heading, detail = receipt.splitlines()
        self.assertEqual(len(heading), len(detail))
        self.assertIsNotNone(self.close_scan()["receipt"])
        self.assertEqual(self.stop(receipt), "")
        self.assertIsNone(self.read_version()["receipt"])

    def test_ack_preserves_newer_update(self):
        receipt = self.read_version()["receipt"]
        match = agent.has_trailing_protocol_update

        def match_then_update(message, expected):
            valid = match(message, expected)
            self.assertTrue(valid)
            self.assertTrue(self.read_version(SECOND, when=WHEN + timedelta(seconds=1))["updated"])
            return valid

        with patch.object(agent, "has_trailing_protocol_update", match_then_update):
            self.stop(receipt)
        current = agent.pending_protocol_update(self.state, self.repo, SESSION,
                                                now=WHEN + timedelta(seconds=2))
        self.assertIsNotNone(current, "ack of A consumed the newly queued B")
        self.assertEqual(current.protocol_sha256, SECOND[1])

    def test_retry_preserves_newer_update(self):
        self.assertIsNotNone(self.read_version()["receipt"])
        self.assertEqual(json.loads(self.stop())["decision"], "block")

        def missing_then_update(message, expected):
            self.assertTrue(self.read_version(SECOND, when=WHEN + timedelta(seconds=1))["updated"])
            return False

        with patch.object(agent, "has_trailing_protocol_update", missing_then_update):
            self.assertEqual(self.stop(retried=True), "")
        current = agent.pending_protocol_update(self.state, self.repo, SESSION,
                                                now=WHEN + timedelta(seconds=2))
        self.assertIsNotNone(current, "retry of A discarded B")
        self.assertEqual(current.protocol_sha256, SECOND[1])

    def test_protocol_update_retained_at_seven_days(self):
        self.read_version()
        update = agent.consume_protocol_update(self.state, self.repo, SESSION, now=WHEN + timedelta(days=7))
        self.assertEqual(update.protocol_sha256, FIRST[1])
        self.assertEqual(json.loads(self.protocol_path.read_bytes())["pending"], {})

    def test_ack_expired_update(self):
        self.assertTrue(self.read_version()["receipt"])
        result = agent.frame(self.identity, state_dir=self.state, session=SESSION, ack=True,
                             when=WHEN + timedelta(days=8))
        self.assertIsNone(result["receipt"])
        self.assertFalse(result["acknowledged"])
        self.assertEqual(json.loads(self.protocol_path.read_bytes())["pending"], {})

    def test_expired_operation_views(self):
        self.fake.add_issue(ISSUE)
        self.fake.add_issue("ENG-2")
        self.route(issue="ENG-2")
        self.fake.fail_comment = True
        with self.assertRaises(agent.Incomplete):
            self.route()
        self.assertTrue(agent.incomplete_ops(self.ledger(), SESSION))
        boundary = WHEN + timedelta(days=7)
        self.assertFalse(self.close_scan(boundary)["ok"])
        later = boundary + timedelta(milliseconds=1)
        before = self.ledger_path.read_bytes()
        close = self.close_scan(later)
        self.assertEqual(before, self.ledger_path.read_bytes())
        self.assertFalse((self.state / "misses.log").exists())
        self.assertNotIn("ENG-2", close["receipt"])
        frame = agent.frame(self.identity, state_dir=self.state, session=SESSION, ack=False, when=later)
        self.assertIsNone(frame["receipt"])
        self.assertEqual(self.ledger()["ops"], {})
        self.assertEqual(len((self.state / "misses.log").read_text().splitlines()), 2)
        self.assertEqual((close["ok"], frame["ok"]), (True, True))
        self.assertIn("checked", close["receipt"])

    def test_stop_retry_logs_once(self):
        self.fake.add_issue(ISSUE)
        self.route()
        self.assertEqual(json.loads(self.stop())["decision"], "block")
        self.assertEqual(self.stop(retried=True), "")
        self.assertEqual(self.stop(), "")
        self.assertEqual(len((self.state / "misses.log").read_text().splitlines()), 1)
        self.assertEqual(stat.S_IMODE((self.state / "misses.log").stat().st_mode), 0o600)
        self.assertFalse(self.pending())

    def test_settings_change_aborts(self):
        self.settings.write_bytes(b'{"value":1}')
        snapshot = agent._settings_snapshot
        reads = []

        def changed(path):
            if reads:
                path.write_bytes(b'{"value":2}')
            reads.append(path)
            return snapshot(path)

        with patch.object(agent, "_settings_snapshot", changed), patch.object(os, "replace") as replace:
            with self.assertRaises(agent.Refused):
                agent.install_hook(self.settings)
            replace.assert_not_called()
        self.assertEqual(self.settings.read_bytes(), b'{"value":2}')
        self.assertFalse(list(self.settings.parent.glob(".settings.*")))


def connection(items, more=False, cursor=None):
    return {"nodes": items, "pageInfo": {"hasNextPage": more, "endCursor": cursor}}


def issue(i, labels=(), state="started"):
    return {"identifier": f"QA-{i}", "team": {"id": "team"},
            "state": {"type": state, "name": state.title()},
            "labels": connection([{"name": name} for name in labels])}


class PaginationTests(unittest.TestCase):
    def scan(self, pages):
        responses = iter(pages)
        self.cursors = []

        def send(raw):
            self.cursors.append(json.loads(raw)["variables"]["after"])
            return json.dumps({"data": {"issues": next(responses)}}).encode()

        client = agent_linear.AgentLinear(transport=send)
        return client.scan(agent_linear.INBOUND_QUERY, {"label": "awaiting:qa@host-a"}, cap=1000)

    def test_ten_pages(self):
        def pages():
            for n in range(10):
                items = [issue(100 * n + j + 1) for j in range(100)]
                yield connection(items, n < 9, str(n))
        rows = self.scan(pages())
        self.assertEqual(len(rows), 1000)
        self.assertEqual(rows[-1]["identifier"], "QA-1000")
        self.assertEqual(self.cursors, [None] + [str(i) for i in range(9)])

    def test_page_errors(self):
        first = connection([issue(1)], True, "one")
        for pages in ([first, connection([issue(1)])], [connection([], True)],
                      [first, connection([issue(2)], True, "one")],
                      [{"nodes": []}], [{"pageInfo": {"hasNextPage": False}}]):
            with self.subTest(pages=pages), self.assertRaises(agent_linear.LinearAgentError):
                self.scan(pages)

    def test_issue_overflow(self):
        pages = [connection([issue(i + j + 1) for j in range(100)], True, str(i))
                 for i in range(0, 1000, 100)]
        with self.assertRaisesRegex(agent_linear.LinearAgentError, "1000"):
            self.scan(pages + [connection([issue(1001)])])

    def test_label_page(self):
        item = issue(1, [str(n) for n in range(250)])
        self.assertEqual(len(self.scan([connection([item])])), 1)
        item["labels"]["pageInfo"]["hasNextPage"] = True
        with self.assertRaisesRegex(agent_linear.LinearAgentError, "250"):
            self.scan([connection([item])])

    def test_multi_page_cursor_cycle(self):
        pages = [connection([], True, cursor) for cursor in ("c1", "c2", "c1")]
        with self.assertRaisesRegex(LinearAgentError, "cursor"):
            self.scan(pages)
        self.assertEqual(self.cursors, [None, "c1", "c2"])


class InputTests(unittest.TestCase):
    def test_config_schema_versions_reject_floats(self):
        path = Path(self.enterContext(tempfile.TemporaryDirectory())) / "config.json"
        for name, load in (("install-host", installer.load_install_manifest),
                           ("watcher", config.load_watcher_config),
                           ("reader-log", config.load_reader_config),
                           ("egress-proxy", egress_proxy.load_proxy_config)):
            data = json.loads((ROOT / "examples" / f"{name}.example.json").read_bytes())
            for version in (float(data["schema_version"]), True):
                with self.subTest(name=name, version=version):
                    path.write_text(json.dumps({**data, "schema_version": version}))
                    path.chmod(0o600)
                    with self.assertRaisesRegex(common.ConfigError, "schema version is unsupported"):
                        load(path)

    def test_body_byte_boundary(self):
        tail = "\r\nNeeds: review".encode()
        raw = b"x" * (agent.BODY_MAX_BYTES - len(tail) - 2) + "å".encode() + tail
        self.assertEqual(agent._final_needs(agent.read_body("-", io.BytesIO(raw))), "review")
        for data in (raw + b"x", b"\xff"):
            with self.assertRaises(agent.Refused):
                agent.read_body("-", io.BytesIO(data))
        for text in ("Needs: review\nmore", "Needs: review\nNeeds: again", "no request"):
            with self.assertRaises(agent.Refused):
                agent._final_needs(text)

    def test_strict_json_constants_and_depth(self):
        for value in (b"NaN", b"Infinity", b"-Infinity", b"[" * 12000 + b"]" * 12000):
            with self.subTest(value=value[:10]), self.assertRaisesRegex(common.DataError, "^invalid JSON$"):
                common.strict_json_bytes(b'{"value":' + value + b"}", max_bytes=32768)
        self.assertEqual(common.strict_json_bytes(b'"NaN"', max_bytes=5), "NaN")

    def test_body_rejects_unicode_line_separators_even_at_edges(self):
        for sep in ("\u2028", "\u2029"):
            for text in (f"Done{sep}Needs: none", f"{sep}Needs: none", f"Needs: none{sep}"):
                with self.subTest(text=text), self.assertRaises(agent.Refused):
                    agent.read_body("-", io.BytesIO(text.encode()))

    def test_layout_requires_integers_and_boolean_style(self):
        for value in (False, True, 1.0, "1"):
            with self.subTest(anchor=value), self.assertRaises(common.DataError):
                tmux_format.build_options(anchor=value)
            with self.subTest(min_width=value), self.assertRaises(common.DataError):
                tmux_format.build_options(anchor=1, min_width=value)
        for value in (0, 1, None, "false"):
            with self.subTest(bold=value), self.assertRaises(common.DataError):
                tmux_format.Style(bold=value).validate()
        for value in (True, False):
            tmux_format.Style(bold=value).validate()


class ConnectTests(unittest.TestCase):
    def parse(self, *headers, port="443"):
        config = egress_proxy.ProxyConfig(
            socket_path=Path("/tmp/unused.sock"), expected_client_uid=os.geteuid(),
            allowed_host="host-a", allowed_port=443, connect_timeout_seconds=2, idle_timeout_seconds=5,
            max_header_bytes=8192, max_client_hello_bytes=32768, max_tunnel_bytes=65536,
        )
        lines = [f"CONNECT HOST-A:{port} HTTP/1.1", *headers, "", "payload"]
        return egress_proxy.parse_connect_request("\r\n".join(lines).encode("ascii"), config)

    def test_optional_matching_host_preserves_remainder(self):
        self.assertEqual(self.parse(), b"payload")
        for host in ("host-a", "HOST-A:443", "\thost-A \t"):
            with self.subTest(host=host):
                self.assertEqual(self.parse(f"hOsT: {host}", "Other: ok"), b"payload")

    def test_rejects_noncanonical_port(self):
        for port in ("0443", "00443"):
            with self.subTest(port=port), self.assertRaises(egress_proxy.ProxyError):
                self.parse(port=port)

    def test_rejects_body_framing_and_duplicate_host(self):
        for header in ("Content-Length: 0", "tRaNsFeR-Encoding: chunked", "HOST: host-a:443"):
            with self.subTest(header=header), self.assertRaises(egress_proxy.ProxyError):
                self.parse("Host: host-a", header)

    def test_rejects_mismatched_host_or_port(self):
        for host in ("", "host-b", "host-a:80", "host-a:0443", "host-a:", "host-a, host-b"):
            with self.subTest(host=host), self.assertRaises(egress_proxy.ProxyError):
                self.parse("Host: " + host)


@contextmanager
def fifo_deadline():
    def timeout(*_args):
        raise AssertionError("FIFO operation blocked for one second")

    previous = signal.signal(signal.SIGALRM, timeout)
    signal.alarm(1)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


class DescriptorTests(LocalCase):
    def test_fifo_reads_return_without_a_writer(self):
        path = self.repo / "pipe"
        os.mkfifo(path)
        with fifo_deadline():
            with self.assertRaises(common.DataError):
                common.secure_read(path, max_bytes=1024, expected_uid=os.geteuid(),
                                   expected_gid=os.getegid(), expected_mode=0o600)
            with self.assertRaises(common.ConfigError):
                common.load_trusted_config(path)
            with self.assertRaises(linear.LinearError):
                linear.read_token(path)
            with self.assertRaises(agent.Refused):
                agent._read_json(path, 1024, "fixture")
            with self.assertRaises(agent.Refused):
                agent.read_body(str(path))
            with self.assertRaises(agent.Incomplete):
                agent._load_ledger(path)
            self.assertEqual(agent._load_protocol_state(path), agent._empty_protocol_state())
            with self.assertRaisesRegex(OSError, "single-link regular file"), agent._flock(path):
                self.fail("locked a FIFO")

    def test_log_fifo_returns_without_a_reader(self):
        self.state.mkdir()
        os.mkfifo(self.state / "misses.log")
        with fifo_deadline(), self.assertRaises(OSError):
            agent._log_miss(self.state, self.repo, "missing", [ISSUE])

    def test_settings_fifo_replaces_regular_file_after_lstat(self):
        self.settings.write_text("{}")
        original = self.settings.lstat()
        self.settings.unlink()
        os.mkfifo(self.settings)
        with patch.object(os, "lstat", return_value=original), fifo_deadline(), self.assertRaises(agent.Refused):
            agent._settings_snapshot(self.settings)

    def test_hook_detection_requires_bounded_single_link_regular_file(self):
        agent.install_hook(self.settings)
        self.assertTrue(agent.hook_installed(self.settings))
        original = self.settings.with_suffix(".original")
        self.settings.rename(original)
        for link in (self.settings.symlink_to, self.settings.hardlink_to):
            with self.subTest(link=link.__name__):
                link(original)
                try:
                    self.assertFalse(agent.hook_installed(self.settings))
                finally:
                    self.settings.unlink()
        os.mkfifo(self.settings)
        with fifo_deadline():
            self.assertFalse(agent.hook_installed(self.settings))
        self.settings.unlink()
        self.settings.write_bytes(original.read_bytes() + b" " * agent.SETTINGS_MAX_BYTES)
        self.assertFalse(agent.hook_installed(self.settings))

    def test_body_rejects_directory_and_symlink(self):
        path = self.repo / "body"
        path.symlink_to(self.host_file)
        for source in (self.repo, path):
            with self.subTest(source=source), self.assertRaises(agent.Refused):
                agent.read_body(str(source))

    def check_links(self, path, operation, error):
        original = path.with_suffix(".original")
        path.rename(original)
        before = original.read_bytes()
        for link in (path.symlink_to, path.hardlink_to):
            with self.subTest(path=path.name, link=link.__name__):
                link(original)
                try:
                    with self.assertRaises(error):
                        operation()
                    self.assertEqual(original.read_bytes(), before)
                finally:
                    path.unlink()
        original.rename(path)

    def test_linked_inputs_are_refused(self):
        self.settings.write_text("{}")
        self.check_links(self.settings, lambda: agent._settings_snapshot(self.settings), agent.Refused)
        self.check_links(self.repo / ".ratatosk.json",
                         lambda: agent.load_identity(self.repo, self.host_file), agent.Refused)

    def test_linked_ledger_lock_and_log_are_refused(self):
        agent.ledger_update(self.state, self.repo,
                            lambda ledger: ledger["stops"].update({SESSION: agent._iso(WHEN)}))
        self.check_links(self.ledger_path, self.ledger, agent.Incomplete)
        self.check_links(self.ledger_path.with_suffix(".lock"), self.ledger, OSError)
        log = self.state / "misses.log"
        log.write_text("unchanged\n")
        self.check_links(log, lambda: agent._log_miss(self.state, self.repo, "missing", [ISSUE]), OSError)

    def test_linked_protocol_state_is_ignored(self):
        self.read_version()
        self.assertIn(SESSION, agent._load_protocol_state(self.protocol_path)["pending"])
        original = self.protocol_path.with_suffix(".original")
        self.protocol_path.rename(original)
        for link in (self.protocol_path.symlink_to, self.protocol_path.hardlink_to):
            with self.subTest(link=link.__name__):
                link(original)
                self.assertEqual(agent._load_protocol_state(self.protocol_path), agent._empty_protocol_state())
                self.protocol_path.unlink()

    def test_schema_version_must_be_an_integer(self):
        for path in (self.host_file, self.repo / ".ratatosk.json"):
            original = path.read_bytes()
            for version in (True, 1.0):
                with self.subTest(path=path.name, version=version), self.assertRaises(agent.Refused):
                    path.write_text(json.dumps({**json.loads(original), "schema_version": version}))
                    agent.load_identity(self.repo, self.host_file)
            path.write_bytes(original)
        self.read_version()
        protocol = json.loads(self.protocol_path.read_bytes())
        self.ledger_path.parent.mkdir(parents=True, exist_ok=True)
        ledger = self.ledger()
        for version in (True, 1.0):
            with self.subTest(version=version):
                self.ledger_path.write_text(json.dumps({**ledger, "schema_version": version}))
                with self.assertRaises(agent.Incomplete):
                    self.ledger()
                self.protocol_path.write_text(json.dumps({**protocol, "schema_version": version}))
                self.assertEqual(agent._load_protocol_state(self.protocol_path), agent._empty_protocol_state())


class BackupTests(unittest.TestCase):
    def setUp(self):
        base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.root = base / "target"
        self.root.mkdir()
        self.source = self.root / "artifact"
        self.source.write_bytes(b"old")
        self.source.chmod(0o644)
        self.rollback = base / "rollback"
        self.manifest = base / "manifest.json"
        self.manifest.write_bytes(b"{}")
        artifact = installer.Artifact(Path("/artifact"), b"new", 0o644, "user", "group")
        self.enterContext(patch.object(installer, "load_install_manifest", return_value={}))
        self.enterContext(patch.object(installer, "render_artifacts", return_value=[artifact]))

    def test_backup_is_private_and_records_original_mode(self):
        installer.apply_plan(self.manifest, self.root, self.rollback)
        backup = self.rollback / "artifact"
        self.assertEqual(backup.read_bytes(), b"old")
        self.assertEqual(stat.S_IMODE(backup.stat().st_mode), 0o600)
        inventory = json.loads((self.rollback / "rollback.json").read_bytes())
        self.assertEqual(inventory["replaced_file_metadata"][0]["mode"], "0644")
        self.assertEqual(self.source.read_bytes(), b"new")

    def test_backup_rechecks_source_after_preflight(self):
        action = installer._artifact_action
        original = self.root / "prior"

        def replace_after_check(root, artifact):
            result = action(root, artifact)
            self.assertEqual(result, "update")
            self.source.rename(original)
            if kind == "symlink":
                self.source.symlink_to(original)
            elif kind == "hardlink":
                self.source.hardlink_to(original)
            elif kind == "fifo":
                os.mkfifo(self.source)
            else:
                with self.source.open("wb") as handle:
                    handle.truncate(installer.MAX_EXISTING_ARTIFACT_BYTES + 1)
            return result

        for kind in ("symlink", "hardlink", "fifo", "oversize"):
            rollback = self.rollback / kind
            with self.subTest(kind=kind), patch.object(installer, "_artifact_action", replace_after_check):
                try:
                    with fifo_deadline(), self.assertRaises(common.ConfigError):
                        installer.apply_plan(self.manifest, self.root, rollback)
                    self.assertFalse((rollback / "artifact").exists())
                    self.assertEqual(original.read_bytes(), b"old")
                finally:
                    if original.exists():
                        self.source.unlink(missing_ok=True)
                        original.rename(self.source)
