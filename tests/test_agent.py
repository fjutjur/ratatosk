from __future__ import annotations

import io
import json
import os
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from ratatosk import agent
from ratatosk.agent import Incomplete, Refused
from ratatosk.agent_linear import AgentLinear, LinearAgentError
from ratatosk.protocol import turn_end_stanza


WHEN = datetime(2026, 10, 6, 14, 0, 0, tzinfo=timezone.utc)
ROOT = Path(__file__).resolve().parents[1]
SESSION = "session-a"
ENDPOINTS = ["automations@host-a", "builds@host-a", "sysadmin@host-a", "ops@host-b"]


def _at(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


class FakeLinear:
    """Stateful stand-in for the Linear GraphQL API, keyed by operation name."""

    def __init__(self) -> None:
        self.catalog = {
            name: {"id": f"label-{index}", "name": name, "team": None}
            for index, name in enumerate(
                (
                    "awaiting:builds@host-a",
                    "awaiting:automations@host-a",
                    "awaiting:sysadmin@host-a",
                    "awaiting:ops@host-b",
                    "awaiting:retired@host-a",
                    "awaiting:owner",
                    "ratatosk:tracked",
                )
            )
        }
        self.issues: dict[str, dict] = {}
        self.mutations: list[tuple[str, str]] = []
        self.fail_add: set[str] = set()
        self.fail_comment = False
        self.extra_pages = 0
        self.on_remove = None
        self.override: dict[str, dict] = {}

    def add_issue(self, identifier: str, labels=(), state="started", team="ENG", title="Work") -> None:
        self.issues[identifier] = {
            "id": f"uuid-{identifier}",
            "identifier": identifier,
            "title": title,
            "team": {"id": f"team-{team}", "key": team},
            "state": {"type": state, "name": state.title()},
            "labels": [dict(self.catalog[name]) for name in labels],
            "comments": [],
        }

    def names(self, identifier: str) -> set[str]:
        return {label["name"] for label in self.issues[identifier]["labels"]}

    def comment(self, identifier: str, body: str) -> dict:
        issue = self.issues[identifier]
        stamp = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        comment = {"id": f"comment-{sum(len(i['comments']) for i in self.issues.values()) + 1}",
                   "body": body, "createdAt": stamp}
        issue["comments"].append(comment)
        return comment

    def _by_uuid(self, uuid: str) -> dict:
        return next(issue for issue in self.issues.values() if issue["id"] == uuid)

    def _issue_node(self, issue: dict) -> dict:
        return {
            "id": issue["id"],
            "identifier": issue["identifier"],
            "title": issue["title"],
            "team": issue["team"],
            "state": issue["state"],
            "labels": {
                "nodes": [{"id": l["id"], "name": l["name"]} for l in issue["labels"]],
                "pageInfo": {"hasNextPage": False},
            },
        }

    def __call__(self, payload: bytes) -> bytes:
        request = json.loads(payload)
        query, variables = request["query"], request["variables"]
        operation = query.split("(")[0].split()[-1]
        if operation in self.override:
            return json.dumps(self.override[operation]).encode()
        data = getattr(self, "op_" + operation)(variables)
        return json.dumps({"data": data}).encode()

    def op_RatatoskAgentIssue(self, v):
        identifier = f"{v['key']}-{int(v['number'])}"
        issue = self.issues.get(identifier)
        return {"issues": {"nodes": [self._issue_node(issue)] if issue else []}}

    def op_RatatoskAgentOwnComment(self, v):
        issue = self._by_uuid(v["id"])
        nodes = [c for c in issue["comments"] if c["body"] == v["body"] and _at(c["createdAt"]) >= _at(v["since"])]
        return {"issue": {"comments": {"nodes": nodes}}}

    def op_RatatoskAgentCommentsAfter(self, v):
        issue = self._by_uuid(v["id"])
        nodes = [c for c in issue["comments"] if _at(c["createdAt"]) > _at(v["after"])]
        return {"issue": {"comments": {"nodes": nodes, "pageInfo": {"hasNextPage": False}}}}

    def op_RatatoskAgentComment(self, v):
        for issue in self.issues.values():
            for comment in issue["comments"]:
                if comment["id"] == v["id"]:
                    return {"comment": {**comment, "issue": {"id": issue["id"]}}}
        return {"comment": None}

    def op_RatatoskAgentCommentCreate(self, v):
        if self.fail_comment:
            return {"commentCreate": {"success": False, "comment": None}}
        issue = self._by_uuid(v["issueId"])
        comment = self.comment(issue["identifier"], v["body"])
        self.mutations.append(("comment", issue["identifier"]))
        return {"commentCreate": {"success": True, "comment": {**comment, "issue": {"id": issue["id"]}}}}

    def op_RatatoskAgentLabel(self, v):
        label = self.catalog.get(v["name"])
        return {"issueLabels": {"nodes": [label] if label else [], "pageInfo": {"hasNextPage": False}}}

    def op_RatatoskAgentLabelAdd(self, v):
        label = next(l for l in self.catalog.values() if l["id"] == v["labelId"])
        if label["name"] in self.fail_add:
            return {"issueAddLabel": {"success": False}}
        issue = self._by_uuid(v["id"])
        if label["name"] not in self.names(issue["identifier"]):
            issue["labels"].append(dict(label))
        self.mutations.append(("add", label["name"]))
        return {"issueAddLabel": {"success": True}}

    def op_RatatoskAgentLabelRemove(self, v):
        issue = self._by_uuid(v["id"])
        issue["labels"] = [l for l in issue["labels"] if l["id"] != v["labelId"]]
        self.mutations.append(("remove", v["labelId"]))
        if self.on_remove:
            hook, self.on_remove = self.on_remove, None
            hook()
        return {"issueRemoveLabel": {"success": True}}

    def _page(self, nodes, after):
        if self.extra_pages and after is None:
            return {"issues": {"nodes": nodes, "pageInfo": {"hasNextPage": True, "endCursor": None}}}
        return {"issues": {"nodes": nodes, "pageInfo": {"hasNextPage": False, "endCursor": None}}}

    def op_RatatoskAgentInbound(self, v):
        nodes = [self._issue_node(i) for i in self.issues.values() if v["label"] in self.names(i["identifier"])]
        return self._page(nodes, v.get("after"))

    def op_RatatoskAgentTracked(self, v):
        nodes = [
            self._issue_node(i)
            for i in self.issues.values()
            if i["team"]["key"] in v["teams"]
            and v["label"] in self.names(i["identifier"])
            and i["state"]["type"] not in {"completed", "canceled"}
        ]
        return self._page(nodes, v.get("after"))


ROUTE_BODY = "To: automations @ host-a\n\nPlease install the relay.\n\nNeeds: automations @ host-a installs the relay."


class AgentTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        base = Path(self.temporary.name)
        self.repo = base / "repo"
        (self.repo / "sub").mkdir(parents=True)
        (self.repo / ".ratatosk.json").write_text(
            json.dumps({"schema_version": 1, "endpoints": {"host-a": "builds@host-a"}, "linear_teams": ["ENG"]})
        )
        self.host_file = base / "host.json"
        self.host_file.write_text(json.dumps(
            {"schema_version": 1, "host": "host-a", "label_prefix": "awaiting:", "endpoints": ENDPOINTS,
             "display_time_zone": "Europe/Oslo"}
        ))
        self.state = base / "state"
        self.settings = base / "settings.json"
        self.identity = agent.load_identity(self.repo / "sub", self.host_file)
        self.fake = FakeLinear()
        self.linear = AgentLinear(transport=self.fake)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def route(self, issue="ENG-1", to=("automations @ host-a",), needs="install the relay", body=ROUTE_BODY,
              session=SESSION):
        return agent.route(
            self.identity,
            self.linear,
            issue=issue,
            recipients=list(to),
            needs=needs,
            body=body,
            state_dir=self.state,
            session=session,
            sleep=lambda _s: None,
            when=WHEN,
        )

    def clear(self, issue="ENG-1", body="Done: installed.\n\nNeeds: none", owner=False, session=SESSION):
        return agent.clear(self.identity, self.linear, issue=issue, body=body, state_dir=self.state,
                           owner=owner, session=session, sleep=lambda _s: None)

    def rung(self, *marks, session=SESSION):
        return agent.frame(self.identity, state_dir=self.state, session=session, ack=False,
                           rung=list(marks), when=WHEN)

    def ledger(self) -> dict:
        return agent.ledger_read(self.state, self.repo.resolve())

    def pending(self, session=SESSION):
        return agent.pending_routes(self.ledger(), session)

    def stop(self, message="", retried=False, cwd=None, session=SESSION):
        raw = json.dumps({
            "cwd": str(cwd or self.repo / "sub"),
            "last_assistant_message": message,
            "stop_hook_active": retried,
            "session_id": session,
        }).encode()
        return agent.claude_stop(raw, state_dir=self.state, when=WHEN, host_file=self.host_file)


class RouteTests(AgentTestCase):
    def test_route_posts_labels_and_prints_frame(self) -> None:
        self.fake.add_issue("ENG-1")
        result = self.route()
        self.assertEqual(
            result["receipt"],
            "┌─ Ratatosk routed ∙ 2026-10-06 16:00:00 CEST (14:00:00 UTC)\n"
            "└──» automations @ host-a | issue: ENG-1 | needs: install the relay ─┐",
        )
        self.assertEqual(self.fake.names("ENG-1"), {"awaiting:automations@host-a", "ratatosk:tracked"})
        self.assertEqual(len(self.pending()), 1)

    def test_tracked_label_lands_before_the_comment(self) -> None:
        self.fake.add_issue("ENG-1")
        self.route()
        self.assertEqual(self.fake.mutations[:2], [("add", "ratatosk:tracked"), ("comment", "ENG-1")])

    def test_rerun_reuses_comment_within_one_operation(self) -> None:
        self.fake.add_issue("ENG-1")
        self.route()
        second = self.route()
        self.assertTrue(second["comment_reused"])
        self.assertEqual(len(self.fake.issues["ENG-1"]["comments"]), 1)
        self.assertEqual(len(self.pending()), 1)

    def test_identical_ask_after_acknowledgement_is_a_new_comment(self) -> None:
        # Reuse is scoped to one operation, not all history.
        self.fake.add_issue("ENG-1")
        frame = self.route()["receipt"]
        self.assertEqual(self.stop("Routed.\n\n" + frame), "")
        again = self.route()
        self.assertFalse(again["comment_reused"])
        self.assertEqual(len(self.fake.issues["ENG-1"]["comments"]), 2)

    def test_two_asks_to_one_team_keep_both_rows(self) -> None:
        # Operations are keyed by ask, not by (issue, recipient).
        self.fake.add_issue("ENG-1")
        self.route()
        result = self.route(needs="deploy the service",
                            body="To: automations @ host-a\n\nDeploy it.\n\nNeeds: automations @ host-a deploys it.")
        self.assertIn("install the relay", result["receipt"])
        self.assertIn("deploy the service", result["receipt"])
        self.assertEqual(len(self.pending()), 2)

    def test_route_asks_the_agent_to_ring_a_recipient_on_this_host(self) -> None:
        self.fake.add_issue("ENG-1")
        result = self.route()
        self.assertEqual(
            result["doorbell"],
            {"to": ["automations @ host-a"], "message": "Ratatosk doorbell: ENG-1 from builds @ host-a. Run ratatoskctl scan --live; this rings for ENG-1 only."},
        )
        self.assertEqual(
            agent.ring_lines(result["doorbell"], "ENG-1"),
            [
                "Ring automations @ host-a now: send the line below to its one live session with your runtime's "
                "session message (Claude Code: SendMessage), then run: ratatoskctl frame --rung ENG-1. "
                "No reachable session, or several for one team: do neither, and do not report a missing session. "
                "Do not ring from a turn that a doorbell started.",
                "Ratatosk doorbell: ENG-1 from builds @ host-a. Run ratatoskctl scan --live; this rings for ENG-1 only.",
            ],
        )
        # Nothing is rung yet, so the row is the plain route line.
        self.assertIn("└──» automations @ host-a | issue: ENG-1", result["receipt"])

    def test_cli_prints_the_ring_request_above_the_frame(self) -> None:
        self.fake.add_issue("ENG-1")
        args = SimpleNamespace(command="route", issue="ENG-1", to=["automations @ host-a"],
                               needs="install the relay", body="-", json=False)
        out = io.StringIO()
        with mock.patch.object(agent, "load_identity", return_value=self.identity), \
                mock.patch.object(agent, "AgentLinear", return_value=self.linear), \
                mock.patch.object(agent, "read_body", return_value=ROUTE_BODY), \
                mock.patch.object(agent, "default_state_dir", return_value=self.state), \
                mock.patch.object(agent, "current_session", return_value=SESSION), \
                redirect_stdout(out):
            self.assertEqual(agent.run(args), 0)
        lines = out.getvalue().splitlines()
        self.assertTrue(lines[0].startswith("Ring automations @ host-a now: "))
        self.assertEqual(lines[1], "Ratatosk doorbell: ENG-1 from builds @ host-a. Run ratatoskctl scan --live; this rings for ENG-1 only.")
        self.assertTrue(lines[2].startswith("┌─ Ratatosk routed ∙ "))
        self.assertEqual(lines[-1], "└──» automations @ host-a | issue: ENG-1 | needs: install the relay ─┐")
        self.assertEqual(len(lines), 4)

    def test_a_runtime_without_session_messages_never_hears_of_a_ring(self) -> None:
        # Codex and other runtimes carry no Claude Code session: the output is the frame alone.
        self.fake.add_issue("ENG-1")
        result = self.route(session="")
        self.assertIsNone(result["doorbell"])
        self.assertEqual(agent.ring_lines(result["doorbell"], "ENG-1"), [])
        self.assertEqual(len(result["receipt"].splitlines()), 2)
        with self.assertRaises(Refused) as caught:
            self.rung("ENG-1", session="")
        self.assertIn("complete without one", str(caught.exception))
        self.assertFalse(any(row.rung for row in self.pending("")))

    def test_no_ring_request_for_the_owner_or_another_host(self) -> None:
        self.fake.add_issue("ENG-1")
        owner = self.route(to=("owner",), needs="choose the hook placement",
                           body="To: owner\n\nPick one.\n\nNeeds: owner chooses the hook placement.")
        self.assertIsNone(owner["doorbell"])
        self.assertEqual(agent.ring_lines(owner["doorbell"], "ENG-1"), [])
        self.fake.add_issue("ENG-2")
        mixed = self.route(
            issue="ENG-2", to=("ops @ host-b", "automations @ host-a", "sysadmin @ host-a"), needs="check the relay",
            body="To: ops @ host-b, automations @ host-a, sysadmin @ host-a\n\nNeeds: each team checks the relay.",
        )
        self.assertEqual(mixed["doorbell"]["to"], ["automations @ host-a", "sysadmin @ host-a"])
        self.assertEqual(
            agent.ring_lines(mixed["doorbell"], "ENG-2")[0],
            "Ring automations @ host-a, sysadmin @ host-a now: send the line below to each team's one live session "
            "with your runtime's session message (Claude Code: SendMessage), "
            "then run for each team reached: ratatoskctl frame --rung ENG-2:automations@host-a. "
            "No reachable session, or several for one team: do neither, and do not report a missing session. "
            "Do not ring from a turn that a doorbell started.",
        )
        self.fake.add_issue("ENG-3")
        away = self.route(issue="ENG-3", to=("ops @ host-b",), needs="check the relay",
                          body="To: ops @ host-b\n\nNeeds: ops @ host-b checks the relay.")
        self.assertIsNone(away["doorbell"])

    def test_unringable_endpoints_receive_no_doorbell_and_cannot_be_marked_rung(self) -> None:
        self.host_file.write_text(json.dumps(
            {"schema_version": 1, "host": "host-a", "label_prefix": "awaiting:", "endpoints": ENDPOINTS,
             "unringable_endpoints": ["sysadmin@host-a"], "display_time_zone": "Europe/Oslo"}
        ))
        self.identity = agent.load_identity(self.repo / "sub", self.host_file)

        # A route solely to an unringable team prints the frame alone, with no ring prompt.
        self.fake.add_issue("ENG-1")
        sysadmin_only = self.route(
            issue="ENG-1", to=("sysadmin @ host-a",), needs="install 2.1.0",
            body="Host: host-a\nTo: sysadmin @ host-a\n\nNeeds: sysadmin @ host-a installs 2.1.0.",
        )
        self.assertIsNone(sysadmin_only["doorbell"])
        self.assertEqual(agent.ring_lines(sysadmin_only["doorbell"], "ENG-1"), [])
        with self.assertRaisesRegex(Refused, "ringable team"):
            self.rung("ENG-1")
        with self.assertRaisesRegex(Refused, "unringable on host-a"):
            self.rung("ENG-1:sysadmin@host-a")

        # When paired with one ringable team on this host, only the ringable team is offered,
        # and bare --rung ISSUE is unambiguous.
        self.fake.add_issue("ENG-2")
        mixed = self.route(
            issue="ENG-2", to=("automations @ host-a", "sysadmin @ host-a"), needs="check the relay",
            body="To: automations @ host-a, sysadmin @ host-a\n\nNeeds: each team checks the relay.",
        )
        self.assertEqual(mixed["doorbell"]["to"], ["automations @ host-a"])
        self.assertIn("--rung ENG-2.", agent.ring_lines(mixed["doorbell"], "ENG-2")[0])
        with self.assertRaisesRegex(Refused, "unringable on host-a"):
            self.rung("ENG-2:sysadmin@host-a")
        rung = self.rung("ENG-2")["receipt"].splitlines()
        self.assertEqual(
            rung[1:],
            [
                "├──» sysadmin @ host-a | issue: ENG-1 | needs: install 2.1.0",
                "├─»» automations @ host-a | issue: ENG-2 | needs: check the relay",
                "└──» sysadmin @ host-a | issue: ENG-2 | needs: check the relay ─┐",
            ],
        )

    def test_rerun_of_a_verified_route_asks_for_no_second_ring_and_keeps_the_mark(self) -> None:
        self.fake.add_issue("ENG-1")
        self.assertIsNotNone(self.route()["doorbell"])
        self.rung("ENG-1")
        again = self.route()
        self.assertIsNone(again["doorbell"])
        self.assertIn("└─»» automations @ host-a | issue: ENG-1", again["receipt"])

    def test_resumed_incomplete_route_still_offers_its_doorbell(self) -> None:
        self.fake.add_issue("ENG-1")
        self.fake.fail_add = {"awaiting:automations@host-a"}
        with self.assertRaises(Incomplete):
            self.route()
        self.fake.fail_add = set()
        self.assertEqual(self.route()["doorbell"]["to"], ["automations @ host-a"])

    def test_present_label_still_routes(self) -> None:
        self.fake.add_issue("ENG-1", labels=("awaiting:automations@host-a", "ratatosk:tracked"))
        result = self.route()
        self.assertEqual(result["labels_added"], [])
        self.assertIn("Ratatosk routed", result["receipt"])
        self.assertEqual(self.fake.mutations, [("comment", "ENG-1")])

    def test_owner_alone_pairs_with_sender(self) -> None:
        self.fake.add_issue("ENG-1")
        result = self.route(to=("owner",), needs="choose the hook placement",
                            body="To: owner\n\nPick one.\n\nNeeds: owner chooses the hook placement.")
        self.assertIn("├──» owner | issue: ENG-1 | needs: choose the hook placement", result["receipt"])
        self.assertIn("└──» builds @ host-a | issue: ENG-1 | needs: " + agent.SELF_NEEDS, result["receipt"])
        self.assertEqual(
            self.fake.names("ENG-1"),
            {"awaiting:owner", "awaiting:builds@host-a", "ratatosk:tracked"},
        )

    def test_owner_with_other_team_does_not_add_sender(self) -> None:
        self.fake.add_issue("ENG-1")
        self.route(to=("owner", "automations@host-a"),
                   body="To: owner, automations @ host-a\n\nNeeds: owner decides.")
        self.assertNotIn("awaiting:builds@host-a", self.fake.names("ENG-1"))

    def test_invalid_bodies_are_refused_before_any_write(self) -> None:
        self.fake.add_issue("ENG-1")
        for body in (
            "To: automations @ host-a\n\nNo needs line.",
            "To: automations @ host-a\n\nNeeds: none",
            "To: automations @ host-a\nNeeds: a\nNeeds: b",
            "To: automations @ host-a\nNeeds: act\n\nTrailing text after the needs line.",
            "To: someone else\n\nNeeds: act.",
        ):
            with self.subTest(body=body), self.assertRaises(Refused):
                self.route(body=body)
        self.assertEqual(self.fake.mutations, [])

    def test_unregistered_recipient_is_refused(self) -> None:
        self.fake.add_issue("ENG-1")
        with self.assertRaises(Refused):
            self.route(to=("retired @ host-a",), body="To: retired @ host-a\n\nNeeds: retired @ host-a acts.")
        self.assertEqual(self.fake.mutations, [])

    def test_frame_unsafe_needs_is_refused(self) -> None:
        self.fake.add_issue("ENG-1")
        for needs in ("a | b", "line\nbreak", ""):
            with self.subTest(needs=needs), self.assertRaises(Refused):
                self.route(needs=needs)
        self.assertEqual(self.fake.mutations, [])

    def test_missing_label_is_refused_before_posting(self) -> None:
        # Every label resolves before the ask becomes visible.
        self.fake.add_issue("ENG-1")
        del self.fake.catalog["awaiting:automations@host-a"]
        with self.assertRaises(Refused):
            self.route()
        self.assertEqual(self.fake.mutations, [])
        self.assertEqual(self.fake.issues["ENG-1"]["comments"], [])

    def test_label_failure_is_incomplete_and_reported(self) -> None:
        self.fake.add_issue("ENG-1")
        self.fake.fail_add = {"awaiting:automations@host-a"}
        with self.assertRaises(Incomplete) as caught:
            self.route()
        self.assertIn("resumes this operation", str(caught.exception))
        self.assertEqual(self.pending(), ())
        self.assertIn("ratatosk:tracked", self.fake.names("ENG-1"))
        reason = json.loads(self.stop("Done."))["reason"]
        self.assertIn("incomplete", reason)
        self.assertIn("ENG-1", reason)
        self.fake.fail_add = set()
        result = self.route()
        self.assertTrue(result["comment_reused"])
        self.assertEqual(len(self.fake.issues["ENG-1"]["comments"]), 1)

    def test_comment_failure_leaves_tracked_issue_visible_as_orphan(self) -> None:
        self.fake.add_issue("ENG-1")
        self.fake.fail_comment = True
        with self.assertRaises(Incomplete):
            self.route()
        self.assertEqual(self.fake.names("ENG-1"), {"ratatosk:tracked"})
        closed = agent.scan(self.identity, self.linear, phase="close", details=False, state_dir=self.state,
                            settings_path=self.settings, session=SESSION, when=WHEN)
        self.assertEqual(closed["orphans"], ["ENG-1"])
        self.assertFalse(closed["ok"])
        self.assertIsNone(closed["receipt"])

    def test_too_many_routes_refused_before_any_write(self) -> None:
        # The combined frame is validated before mutations.
        self.fake.add_issue("ENG-1")
        with mock.patch.object(agent, "MAX_ROUTES", 1):
            self.route()
            mutations = list(self.fake.mutations)
            with self.assertRaises(Refused):
                self.route(needs="deploy", body="To: automations @ host-a\n\nNeeds: automations @ host-a deploys.")
        self.assertEqual(self.fake.mutations, mutations)
        self.assertEqual(len(self.pending()), 1)


class ClearTests(AgentTestCase):
    def test_clear_refuses_to_orphan_an_open_issue(self) -> None:
        self.fake.add_issue("ENG-1", labels=("awaiting:builds@host-a", "awaiting:owner", "ratatosk:tracked"))
        with self.assertRaises(Refused):
            self.clear()
        self.assertIn("awaiting:builds@host-a", self.fake.names("ENG-1"))

    def test_clear_allowed_when_another_team_holds(self) -> None:
        self.fake.add_issue("ENG-1", labels=("awaiting:builds@host-a", "awaiting:sysadmin@host-a"))
        result = self.clear()
        self.assertEqual(self.fake.names("ENG-1"), {"awaiting:sysadmin@host-a"})
        self.assertIn("now held by: sysadmin@host-a", result["summary"])

    def test_peer_host_endpoint_holds(self) -> None:
        self.fake.add_issue("ENG-1", labels=("awaiting:builds@host-a", "awaiting:ops@host-b"))
        self.clear()
        self.assertEqual(self.fake.names("ENG-1"), {"awaiting:ops@host-b"})

    def test_unregistered_endpoint_is_not_a_holder(self) -> None:
        self.fake.add_issue("ENG-1", labels=("awaiting:builds@host-a", "awaiting:retired@host-a"))
        with self.assertRaises(Refused):
            self.clear()
        self.assertIn("awaiting:builds@host-a", self.fake.names("ENG-1"))

    def test_clear_allowed_on_finished_issue(self) -> None:
        for state in ("completed", "canceled"):
            identifier = f"ENG-{2 if state == 'completed' else 3}"
            self.fake.add_issue(identifier, labels=("awaiting:builds@host-a",), state=state)
            self.clear(issue=identifier)
            self.assertEqual(self.fake.names(identifier), set())

    def test_owner_never_left_alone_even_when_finished(self) -> None:
        self.fake.add_issue("ENG-1", labels=("awaiting:builds@host-a", "awaiting:owner"), state="completed")
        with self.assertRaises(Refused) as caught:
            self.clear()
        self.assertIn("clear --owner", str(caught.exception))
        self.clear(body="Owner answered: ship it.\n\nNeeds: none", owner=True)
        self.assertEqual(self.fake.names("ENG-1"), {"awaiting:builds@host-a"})
        self.clear()
        self.assertEqual(self.fake.names("ENG-1"), set())

    def test_owner_clear_requires_holding_and_owner_label(self) -> None:
        self.fake.add_issue("ENG-1", labels=("awaiting:owner", "awaiting:sysadmin@host-a"))
        with self.assertRaises(Refused):
            self.clear(owner=True)
        self.fake.add_issue("ENG-2", labels=("awaiting:builds@host-a",))
        with self.assertRaises(Refused):
            self.clear(issue="ENG-2", owner=True)

    def test_clear_requires_needs_none_and_holding(self) -> None:
        self.fake.add_issue("ENG-1", labels=("awaiting:sysadmin@host-a",), state="completed")
        with self.assertRaises(Refused):
            self.clear(body="Done.\n\nNeeds: sysadmin installs it")
        with self.assertRaises(Refused):
            self.clear()

    def test_concurrent_clear_restores_our_endpoint(self) -> None:
        # The other holder clears between our check and our removal.
        self.fake.add_issue("ENG-1", labels=("awaiting:builds@host-a", "awaiting:sysadmin@host-a"))
        sysadmin = self.fake.catalog["awaiting:sysadmin@host-a"]["id"]
        self.fake.on_remove = lambda: self.fake.op_RatatoskAgentLabelRemove({"id": "uuid-ENG-1", "labelId": sysadmin})
        with self.assertRaises(Incomplete) as caught:
            self.clear()
        self.assertIn("restored awaiting:builds@host-a", str(caught.exception))
        self.assertEqual(self.fake.names("ENG-1"), {"awaiting:builds@host-a"})

    def test_newer_ask_during_clear_restores_our_endpoint(self) -> None:
        # A new verified ask to us must not be erased by an old clear.
        self.fake.add_issue("ENG-1", labels=("awaiting:builds@host-a", "awaiting:sysadmin@host-a"))
        self.fake.on_remove = lambda: self.fake.comment(
            "ENG-1", "Source: sysadmin @ host-a\nTo: builds @ host-a\n\nNeeds: builds @ host-a rotates the key."
        )
        with self.assertRaises(Incomplete) as caught:
            self.clear()
        self.assertIn("newer ask", str(caught.exception))
        self.assertIn("awaiting:builds@host-a", self.fake.names("ENG-1"))

    def test_our_own_source_line_is_not_an_ask_to_us(self) -> None:
        self.fake.add_issue("ENG-1", labels=("awaiting:builds@host-a", "awaiting:sysadmin@host-a"))
        self.fake.on_remove = lambda: self.fake.comment(
            "ENG-1", "Source: builds @ host-a\nTo: sysadmin @ host-a\n\nNeeds: sysadmin @ host-a installs."
        )
        self.clear()
        self.assertEqual(self.fake.names("ENG-1"), {"awaiting:sysadmin@host-a"})

    def test_identical_clear_after_route_first_refusal_succeeds(self) -> None:
        # our own route names us as its sender; it is not a newer ask to us.
        self.fake.add_issue("ENG-1", labels=("awaiting:builds@host-a", "ratatosk:tracked"))
        with self.assertRaises(Refused) as caught:
            self.clear()
        self.assertIn("Route the next step first", str(caught.exception))
        time.sleep(0.005)
        self.route(body="builds @ host-a → automations @ host-a on ENG-1.\n\n"
                        "Boundaries: builds @ host-a keeps the relay code.\n\n"
                        "Needs: automations @ host-a installs the relay.")
        result = self.clear()
        self.assertIn("now held by: automations@host-a", result["summary"])
        self.assertEqual(self.fake.names("ENG-1"), {"awaiting:automations@host-a", "ratatosk:tracked"})

    def test_identical_clear_after_refusal_still_refuses_a_foreign_ask(self) -> None:
        # skipping our own routes must not hide another team's ask to us.
        self.fake.add_issue("ENG-1", labels=("awaiting:builds@host-a", "ratatosk:tracked"))
        with self.assertRaises(Refused):
            self.clear()
        time.sleep(0.005)
        self.route()
        self.fake.comment("ENG-1", "Source: sysadmin @ host-a\nTo: builds @ host-a\n\nNeeds: builds @ host-a rotates the key.")
        with self.assertRaises(Refused) as caught:
            self.clear()
        self.assertIn("newer ask", str(caught.exception))
        self.assertIn("awaiting:builds@host-a", self.fake.names("ENG-1"))

    def test_rerun_after_lost_response_reports_success(self) -> None:
        self.fake.add_issue("ENG-1", labels=("awaiting:builds@host-a", "awaiting:sysadmin@host-a"))
        first = self.clear()
        second = self.clear()
        self.assertEqual(first["summary"], second["summary"])
        self.assertEqual(len(self.fake.issues["ENG-1"]["comments"]), 1)


class ScanTests(AgentTestCase):
    def scan(self, phase="start", **kwargs):
        kwargs.setdefault("live", phase == "start")
        state_dir = kwargs.pop("state_dir", self.state)
        return agent.scan(
            self.identity,
            self.linear,
            phase=phase,
            details=kwargs.pop("details", False),
            state_dir=state_dir,
            settings_path=self.settings,
            session=SESSION,
            readers_dir=Path(self.temporary.name) / "no-readers",
            when=WHEN,
            **kwargs,
        )

    def test_headline_lists_inbound_and_orphans_only(self) -> None:
        self.fake.add_issue("ENG-1", labels=("awaiting:builds@host-a",))
        self.fake.add_issue("ENG-2", labels=("ratatosk:tracked", "awaiting:owner"))
        self.fake.add_issue("ENG-3", labels=("ratatosk:tracked", "awaiting:sysadmin@host-a"))
        self.fake.add_issue("ENG-4", labels=("ratatosk:tracked",), state="completed")
        self.fake.add_issue("ENG-6", labels=("ratatosk:tracked", "awaiting:retired@host-a"))
        self.fake.add_issue("UI-5", labels=("ratatosk:tracked",), team="RD")
        result = self.scan()
        self.assertEqual(result["inbound"], ["ENG-1"])
        self.assertEqual(result["orphans"], ["ENG-2", "ENG-6"])
        self.assertTrue(result["lines"][0].startswith("Ratatosk start scan · builds @ host-a: 1 inbound (ENG-1)"))
        self.assertNotIn("Work", result["lines"][0])

    def test_details_sanitize_titles_and_states(self) -> None:
        self.fake.add_issue("ENG-1", labels=("awaiting:builds@host-a",), title="Evil \x1b[31m‮title")
        line = self.scan(details=True)["lines"][1]
        self.assertNotIn("\x1b", line)
        self.assertNotIn("‮", line)

    def test_overflow_is_incomplete(self) -> None:
        self.fake.extra_pages = 1
        with self.assertRaises(Incomplete):
            self.scan()

    def test_malformed_responses_are_incomplete(self) -> None:
        # Missing evidence is never an empty queue.
        for payload in (
            {"data": {}},
            {"data": {"issues": None}},
            {"data": {"issues": {"nodes": []}}},
            {"data": {"issues": {"nodes": [], "pageInfo": {}}}},
            {"data": {"issues": {"pageInfo": {"hasNextPage": False}}}},
        ):
            with self.subTest(payload=payload):
                self.fake.override = {"RatatoskAgentInbound": payload}
                with self.assertRaises(Incomplete):
                    self.scan()

    def test_linear_error_text_is_sanitized(self) -> None:
        self.fake.override = {"RatatoskAgentInbound": {"errors": [{"message": "bad\x1b]0;pwn\x07" + "x" * 500}]}}
        with self.assertRaises(Incomplete) as caught:
            self.scan()
        self.assertNotIn("\x1b", str(caught.exception))
        self.assertLess(len(str(caught.exception)), 300)

    def test_close_prints_checked_or_pending_frame_without_consuming(self) -> None:
        # The closing scan peeks; only acknowledgement consumes.
        closed = self.scan(phase="close")
        self.assertIn("Ratatosk checked", closed["receipt"])
        self.fake.add_issue("ENG-1")
        self.route()
        closed = self.scan(phase="close")
        self.assertIn("└──» automations @ host-a | issue: ENG-1", closed["receipt"])
        self.assertEqual(len(self.pending()), 1)
        decision = json.loads(self.stop("Closing scan done, no frame."))
        self.assertEqual(decision["decision"], "block")

    def claim(self, **extra) -> None:
        (self.repo / ".ratatosk.json").write_text(
            json.dumps({"schema_version": 1, "endpoints": {"host-a": "builds@host-a"}, **extra})
        )
        self.identity = agent.load_identity(self.repo, self.host_file)

    def test_close_warns_when_linear_teams_key_is_missing(self) -> None:
        self.claim()
        self.fake.add_issue("ENG-2", labels=("ratatosk:tracked",))
        result = self.scan(phase="close")
        self.assertIsNone(result["orphans"])
        self.assertIn(" · orphans n/a", result["lines"][0])
        self.assertNotIn("0 orphans", result["lines"][0])
        self.assertTrue(any(line.startswith("warning:") and "orphan detection is off" in line
                            for line in result["lines"]))

    def test_close_is_neutral_when_no_linear_teams_are_claimed(self) -> None:
        # an explicit empty list is intended and earns no warning.
        self.claim(linear_teams=[])
        agent.install_hook(self.settings)
        agent.record_protocol_read(self.state, self.repo, SESSION, host_file=self.host_file, settled=True, when=WHEN)
        self.fake.add_issue("ENG-2", labels=("ratatosk:tracked",))
        result = self.scan(phase="close")
        self.assertIsNone(result["orphans"])
        self.assertTrue(result["lines"][0].endswith(" · orphans n/a (no claimed Linear teams)"))
        self.assertFalse(any("warning:" in line for line in result["lines"]))
        self.assertIn("Ratatosk checked", result["receipt"])

    def test_null_linear_teams_is_refused(self) -> None:
        with self.assertRaises(agent.Refused):
            self.claim(linear_teams=None)

    def test_warns_about_missing_stanza_and_hook(self) -> None:
        (self.repo / "CLAUDE.md").write_text("# Handbook\n")
        lines = self.scan()["lines"]
        self.assertTrue(any("CLAUDE.md lacks" in line for line in lines))
        self.assertTrue(any("Stop hook is missing" in line for line in lines))
        self.assertTrue(any("run: ratatoskctl protocol" in line for line in lines))
        (self.repo / "CLAUDE.md").write_text("\n".join(turn_end_stanza()))
        agent.install_hook(self.settings)
        agent.record_protocol_read(self.state, self.repo, SESSION, when=WHEN)
        self.assertEqual(len(self.scan()["lines"]), 1)

    def test_each_instruction_file_carries_the_stanza_itself(self) -> None:
        # The check follows no import: a CLAUDE.md that only imports AGENTS.md still draws the warning.
        agent.install_hook(self.settings)
        agent.record_protocol_read(self.state, self.repo, SESSION, when=WHEN)
        (self.repo / "AGENTS.md").write_text("\n".join(turn_end_stanza()))
        (self.repo / "CLAUDE.md").write_text("@AGENTS.md\n")
        warnings = [line for line in self.scan()["lines"] if line.startswith("warning:")]
        self.assertEqual(warnings, ["warning: CLAUDE.md lacks the current Ratatosk turn-end stanza"])
        (self.repo / "CLAUDE.md").write_text("@AGENTS.md\n\n" + "\n".join(turn_end_stanza()))
        self.assertEqual([line for line in self.scan()["lines"] if line.startswith("warning:")], [])

    def test_protocol_freshness_stays_silent_when_current_and_warns_on_upgrade(self) -> None:
        # teams self-update on protocol changes without manual rounds or steady-state bloat.
        agent.install_hook(self.settings)
        sha_v1 = "1" * 64
        sha_v1b = "2" * 64
        sha_v2 = "3" * 64

        # 1. Unread checkout gets one slim warning on start and close.
        lines = self.scan(installed_protocol=("2026-12-24", sha_v1))["lines"]
        self.assertEqual(
            lines[1:],
            ["warning: protocol 2026-12-24 is unread in this checkout; run: ratatoskctl protocol"],
        )

        # 2. Reading the protocol silences both start and close scans, and also for brand-new sessions.
        self.assertTrue(
            agent.record_protocol_read(
                self.state, self.repo / "sub", SESSION, installed=("2026-12-24", sha_v1), when=WHEN
            )
        )
        self.assertEqual(len(self.scan(installed_protocol=("2026-12-24", sha_v1))["lines"]), 1)
        close = self.scan(phase="close", installed_protocol=("2026-12-24", sha_v1))
        self.assertFalse(any("warning:" in line for line in close["lines"]))

        # A brand-new session when no upgrade occurred inherits the checkout's read silently (0 extra lines).
        fresh = agent.scan(
            self.identity,
            self.linear,
            phase="start",
            details=False,
            state_dir=self.state,
            settings_path=self.settings,
            session="session-b",
            live=True,
            when=WHEN,
            installed_protocol=("2026-12-24", sha_v1),
        )
        self.assertEqual(len(fresh["lines"]), 1)

        # 3. Same-day protocol digest change warns with short digest prefix.
        same_day = self.scan(installed_protocol=("2026-12-24", sha_v1b))["lines"]
        self.assertEqual(
            same_day[1:],
            ["warning: protocol 2026-12-24 updated (22222222); run: ratatoskctl protocol"],
        )

        # 4. Version upgrade warns with last-read version; once session-a upgrades, in-flight session-b
        # (which started on sha_v1 before the upgrade) still gets one warning until it reads too.
        upgraded = self.scan(installed_protocol=("2026-12-26", sha_v2))["lines"]
        self.assertEqual(
            upgraded[1:],
            ["warning: protocol 2026-12-26 installed (last read 2026-12-24); run: ratatoskctl protocol"],
        )
        agent.record_protocol_read(
            self.state, self.repo, SESSION, installed=("2026-12-26", sha_v2), when=WHEN
        )
        self.assertEqual(len(self.scan(installed_protocol=("2026-12-26", sha_v2))["lines"]), 1)

        straddled = agent.scan(
            self.identity,
            self.linear,
            phase="start",
            details=False,
            state_dir=self.state,
            settings_path=self.settings,
            session="session-b",
            live=True,
            when=WHEN,
            installed_protocol=("2026-12-26", sha_v2),
        )
        self.assertEqual(
            straddled["lines"][1:],
            ["warning: protocol 2026-12-26 installed since this session started; run: ratatoskctl protocol"],
        )
        agent.record_protocol_read(
            self.state, self.repo, "session-b", installed=("2026-12-26", sha_v2), when=WHEN
        )
        straddled_after = agent.scan(
            self.identity,
            self.linear,
            phase="start",
            details=False,
            state_dir=self.state,
            settings_path=self.settings,
            session="session-b",
            live=True,
            when=WHEN,
            installed_protocol=("2026-12-26", sha_v2),
        )
        self.assertEqual(len(straddled_after["lines"]), 1)

    def test_protocol_cli_records_read_in_checkout_and_self_heals_corrupt_state(self) -> None:
        from ratatosk.installer import main

        agent.install_hook(self.settings)
        outside = Path(self.temporary.name) / "outside"
        outside.mkdir()
        xdg = Path(self.temporary.name) / "xdg"
        cli_state = xdg / "ratatosk"
        path = agent.protocol_state_path(cli_state, self.repo.resolve())

        env = {"XDG_STATE_HOME": str(xdg), agent.SESSION_ENV: SESSION}
        with mock.patch.dict(os.environ, env, clear=False):
            # Running outside any checkout succeeds and writes no checkout state.
            with mock.patch.object(Path, "cwd", return_value=outside), redirect_stdout(io.StringIO()):
                self.assertEqual(main(["protocol", "--json"]), 0)
            self.assertFalse(path.exists())

            # Corrupt or symlinked state never wedges scan and is replaced atomically by `ratatoskctl protocol`.
            path.parent.mkdir(parents=True, exist_ok=True)
            target = path.with_name("elsewhere.json")
            target.write_text("{bad json")
            path.symlink_to(target)
            self.assertTrue(any("run: ratatoskctl protocol" in l for l in self.scan(state_dir=cli_state)["lines"]))

            with mock.patch.object(Path, "cwd", return_value=self.repo / "sub"), redirect_stdout(io.StringIO()):
                self.assertEqual(main(["protocol"]), 0)
            self.assertFalse(path.is_symlink())
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(target.read_text(), "{bad json")
            self.assertEqual(len(self.scan(state_dir=cli_state)["lines"]), 1)

    def test_protocol_session_state_prunes_old_and_excess_entries(self) -> None:
        sha = "a" * 64
        for idx in range(70):
            stamp = WHEN - timedelta(days=40 if idx < 3 else 0, minutes=70 - idx)
            agent.record_protocol_read(
                self.state, self.repo, f"s-{idx}", installed=("2026-12-26", sha), when=stamp
            )
        state = json.loads(agent.protocol_state_path(self.state, self.repo.resolve()).read_text())
        self.assertEqual(len(state["sessions"]), agent.PROTOCOL_SESSIONS_MAX)
        self.assertNotIn("s-0", state["sessions"])
        self.assertNotIn("s-3", state["sessions"])
        self.assertIn("s-69", state["sessions"])

    def test_protocol_state_reads_2_2_0_format_and_repeats_stay_quiet(self) -> None:
        # hosts upgrading from 2.2.0 have state files without 'pending' or session protocol_version.
        path = agent.protocol_state_path(self.state, self.repo.resolve())
        path.parent.mkdir(parents=True, exist_ok=True)
        sha_old = "c6b394f4" + "0" * 56
        sha_new = "a1b2c3d4" + "0" * 56
        path.write_text(json.dumps({
            "schema_version": 1,
            "protocol_version": "2026-12-26",
            "protocol_sha256": sha_old,
            "read_at": "2026-12-26T17:54:32.000Z",
            "sessions": {SESSION: {"protocol_sha256": sha_old, "seen_at": "2026-12-26T17:54:32.000Z"}},
        }))
        recorded = agent.record_protocol_read(
            self.state,
            self.repo,
            SESSION,
            installed=("2026-12-26", sha_new),
            ratatosk_version="2.3.0",
            host_file=self.host_file,
            when=WHEN,
        )
        assert recorded is not None and recorded["receipt"] is not None
        self.assertTrue(recorded["updated"])
        self.assertIn("protocol: 2026-12-26 (c6b394f4 ──» a1b2c3d4) | release: 2.3.0", recorded["receipt"])
        top, bot = recorded["receipt"].splitlines()
        self.assertEqual(len(top), len(bot))

        # Consume via Stop hook, then confirm a repeat read on the same digest prints and queues nothing.
        self.assertEqual(self.stop("Updated.\n\n```text\n" + recorded["receipt"] + "\n```\n"), "")
        repeat = agent.record_protocol_read(
            self.state,
            self.repo,
            SESSION,
            installed=("2026-12-26", sha_new),
            ratatosk_version="2.3.0",
            host_file=self.host_file,
            when=WHEN,
        )
        assert repeat is not None
        self.assertFalse(repeat["updated"])
        self.assertIsNone(repeat["receipt"])
        self.assertEqual(self.stop("Normal reply with no frame."), "")

    def test_protocol_update_plaque_stacking_and_stop_hook_enforcement(self) -> None:
        # an update shows in chat on ordinary, closing, and routing turns, enforced by Stop hook.
        sha_v1 = "7c627dab" + "0" * 56
        sha_v2 = "a1b2c3d4" + "0" * 56
        agent.record_protocol_read(
            self.state,
            self.repo,
            SESSION,
            installed=("2026-12-24", sha_v1),
            ratatosk_version="2.1.0",
            host_file=self.host_file,
            settled=True,
            when=WHEN,
        )
        recorded = agent.record_protocol_read(
            self.state,
            self.repo,
            SESSION,
            installed=("2026-12-26", sha_v2),
            ratatosk_version="2.3.0",
            host_file=self.host_file,
            when=WHEN,
        )
        assert recorded is not None and recorded["receipt"] is not None
        plaque = recorded["receipt"]

        # 1. Ordinary turn (no routes): forgetting the plaque blocks once; misaligned border or trailing text fails.
        blocked = json.loads(self.stop("Read the protocol and answered your question."))
        self.assertEqual(blocked["decision"], "block")
        self.assertIn(plaque, blocked["reason"])

        misaligned = plaque.splitlines()[0] + "═\n" + plaque.splitlines()[1]
        self.assertNotEqual(self.stop("Done.\n\n" + misaligned), "")
        self.assertNotEqual(self.stop(plaque + "\n\nTrailing prose after plaque."), "")

        # Closing scan without routes stacks plaque + blank line + checked frame, and Stop hook accepts both.
        close_checked = self.scan(phase="close", installed_protocol=("2026-12-26", sha_v2))["receipt"]
        assert close_checked is not None
        self.assertTrue(close_checked.startswith(plaque + "\n\n┌─ Ratatosk checked ∙ "))
        self.assertEqual(self.stop("Session closed.\n\n```text\n" + close_checked + "\n```"), "")
        self.assertIsNone(agent.pending_protocol_update(self.state, self.repo.resolve(), SESSION, now=WHEN))

        # 2. Turn that both updates protocol and routes work: route, frame, and close scan stack plaque + blank line + routed.
        sha_v3 = "f00dbabe" + "0" * 56
        recorded2 = agent.record_protocol_read(
            self.state,
            self.repo,
            SESSION,
            installed=("2026-12-27", sha_v3),
            ratatosk_version="2.3.1",
            host_file=self.host_file,
            when=WHEN,
        )
        assert recorded2 is not None and recorded2["receipt"] is not None
        plaque2 = recorded2["receipt"]
        self.fake.add_issue("ENG-1")
        routed_combined = self.route()["receipt"]
        self.assertTrue(routed_combined.startswith(plaque2 + "\n\n┌─ Ratatosk routed ∙ "))

        # Forgetting both blocks with both frames separated by a blank line.
        both_missing = json.loads(self.stop("Routed ENG-1."))
        self.assertIn(plaque2 + "\n\n┌─ Ratatosk routed ∙ ", both_missing["reason"])

        # Accepting both in two separate code fences consumes both.
        routed_only = routed_combined.split("\n\n", 1)[1]
        two_fences = f"Done.\n\n```text\n{plaque2}\n```\n\n```text\n{routed_only}\n```"
        self.assertEqual(self.stop(two_fences), "")
        self.assertEqual(self.pending(), ())
        self.assertIsNone(agent.pending_protocol_update(self.state, self.repo.resolve(), SESSION, now=WHEN))

        # 3. Hookless runtime (`frame --ack`) and retry logging (`missing-protocol-frame`).
        sha_v4 = "deadbeef" + "0" * 56
        agent.record_protocol_read(
            self.state,
            self.repo,
            "",
            installed=("2026-12-28", sha_v4),
            ratatosk_version="2.3.2",
            host_file=self.host_file,
            when=WHEN,
        )
        peek = agent.frame(self.identity, state_dir=self.state, session="", ack=False, when=WHEN)
        self.assertFalse(peek["acknowledged"])
        self.assertIn("Ratatosk PROTOCOL UPDATE", peek["receipt"] or "")
        acked = agent.frame(self.identity, state_dir=self.state, session="", ack=True, when=WHEN)
        self.assertTrue(acked["acknowledged"])
        self.assertIsNone(agent.pending_protocol_update(self.state, self.repo.resolve(), "", now=WHEN))

        agent.record_protocol_read(
            self.state,
            self.repo,
            SESSION,
            installed=("2026-12-29", "99998888" + "0" * 56),
            ratatosk_version="2.3.3",
            host_file=self.host_file,
            when=WHEN,
        )
        self.assertEqual(self.stop("Still forgot.", retried=True), "")
        self.assertIn("missing-protocol-frame 2026-12-29", (self.state / "misses.log").read_text())


class RelayTests(AgentTestCase):
    def setUp(self) -> None:
        super().setUp()
        base = Path(self.temporary.name)
        self.readers = base / "readers"
        self.readers.mkdir()
        self.relay = base / "relay" / "builds.json"
        self.relay.parent.mkdir()
        import grp
        import pwd

        self.user = pwd.getpwuid(os.geteuid()).pw_name
        self.group = grp.getgrgid(os.getegid()).gr_name
        config = {
            "schema_version": 2,
            "relay_max_bytes": 16384,
            "receipt_max_bytes": 1024,
            "tmux": None,
            "lanes": {
                "builds": {
                    "relay_path": str(self.relay),
                    "expected_owner": self.user,
                    "expected_group": self.group,
                    "expected_mode": "0640",
                    "receipt_path": str(base / "receipt.json"),
                    "delivery": {"type": "log", "path": str(base / "log.jsonl"),
                                 "expected_owner": self.user, "expected_group": self.group,
                                 "expected_mode": "0600", "max_bytes": 65536},
                }
            },
        }
        self.reader_config = self.readers / "test.json"
        self.reader_config.write_text(json.dumps(config))
        os.chmod(self.reader_config, 0o600)
        agent.load_reader_config(self.reader_config)

    def start(self):
        return agent.scan(self.identity, self.linear, phase="start", details=False, state_dir=self.state,
                          settings_path=self.settings, session=SESSION, readers_dir=self.readers, when=WHEN)

    def test_missing_relay_is_unavailable_not_empty(self) -> None:
        result = self.start()
        self.assertFalse(result["ok"])
        self.assertIsNone(result["inbound"])
        self.assertIn("relay unavailable", result["lines"][0])
        self.assertEqual(self.fake.mutations, [])

    def test_relay_with_wrong_mode_or_symlink_is_rejected(self) -> None:
        # The agent reads the relay through the reader's metadata checks.
        self.relay.write_text("{}")
        os.chmod(self.relay, 0o644)
        self.assertIn("relay rejected", self.start()["lines"][0])
        self.relay.unlink()
        target = self.relay.with_name("elsewhere.json")
        target.write_text("{}")
        os.chmod(target, 0o640)
        self.relay.symlink_to(target)
        self.assertIn("relay rejected", self.start()["lines"][0])

    def test_valid_relay_gives_headline_without_linear(self) -> None:
        from ratatosk.relay import IssueEvent, make_relay_record

        record = make_relay_record("builds", 3, WHEN, [IssueEvent("ENG-38", new=False, pending=True)])
        self.relay.write_bytes(json.dumps(record).encode())
        os.chmod(self.relay, 0o640)
        result = self.start()
        self.assertTrue(result["ok"])
        self.assertEqual(result["inbound"], ["ENG-38"])
        self.assertTrue(result["lines"][0].endswith(" · orphans checked at close"))
        (self.repo / ".ratatosk.json").write_text(
            json.dumps({"schema_version": 1, "endpoints": {"host-a": "builds@host-a"}, "linear_teams": []})
        )
        self.identity = agent.load_identity(self.repo, self.host_file)
        self.assertTrue(self.start()["lines"][0].endswith(" · orphans n/a (no claimed Linear teams)"))

    def test_no_lane_for_team_is_unavailable(self) -> None:
        self.reader_config.unlink()
        result = self.start()
        self.assertFalse(result["ok"])
        self.assertIn("no readable reader lane", result["lines"][0])

    def _second_profile(self, receipt_root: Path) -> Path:
        """Add another reader profile carrying the same lane (a shared team inbox)."""
        config = json.loads(self.reader_config.read_text())
        lane = config["lanes"]["builds"]
        relay = self.relay.with_name("other-builds.json")
        lane["relay_path"] = str(relay)
        lane["receipt_path"] = str(receipt_root / "builds.json")
        lane["delivery"]["path"] = str(receipt_root / "log.jsonl")
        # Sorts before test.json, so the lookup order is not what picks the result.
        other = self.readers / "a-other.json"
        other.write_text(json.dumps(config))
        os.chmod(other, 0o600)
        return relay

    def _write_relay(self, path: Path, identifier: str) -> None:
        from ratatosk.relay import IssueEvent, make_relay_record

        record = make_relay_record("builds", 3, WHEN, [IssueEvent(identifier, new=False, pending=True)])
        path.write_bytes(json.dumps(record).encode())
        os.chmod(path, 0o640)

    def test_shared_lane_reads_the_callers_own_profile_first(self) -> None:
        # the caller owns its own receipt root; the other profile's root is absent here.
        other = self._second_profile(Path(self.temporary.name) / "not-ours")
        self._write_relay(other, "ENG-1")
        self._write_relay(self.relay, "ENG-2")
        self.assertEqual(self.start()["inbound"], ["ENG-2"])

    def test_shared_lane_skips_another_profiles_unreadable_relay(self) -> None:
        # A second user's scan must skip unreadable relays from another profile.
        other = self._second_profile(Path(self.temporary.name) / "not-ours")
        self._write_relay(self.relay, "ENG-2")
        real_lstat = os.lstat

        def denied(path, *args, **kwargs):
            if Path(path) == self.relay:
                raise PermissionError(13, "Permission denied", str(path))
            return real_lstat(path, *args, **kwargs)

        self._write_relay(other, "ENG-1")
        with mock.patch.object(agent.os, "lstat", side_effect=denied):
            self.assertEqual(self.start()["inbound"], ["ENG-1"])
        other.unlink()

        def all_denied(path, *args, **kwargs):
            raise PermissionError(13, "Permission denied", str(path))

        with mock.patch.object(agent.os, "lstat", side_effect=all_denied):
            result = self.start()
        self.assertFalse(result["ok"])
        self.assertIsNone(result["inbound"])
        self.assertIn("no relay for builds is readable by this user", result["lines"][0])
        self.assertNotIn("Errno", result["lines"][0])


    # --- ENG-76: the heartbeat beside the relay vouches for the watcher -----------------

    def _bound(self, seconds: int = 360) -> None:
        config = json.loads(self.reader_config.read_text())
        config["heartbeat_max_age_seconds"] = seconds
        self.reader_config.write_text(json.dumps(config))
        os.chmod(self.reader_config, 0o600)

    def _heartbeat(
        self, polled_at: datetime, mode: int = 0o640, lanes: tuple[str, ...] = ("builds",)
    ) -> None:
        from ratatosk.common import atomic_write
        from ratatosk.heartbeat import make_heartbeat

        atomic_write(
            self.relay.parent / "_heartbeat.json",
            make_heartbeat(polled_at, lanes),
            mode=mode,
            max_bytes=2048,
        )

    def test_fresh_heartbeat_keeps_the_relay_headline_without_linear(self) -> None:
        self._bound()
        self._heartbeat(WHEN - timedelta(seconds=360))
        self._write_relay(self.relay, "ENG-38")
        self.fake.add_issue("ENG-99", labels=("awaiting:builds@host-a",))
        result = self.start()
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "relay")
        self.assertEqual(result["inbound"], ["ENG-38"])
        self.assertNotIn("watcher", result["lines"][0].split("from watcher relay")[1])

    def test_stale_heartbeat_asks_linear_and_names_the_last_poll(self) -> None:
        # the watcher stopped two days ago; the relay still lists ENG-38.
        self._bound()
        self._heartbeat(WHEN - timedelta(days=2))
        self._write_relay(self.relay, "ENG-38")
        self.fake.add_issue("ENG-1", labels=("awaiting:builds@host-a",))
        result = self.start()
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "linear")
        self.assertEqual(result["inbound"], ["ENG-1"])
        self.assertEqual(
            result["lines"][0],
            "Ratatosk start scan · builds @ host-a: 1 inbound (ENG-1) · 0 orphans "
            "· from Linear: watcher has not polled since 2026-10-04 14:00:00 UTC",
        )

    def test_missing_or_invalid_heartbeat_asks_linear_even_without_a_relay(self) -> None:
        # A lane that never held an issue has no relay; a silent watcher must not read as "unknown".
        self._bound()
        result = self.start()
        self.assertTrue(result["ok"])
        self.assertEqual(result["inbound"], [])
        self.assertTrue(result["lines"][0].endswith(" · from Linear: watcher has written no heartbeat"))
        self._heartbeat(WHEN, mode=0o644)
        self._write_relay(self.relay, "ENG-38")
        result = self.start()
        self.assertEqual(result["inbound"], [])
        self.assertTrue(result["lines"][0].endswith(" · from Linear: watcher heartbeat is invalid"))

    def test_silent_watcher_and_failed_linear_report_inbound_unknown(self) -> None:
        self._bound()
        self._heartbeat(WHEN - timedelta(days=2))
        self._write_relay(self.relay, "ENG-38")
        self.fake.override = {"RatatoskAgentInbound": {"errors": [{"message": "down\x1b[31m"}]}}
        result = self.start()
        self.assertFalse(result["ok"])
        self.assertIsNone(result["inbound"])
        line = result["lines"][0]
        self.assertTrue(line.startswith(
            "Ratatosk start scan · builds @ host-a: inbound unknown · "
            "watcher has not polled since 2026-10-04 14:00:00 UTC · Linear unavailable ("
        ))
        self.assertNotIn("ENG-38", line)
        self.assertNotIn("\x1b", line)
        self.assertEqual(len(result["lines"]), 1 + sum(l.startswith("warning:") for l in result["lines"]))

    def test_fresh_heartbeat_without_a_relay_means_no_route(self) -> None:
        # The watcher writes a relay only when its lane changes. A fresh heartbeat proves
        # that it polled, so the lane is empty, not unknown. The scan asks Linear nothing.
        self._bound()
        self._heartbeat(WHEN)
        # Linear holds a route that the relay does not: seeing it would prove a Linear read.
        self.fake.add_issue("ENG-99", labels=("awaiting:builds@host-a",))
        result = self.start()
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "relay")
        self.assertEqual(result["inbound"], [])
        self.assertTrue(result["lines"][0].startswith(
            "Ratatosk start scan · builds @ host-a: 0 inbound · from watcher relay, no route since boot · "
        ))

    def test_a_heartbeat_that_omits_our_lane_asks_linear(self) -> None:
        # The running watcher does not poll our lane yet. Its fresh heartbeat proves nothing
        # about us, with or without a relay file: the scan asks Linear and says why.
        self._bound()
        self._heartbeat(WHEN, lanes=("reviews",))
        self.fake.add_issue("ENG-99", labels=("awaiting:builds@host-a",))
        for with_relay in (False, True):
            with self.subTest(with_relay=with_relay):
                if with_relay:
                    self._write_relay(self.relay, "ENG-38")
                result = self.start()
                self.assertTrue(result["ok"])
                self.assertEqual((result["source"], result["inbound"]), ("linear", ["ENG-99"]))
                self.assertTrue(result["lines"][0].endswith(
                    " · from Linear: watcher poll at 2026-10-06 14:00:00 UTC did not cover this lane"
                ))

    def test_without_a_bound_the_heartbeat_is_ignored(self) -> None:
        self._heartbeat(WHEN - timedelta(days=2))
        self._write_relay(self.relay, "ENG-38")
        result = self.start()
        self.assertEqual((result["source"], result["inbound"]), ("relay", ["ENG-38"]))

    def test_another_profiles_unreadable_heartbeat_is_skipped(self) -> None:
        self._bound()
        other = self._second_profile(Path(self.temporary.name) / "not-ours")
        other.parent.mkdir(exist_ok=True)
        self._heartbeat(WHEN)
        self._write_relay(other, "ENG-1")
        self._write_relay(self.relay, "ENG-2")
        from ratatosk import heartbeat

        real_lstat = os.lstat
        heartbeat_file = self.relay.parent / "_heartbeat.json"
        calls = {"n": 0}

        def denied_once(path, *args, **kwargs):
            # The first heartbeat lookup is the caller's own profile; deny it as if it were foreign.
            if Path(path) == heartbeat_file and calls["n"] == 0:
                calls["n"] += 1
                raise PermissionError(13, "Permission denied", str(path))
            return real_lstat(path, *args, **kwargs)

        with mock.patch.object(heartbeat.os, "lstat", side_effect=denied_once):
            self.assertEqual(self.start()["inbound"], ["ENG-1"])

class HookTests(AgentTestCase):
    def test_no_routes_allows_stop(self) -> None:
        self.assertEqual(self.stop(), "")
        self.assertEqual(self.stop(cwd=Path(self.temporary.name)), "")

    def test_missing_frame_blocks_once_with_exact_frame(self) -> None:
        self.fake.add_issue("ENG-1")
        frame = self.route()["receipt"]
        decision = json.loads(self.stop("All done."))
        self.assertEqual(decision["decision"], "block")
        self.assertIn(frame.splitlines()[1], decision["reason"])
        self.assertEqual(self.stop("Still forgot.", retried=True), "")
        self.assertIn("missing-frame ENG-1", (self.state / "misses.log").read_text())
        self.assertEqual(self.pending(), ())

    def test_present_frame_allows_and_clears(self) -> None:
        self.fake.add_issue("ENG-1")
        frame = self.route()["receipt"]
        self.assertEqual(self.stop("Routed.\n\n```text\n" + frame + "\n```\n"), "")
        self.assertEqual(self.pending(), ())

    def test_the_hook_matches_rows_under_any_zone_and_asks_in_the_hosts_zone(self) -> None:
        self.fake.add_issue("ENG-1")
        row = self.route()["receipt"].splitlines()[1]
        decision = json.loads(self.stop("All done."))
        self.assertIn("┌─ Ratatosk routed ∙ 2026-10-06 16:00:00 CEST (14:00:00 UTC)\n" + row, decision["reason"])
        for header in (
            "┌─ Ratatosk routed ∙ 2026-10-06 14:00:00 UTC",
            "┌─ Ratatosk routed ∙ 2026-10-06 11:00:00 -03 (14:00:00 UTC)",
            "┌─ Ratatosk routed ∙ 2026-10-06 19:45:00 +0545 (14:00:00 UTC)",
            "┌─ Ratatosk routed ∙ 2026-10-07 01:00:00 AEDT (14:00:00 UTC)",
        ):
            with self.subTest(header=header):
                self.assertEqual(agent.trailing_frame_rows(header + "\n" + row), set(self.pending()))
        for header in (
            "┌─ Ratatosk routed ∙ 2026-10-06 14:00:00",
            "┌─ Ratatosk routed ∙ 2026-10-06 14:00:00 UTC (14:00:00 CEST)",
            "┌─ Ratatosk routed ∙ 2026-10-06 16:00:00 C E S T (14:00:00 UTC)",
            "┌─ Ratatosk routed ∙ 2026-10-06 16:00:00 TOOLONGZONE (14:00:00 UTC)",
        ):
            with self.subTest(header=header):
                self.assertEqual(agent.trailing_frame_rows(header + "\n" + row), set())
        self.assertEqual(self.stop("Routed.\n\n┌─ Ratatosk routed ∙ 2026-10-06 14:00:00 UTC\n" + row, retried=True), "")
        self.assertEqual(self.pending(), ())
        self.assertFalse((self.state / "misses.log").exists())

    def test_fragments_and_frames_away_from_the_end_do_not_pass(self) -> None:
        self.fake.add_issue("ENG-1")
        frame = self.route()["receipt"]
        for message in (
            "Ratatosk routed » automations @ host-a | issue: ENG-1",
            frame + "\n\nAnd then some more text.",
            frame.replace("install the relay", "an older ask"),
            frame.splitlines()[1],
        ):
            with self.subTest(message=message):
                self.assertNotEqual(self.stop(message), "")
        self.assertEqual(len(self.pending()), 1)

    def test_sessions_do_not_acknowledge_each_other(self) -> None:
        self.fake.add_issue("ENG-1")
        frame_a = self.route()["receipt"]
        self.assertEqual(self.stop("Unrelated turn.", session="session-b"), "")
        self.assertEqual(self.stop(frame_a, session="session-b"), "")
        self.assertEqual(len(self.pending()), 1)
        self.assertEqual(self.stop(frame_a), "")
        self.assertEqual(self.pending(), ())

    def test_frame_command_acknowledges_for_hookless_runtimes(self) -> None:
        self.fake.add_issue("ENG-1")
        self.route(session="")
        peek = agent.frame(self.identity, state_dir=self.state, session="", ack=False, when=WHEN)
        self.assertIn("Ratatosk routed", peek["receipt"])
        self.assertEqual(len(self.pending("")), 1)
        agent.frame(self.identity, state_dir=self.state, session="", ack=True, when=WHEN)
        self.assertEqual(self.pending(""), ())
        empty = agent.frame(self.identity, state_dir=self.state, session="", ack=False, when=WHEN)
        self.assertIsNone(empty["receipt"])

    def test_rung_doubles_the_arrow_and_keeps_the_width(self) -> None:
        self.fake.add_issue("ENG-1")
        waiting = self.route()["receipt"]
        rung = self.rung("ENG-1")["receipt"]
        self.assertEqual(
            waiting.splitlines()[1], "└──» automations @ host-a | issue: ENG-1 | needs: install the relay ─┐"
        )
        self.assertEqual(
            rung.splitlines()[1], "└─»» automations @ host-a | issue: ENG-1 | needs: install the relay ─┐"
        )
        self.assertEqual(rung.replace("─»»", "──»"), waiting)
        self.assertEqual(self.pending()[0].rung, True)
        # A missing frame is asked for with its arrow.
        self.assertIn(rung.splitlines()[1], json.loads(self.stop("All done."))["reason"])
        self.assertEqual(self.stop("Routed and rung.\n\n" + rung), "")
        self.assertEqual(self.pending(), ())

    def test_a_frame_copied_before_the_ring_is_stale(self) -> None:
        # The frame shows what the ledger holds, in both directions.
        self.fake.add_issue("ENG-1")
        waiting = self.route()["receipt"]
        rung = self.rung("ENG-1")["receipt"]
        decision = json.loads(self.stop("Routed.\n\n" + waiting))
        self.assertEqual(decision["decision"], "block")
        self.assertIn(rung.splitlines()[1], decision["reason"])
        self.assertEqual(self.stop("Routed.\n\n" + rung, retried=True), "")
        self.assertEqual(self.pending(), ())

    def test_an_arrow_without_a_recorded_ring_is_blocked_once(self) -> None:
        # A double arrow stands only where a ring was recorded.
        self.fake.add_issue("ENG-1")
        waiting = self.route()["receipt"]
        claimed = waiting.replace("└──»", "└─»»")
        decision = json.loads(self.stop("Routed.\n\n" + claimed))
        self.assertEqual(decision["decision"], "block")
        self.assertIn(waiting.splitlines()[1], decision["reason"])
        self.assertEqual(len(self.pending()), 1)
        self.assertEqual(self.stop("Routed.\n\n" + waiting, retried=True), "")
        self.assertEqual(self.pending(), ())

    def test_rung_marks_only_the_team_it_names(self) -> None:
        self.fake.add_issue("ENG-2")
        self.route(
            issue="ENG-2", to=("ops @ host-b", "automations @ host-a", "sysadmin @ host-a"), needs="check the relay",
            body="To: ops @ host-b, automations @ host-a, sysadmin @ host-a\n\nNeeds: each team checks the relay.",
        )
        one = self.rung("ENG-2:sysadmin@host-a")["receipt"].splitlines()
        self.assertEqual(
            one[1:],
            [
                "├──» ops @ host-b | issue: ENG-2 | needs: check the relay",
                "├──» automations @ host-a | issue: ENG-2 | needs: check the relay",
                "└─»» sysadmin @ host-a | issue: ENG-2 | needs: check the relay ─┐",
            ],
        )
        # With several recipients on this host the bare issue is ambiguous.
        with self.assertRaises(Refused) as caught:
            self.rung("ENG-2")
        self.assertIn("--rung ENG-2:automations@host-a", str(caught.exception))
        both = self.rung("ENG-2:automations@host-a")["receipt"].splitlines()
        self.assertEqual(
            [line.split(" ")[0] for line in both[1:]], ["├──»", "├─»»", "└─»»"]
        )
        self.assertEqual(self.stop("\n".join(both)), "")

    def test_rung_refuses_what_this_session_could_not_ring(self) -> None:
        self.fake.add_issue("ENG-1")
        self.route(to=("owner",), needs="choose the hook placement",
                   body="To: owner\n\nPick one.\n\nNeeds: owner chooses the hook placement.")
        self.fake.add_issue("ENG-3")
        self.route(issue="ENG-3", to=("ops @ host-b",), needs="check the relay",
                   body="To: ops @ host-b\n\nNeeds: ops @ host-b checks the relay.")
        for mark in ("ENG-1", "ENG-1:owner", "ENG-3", "ENG-3:ops@host-b", "ENG-9", "ENG-1:automations@host-a"):
            with self.subTest(mark=mark), self.assertRaises(Refused):
                self.rung(mark)
        with self.assertRaises(Refused):
            self.rung("ENG-3", session="session-b")
        self.assertFalse(any(row.rung for row in self.pending()))

    def test_corrupt_ledger_fails_closed(self) -> None:
        path = agent.ledger_path(self.state, self.repo.resolve())
        path.parent.mkdir(parents=True)
        path.write_text("{not json")
        with self.assertRaises(Incomplete):
            self.ledger()
        self.assertEqual(path.read_text(), "{not json")

    def test_install_is_idempotent_and_preserves_settings(self) -> None:
        self.settings.write_text(json.dumps({"model": "x", "hooks": {"SessionStart": [{"hooks": []}]}}))
        os.chmod(self.settings, 0o640)
        self.assertTrue(agent.install_hook(self.settings))
        self.assertFalse(agent.install_hook(self.settings))
        settings = json.loads(self.settings.read_text())
        self.assertEqual(settings["model"], "x")
        self.assertIn("SessionStart", settings["hooks"])
        self.assertEqual(len(settings["hooks"]["Stop"]), 1)
        self.assertEqual(self.settings.stat().st_mode & 0o777, 0o640)

    def test_install_refuses_symlink_and_concurrent_change(self) -> None:
        real = self.settings.with_name("real.json")
        real.write_text("{}")
        self.settings.symlink_to(real)
        with self.assertRaises(Refused):
            agent.install_hook(self.settings)
        self.assertTrue(self.settings.is_symlink())
        self.settings.unlink()
        self.settings.write_text(json.dumps({"permissions": {"deny": []}}))
        original = agent._settings_snapshot
        calls = []

        def racing(path):
            calls.append(path)
            if len(calls) == 2:
                path.write_text(json.dumps({"permissions": {"deny": ["Bash(rm:*)"]}}))
            return original(path)

        with mock.patch.object(agent, "_settings_snapshot", racing), self.assertRaises(Refused):
            agent.install_hook(self.settings)
        self.assertEqual(json.loads(self.settings.read_text()), {"permissions": {"deny": ["Bash(rm:*)"]}})


class IdentityTests(AgentTestCase):
    def test_identity_requires_host_endpoint_and_valid_keys(self) -> None:
        self.assertEqual(self.identity.label, "awaiting:builds@host-a")
        self.assertEqual(self.identity.root, self.repo.resolve())
        for raw in (
            {"schema_version": 1, "endpoints": {"host-b": "ops@host-b"}},
            {"schema_version": 1, "endpoints": {"host-a": "builds@host-b"}},
            {"schema_version": 1, "endpoints": {"host-a": "builds@host-a"}, "linear_teams": ["eng"]},
            {"schema_version": 1, "endpoints": {"host-a": "builds@host-a"}, "extra": 1},
        ):
            with self.subTest(raw=raw):
                (self.repo / ".ratatosk.json").write_text(json.dumps(raw))
                with self.assertRaises(Refused):
                    agent.load_identity(self.repo, self.host_file)

    def test_host_file_requires_endpoint_registry(self) -> None:
        self.host_file.write_text(json.dumps({"schema_version": 1, "host": "host-a", "label_prefix": "awaiting:"}))
        with self.assertRaises(Refused):
            agent.load_identity(self.repo, self.host_file)

    def write_host(self, **extra) -> None:
        self.host_file.write_text(json.dumps(
            {"schema_version": 1, "host": "host-a", "label_prefix": "awaiting:", "endpoints": ENDPOINTS, **extra}
        ))

    def test_frames_show_the_zone_that_the_host_file_names(self) -> None:
        self.fake.add_issue("ENG-1")
        for extra, header in (
            ({}, "┌─ Ratatosk routed ∙ 2026-10-06 14:00:00 UTC"),
            ({"display_time_zone": "UTC"}, "┌─ Ratatosk routed ∙ 2026-10-06 14:00:00 UTC"),
            ({"display_time_zone": "Europe/Oslo"}, "┌─ Ratatosk routed ∙ 2026-10-06 16:00:00 CEST (14:00:00 UTC)"),
            ({"display_time_zone": "America/Sao_Paulo"}, "┌─ Ratatosk routed ∙ 2026-10-06 11:00:00 -03 (14:00:00 UTC)"),
        ):
            with self.subTest(extra=extra):
                self.write_host(**extra)
                self.identity = agent.load_identity(self.repo, self.host_file)
                self.assertEqual(self.route()["receipt"].splitlines()[0], header)
                self.assertEqual(agent.host_zone(self.host_file), self.identity.zone)

    def test_host_file_with_a_bad_zone_is_refused_and_the_hook_falls_back_to_utc(self) -> None:
        for zone in ("Mars/Olympus_Mons", "../etc/passwd", 1, None):
            with self.subTest(zone=zone):
                self.write_host(display_time_zone=zone)
                with self.assertRaises(Refused):
                    agent.load_identity(self.repo, self.host_file)
                self.assertEqual(agent.host_zone(self.host_file), timezone.utc)
        self.write_host(extra_key=1)
        with self.assertRaises(Refused):
            agent.load_identity(self.repo, self.host_file)
        self.assertEqual(agent.host_zone(Path(self.temporary.name) / "absent.json"), timezone.utc)

    def test_host_file_rejects_invalid_unringable_endpoints(self) -> None:
        self.write_host(unringable_endpoints=["sysadmin@host-a"])
        self.assertEqual(
            agent.load_identity(self.repo, self.host_file).unringable_endpoints,
            frozenset({"sysadmin@host-a"}),
        )
        for bad in (
            None,
            1,
            "sysadmin@host-a",
            [1],
            [{}],
            ["retired@host-a"],
            ["ops@host-b"],
            ["sysadmin@host-a", "sysadmin@host-a"],
        ):
            with self.subTest(bad=bad):
                self.write_host(unringable_endpoints=bad)
                with self.assertRaises(Refused):
                    agent.load_identity(self.repo, self.host_file)

    def test_body_reader_rejects_controls_and_oversize(self) -> None:
        self.assertEqual(agent.read_body("-", io.BytesIO(b"Hello\r\nNeeds: x\r\n")), "Hello\nNeeds: x")
        for raw in (b"bad \x1b[31m", b"del \x7f", "c1 \u0085 mid".encode(), "bidi ‮".encode(),
                    b"x" * (agent.BODY_MAX_BYTES + 1)):
            with self.subTest(raw=raw[:20]), self.assertRaises(Refused):
                agent.read_body("-", io.BytesIO(raw))


class LinearClientTests(unittest.TestCase):
    def test_issue_lookup_requires_complete_shape(self) -> None:
        fake = FakeLinear()
        fake.override = {"RatatoskAgentIssue": {"data": {"issues": {"nodes": [{"identifier": "ENG-1"}]}}}}
        with self.assertRaises(LinearAgentError):
            AgentLinear(transport=fake).issue("ENG-1")


class BoundaryTests(unittest.TestCase):
    def test_installer_ships_host_file_and_bin_entry_point(self) -> None:
        from ratatosk.installer import load_install_manifest, render_artifacts

        manifest = load_install_manifest(ROOT / "examples/install-host.example.json")
        artifacts = {str(a.path): a for a in render_artifacts(manifest)}
        host = json.loads(artifacts["/etc/ratatosk/host.json"].content)
        self.assertEqual(
            host,
            {"schema_version": 1, "host": "host-a", "label_prefix": "awaiting:",
             "endpoints": ["reviews@host-a", "reviews@host-b"],
             "unringable_endpoints": [], "display_time_zone": "UTC"},
        )
        self.assertEqual(artifacts["/etc/ratatosk/host.json"].mode, 0o644)
        self.assertIn("/usr/local/bin/ratatoskctl", artifacts)
        self.assertIn("/usr/local/lib/ratatosk/ratatosk/agent.py", artifacts)

    def test_watcher_side_modules_never_import_agent_code(self) -> None:
        for name in ("watcher.py", "reader.py", "relay.py", "heartbeat.py", "linear.py", "config.py", "common.py"):
            source = (ROOT / "ratatosk" / name).read_text(encoding="utf-8")
            with self.subTest(module=name):
                self.assertNotIn("agent", source.lower().replace("user-agent", ""))


if __name__ == "__main__":
    unittest.main()
