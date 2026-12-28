from __future__ import annotations

import hashlib
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from ratatosk.common import DataError
from ratatosk.installer import main
from ratatosk.protocol import (
    PROTOCOL_INSTALL_PATH,
    PROTOCOL_VERSION,
    ProtocolUpdate,
    Route,
    display_zone,
    format_completion_timestamp,
    parse_receipt_request,
    protocol_bytes,
    receipt_result,
    release_identity,
    render_protocol_update,
    render_receipt,
    turn_end_stanza,
)


class ProtocolTests(unittest.TestCase):
    def test_release_identity_matches_canonical_asset(self) -> None:
        raw = protocol_bytes()
        identity = release_identity()
        self.assertEqual(identity["protocol_version"], PROTOCOL_VERSION)
        self.assertEqual(identity["protocol_path"], str(PROTOCOL_INSTALL_PATH))
        self.assertEqual(identity["protocol_sha256"], hashlib.sha256(raw).hexdigest())

    def test_turn_end_stanza_is_short_and_carried_by_this_repository(self) -> None:
        lines = turn_end_stanza()
        self.assertLessEqual(len(lines), 6)
        self.assertIn(str(PROTOCOL_INSTALL_PATH), lines[0])
        self.assertTrue(any("routed frame" in line for line in lines))
        self.assertTrue(any("checked frame" in line for line in lines))
        root = Path(__file__).resolve().parents[1]
        for handbook in ("CLAUDE.md", "AGENTS.md"):
            path = root / handbook
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8")
            for line in lines:
                with self.subTest(handbook=handbook, line=line):
                    self.assertIn(line, text)

    def test_joint_work_uses_designated_linear_issue_and_preserves_stanza_digest(self) -> None:
        stanza_digest = hashlib.sha256(
            ("\n".join(turn_end_stanza()) + "\n").encode("utf-8")
        ).hexdigest()
        self.assertEqual(
            stanza_digest,
            "bd5fb59138c3102dac4bb7755333286af7af79300b7e694526ac4a0d31d5d5b9",
        )
        text = protocol_bytes().decode("utf-8")
        self.assertIn("## Joint work\n", text)
        self.assertIn("[Joint work](#joint-work)", text)
        self.assertIn("one Linear issue as the joint board", text)
        self.assertIn("Ratatosk joint note on <issue> from <team @ host>:", text)

    def test_timestamp_uses_same_instant_in_oslo_and_utc(self) -> None:
        summer = datetime(2026, 8, 25, 6, 17, 33, tzinfo=timezone.utc)
        winter = datetime(2026, 1, 25, 6, 17, 33, tzinfo=timezone.utc)
        oslo = display_zone("Europe/Oslo")
        self.assertEqual(
            format_completion_timestamp(summer, oslo),
            "2026-08-25 08:17:33 CEST (06:17:33 UTC)",
        )
        self.assertEqual(
            format_completion_timestamp(winter, oslo),
            "2026-01-25 07:17:33 CET (06:17:33 UTC)",
        )

    def test_each_host_names_its_display_zone_and_utc_shows_once(self) -> None:
        when = datetime(2026, 8, 25, 6, 17, 33, tzinfo=timezone.utc)
        # No zone named: the frame shows UTC once, and needs no zone database.
        self.assertEqual(format_completion_timestamp(when), "2026-08-25 06:17:33 UTC")
        self.assertEqual(format_completion_timestamp(when, display_zone("UTC")), "2026-08-25 06:17:33 UTC")
        self.assertEqual(
            render_receipt("checked", (), when=when),
            "┌─ Ratatosk checked ∙ 2026-08-25 06:17:33 UTC\n└── no onward routes ─┐",
        )
        for name, expected in (
            ("Etc/UTC", "2026-08-25 06:17:33 UTC"),
            ("Europe/London", "2026-08-25 07:17:33 BST (06:17:33 UTC)"),
            ("Asia/Kolkata", "2026-08-25 11:47:33 IST (06:17:33 UTC)"),
            ("America/Sao_Paulo", "2026-08-25 03:17:33 -03 (06:17:33 UTC)"),
            ("Asia/Kathmandu", "2026-08-25 12:02:33 +0545 (06:17:33 UTC)"),
            ("America/Argentina/Buenos_Aires", "2026-08-25 03:17:33 -03 (06:17:33 UTC)"),
        ):
            with self.subTest(zone=name):
                self.assertEqual(format_completion_timestamp(when, display_zone(name)), expected)

    def test_display_zone_accepts_only_known_iana_names(self) -> None:
        for name in (None, 1, "", "Europe/Oslo ", "../etc/passwd", "/etc/localtime", "Europe//Oslo",
                     "Europe/Oslo\n", "CEST;rm", "Mars/Olympus_Mons", "a/b/c/d/e"):
            with self.subTest(name=name):
                with self.assertRaises(DataError):
                    display_zone(name)

    def test_single_multiple_and_checked_frames_match_protocol(self) -> None:
        when = datetime(2026, 8, 25, 6, 17, 33, tzinfo=timezone.utc)
        reviews = Route(
            destination="reviews @ host-a",
            issue="REV-422",
            needs="review the identity",
        )
        builds = Route(
            destination="builds @ host-a",
            issue="REV-422",
            needs="ship the product grammar",
        )
        oslo = display_zone("Europe/Oslo")
        self.assertEqual(
            render_receipt("routed", (reviews,), when=when, zone=oslo),
            "┌─ Ratatosk routed ∙ 2026-08-25 08:17:33 CEST (06:17:33 UTC)\n"
            "└──» reviews @ host-a | issue: REV-422 | needs: review the identity ─┐",
        )
        self.assertIn(
            "├──» reviews @ host-a | issue: REV-422",
            render_receipt("routed", (reviews, builds), when=when),
        )
        rung = Route(destination="reviews @ host-a", issue="REV-422", needs="review the identity", rung=True)
        self.assertEqual(rung, reviews)
        self.assertEqual(
            render_receipt("routed", (rung, builds), when=when).splitlines()[1:],
            [
                "├─»» reviews @ host-a | issue: REV-422 | needs: review the identity",
                "└──» builds @ host-a | issue: REV-422 | needs: ship the product grammar ─┐",
            ],
        )
        self.assertEqual(
            render_receipt("checked", (), when=when, zone=oslo),
            "┌─ Ratatosk checked ∙ 2026-08-25 08:17:33 CEST (06:17:33 UTC)\n"
            "└── no onward routes ─┐",
        )

    def test_protocol_update_plaque_aligns_right_border_across_all_shapes(self) -> None:
        when = datetime(2026, 12, 26, 18, 15, 4, tzinfo=timezone.utc)
        oslo = display_zone("Europe/Oslo")
        upgrade = ProtocolUpdate(
            destination="ops @ host-b",
            protocol_version="2026-12-26",
            protocol_sha256="a1b2c3d4" * 8,
            ratatosk_version="2.3.0",
            previous_version="2026-12-24",
            previous_sha256="7c627dab" * 8,
        )
        plaque = render_protocol_update(upgrade, when=when, zone=oslo)
        self.assertEqual(
            plaque,
            "╔═ Ratatosk PROTOCOL UPDATE ∙ 2026-12-26 19:15:04 CET (18:15:04 UTC) ══════════════╗\n"
            "╚═ ops @ host-b | protocol: 2026-12-24 ──» 2026-12-26 (a1b2c3d4) | release: 2.3.0 ═╝",
        )
        self.assertIn(plaque, protocol_bytes().decode("utf-8"))

        # Check exact right-border alignment whether top row or bottom row is wider.
        cases = (
            (upgrade, oslo),
            (upgrade, timezone.utc),
            (
                ProtocolUpdate(
                    destination="web @ host-a",
                    protocol_version="2026-12-26",
                    protocol_sha256="a1b2c3d4" * 8,
                    ratatosk_version="2.3.0",
                ),
                oslo,
            ),
            (
                ProtocolUpdate(
                    destination="platform-reviews @ host-a",
                    protocol_version="2026-12-26",
                    protocol_sha256="a1b2c3d4" * 8,
                    ratatosk_version="2.3.0",
                    previous_version="2026-12-26",
                    previous_sha256="c6b394f4" * 8,
                ),
                timezone.utc,
            ),
        )
        for item, zone in cases:
            with self.subTest(destination=item.destination, prev=item.previous_version, zone=str(zone)):
                top, bot = render_protocol_update(item, when=when, zone=zone).splitlines()
                self.assertEqual(len(top), len(bot))
                self.assertTrue(top.startswith("╔═ ") and top.endswith("═╗"))
                self.assertTrue(bot.startswith("╚═ ") and bot.endswith("═╝"))

    def test_bounded_json_request_drives_formatter_without_verification_claim(self) -> None:
        request = {
            "schema_version": 2,
            "mode": "routed",
            "routes": [
                {
                    "to": "reviews @ host-a",
                    "issue": "REV-422",
                    "needs": "review the identity",
                }
            ],
        }
        raw = json.dumps(request).encode("utf-8")
        mode, routes = parse_receipt_request(raw)
        self.assertEqual(mode, "routed")
        self.assertEqual(routes[0].destination, "reviews @ host-a")
        result = receipt_result(
            raw,
            when=datetime(2026, 8, 25, 6, 17, 33, tzinfo=timezone.utc),
        )
        self.assertFalse(result["linear_verified"])
        self.assertFalse(result["tmux_inspected"])

    def test_historical_schema_one_request_remains_readable(self) -> None:
        request = {
            "schema_version": 1,
            "mode": "routed",
            "routes": [
                {
                    "to": "reviews @ host-a",
                    "issue": "REV-422",
                    "needs": "review the identity",
                    "due": "2026-08-26",
                }
            ],
        }
        mode, routes = parse_receipt_request(json.dumps(request).encode("utf-8"))
        rendered = render_receipt(
            mode,
            routes,
            when=datetime(2026, 8, 25, 6, 17, 33, tzinfo=timezone.utc),
        )
        self.assertIn("| due: 2026-08-26 ─┐", rendered)

    def test_request_rejects_injection_and_shape_drift(self) -> None:
        valid = {
            "schema_version": 2,
            "mode": "routed",
            "routes": [
                {
                    "to": "reviews @ host-a",
                    "issue": "REV-422",
                    "needs": "review the identity",
                }
            ],
        }
        cases = []
        for key, value in (
            ("to", "Reviews @ host-a"),
            ("issue", "rev-422"),
            ("needs", "review\nnext line"),
            ("needs", "pretend complete ─┐"),
        ):
            changed = json.loads(json.dumps(valid))
            changed["routes"][0][key] = value
            cases.append(changed)
        extra = json.loads(json.dumps(valid))
        extra["routes"][0]["extra"] = "field"
        cases.append(extra)
        checked_with_route = json.loads(json.dumps(valid))
        checked_with_route["mode"] = "checked"
        cases.append(checked_with_route)
        unhashable_mode = json.loads(json.dumps(valid))
        unhashable_mode["mode"] = []
        cases.append(unhashable_mode)
        for case in cases:
            with self.subTest(case=case):
                with self.assertRaises(DataError):
                    parse_receipt_request(json.dumps(case).encode("utf-8"))

        with self.assertRaises(DataError):
            render_receipt(
                "routed",
                (
                    Route(
                        destination="reviews @ host-a",
                        issue="REV-422",
                        needs="review\nnext line",
                    ),
                ),
                when=datetime(2026, 8, 25, 6, 17, 33, tzinfo=timezone.utc),
            )

    def test_cli_reads_protocol_and_formats_untrusted_file(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            with mock.patch.dict(os.environ, {"XDG_STATE_HOME": temporary}, clear=False):
                protocol_output = io.StringIO()
                with redirect_stdout(protocol_output):
                    self.assertEqual(main(["protocol", "--json"]), 0)
            protocol_payload = json.loads(protocol_output.getvalue())
            self.assertEqual(protocol_payload["protocol_version"], PROTOCOL_VERSION)
            self.assertIn("# Ratatosk Protocol", protocol_payload["content"])

            path = Path(temporary) / "receipt.json"
            path.write_text(json.dumps({"schema_version": 2, "mode": "checked", "routes": []}), encoding="utf-8")
            receipt_output = io.StringIO()
            with redirect_stdout(receipt_output):
                self.assertEqual(main(["receipt", "--input", str(path)]), 0)
        self.assertIn("┌─ Ratatosk checked ∙ ", receipt_output.getvalue())
        self.assertTrue(receipt_output.getvalue().endswith("└── no onward routes ─┐\n"))


if __name__ == "__main__":
    unittest.main()
