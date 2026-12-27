from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from ratatosk.common import DataError
from ratatosk.relay import (
    TMUX_LAYOUT_MAX_IDS,
    TMUX_STALE_MARKER,
    IssueEvent,
    make_relay_record,
    render_layout_data,
    render_pending_status,
    validate_relay,
)
from ratatosk.tmux_format import LAYOUT_OPTION, Style, build_options, render_config


WHEN = datetime(2026, 11, 1, 12, 0, tzinfo=timezone.utc)


def record(identifiers, *, pending=True, flags=()):
    events = [IssueEvent(identifier, False, pending, tuple(flags)) for identifier in identifiers]
    return validate_relay(make_relay_record("reviews", 1, WHEN, events), allowed_lane="reviews")


def ids(count: int) -> list[str]:
    return [f"ENG-{100 + index}" for index in range(count)]


class LayoutDataTests(unittest.TestCase):
    def test_pending_publishes_sorted_ids_and_full_count(self) -> None:
        data = render_layout_data(record(["UI-7", "ENG-2", "API-9"]))
        self.assertEqual(data["state"], "pending")
        self.assertEqual(data["count"], "3")
        self.assertEqual([data["id_1"], data["id_2"], data["id_3"]], ["API-9", "ENG-2", "UI-7"])
        self.assertEqual({data[f"id_{index}"] for index in range(4, TMUX_LAYOUT_MAX_IDS + 1)}, {""})
        self.assertEqual(len(data), 2 + TMUX_LAYOUT_MAX_IDS)

    def test_count_stays_full_beyond_the_published_ids(self) -> None:
        data = render_layout_data(record(ids(40)))
        self.assertEqual(data["count"], "40")
        self.assertEqual(data[f"id_{TMUX_LAYOUT_MAX_IDS}"], ids(40)[TMUX_LAYOUT_MAX_IDS - 1])
        # The text marker keeps its own 80-byte budget unchanged.
        self.assertLessEqual(len(render_pending_status(record(ids(40))).encode("utf-8")), 108)

    def test_zero_pending_is_clear_and_text_marker_stays_empty(self) -> None:
        cleared = record(["ENG-1"], pending=False)
        self.assertEqual(render_pending_status(cleared), "")
        data = render_layout_data(cleared)
        self.assertEqual((data["state"], data["count"], data["id_1"]), ("clear", "0", ""))

    def test_unrouted_publishes_only_the_count(self) -> None:
        data = render_layout_data(record(["ENG-1", "ENG-2"], flags=("route_unconfigured",)))
        self.assertEqual((data["state"], data["count"], data["id_1"]), ("unrouted", "2", ""))

    def test_stale_marker_keeps_ids_and_fits_the_same_budget(self) -> None:
        # the last known ids stay visible; only the word changes.
        self.assertEqual(render_pending_status(record(["UI-7", "ENG-2"]), stale=True),
                         "└──» stale: ENG-2, UI-7 ─┐")
        long = render_pending_status(record(ids(40)), stale=True)
        self.assertTrue(long.startswith("└──» stale: ENG-100, "), long)
        self.assertLessEqual(len(long.encode("utf-8")), 108)
        # The same ids and +N as the pending marker: the stale head is shorter.
        self.assertEqual(long.removeprefix("└──» stale: "),
                         render_pending_status(record(ids(40))).removeprefix("└──» pending: "))
        self.assertEqual(render_pending_status(record(["ENG-1"], pending=False), stale=True), TMUX_STALE_MARKER)
        self.assertEqual(render_pending_status({"issues": ()}, stale=True), "└── stale ─┐")
        unrouted = record(["ENG-1", "ENG-2"], flags=("route_unconfigured",))
        self.assertEqual(render_pending_status(unrouted, stale=True), TMUX_STALE_MARKER)
        self.assertLessEqual(len(TMUX_STALE_MARKER.encode("utf-8")), 108)

    def test_stale_option_is_published_only_when_checked(self) -> None:
        self.assertNotIn("stale", render_layout_data(record(["ENG-1"])))
        self.assertEqual(render_layout_data(record(["ENG-1"]), stale=False)["stale"], "0")
        data = render_layout_data(record(["ENG-1"]), stale=True)
        self.assertEqual((data["state"], data["id_1"], data["stale"]), ("pending", "ENG-1", "1"))
        self.assertEqual(len(data), 3 + TMUX_LAYOUT_MAX_IDS)

    def test_values_are_plain_ascii_tokens(self) -> None:
        data = render_layout_data(record(ids(30)))
        for value in data.values():
            self.assertRegex(value, r"\A[A-Za-z0-9-]*\Z")


class GeneratorTests(unittest.TestCase):
    def test_rejects_colours_that_could_inject_format(self) -> None:
        for colour in ("red]#{x}", "#12345", "#(id)", "a,b", "", "RED"):
            with self.subTest(colour=colour), self.assertRaises(DataError):
                build_options(anchor=None, style=Style(ids=colour))
        build_options(anchor=None, style=Style("#767676", "colour255", "magenta", "default"))

    def test_rejects_out_of_range_columns(self) -> None:
        for anchor in (0, -1, 1000):
            with self.subTest(anchor=anchor), self.assertRaises(DataError):
                build_options(anchor=anchor)
        with self.assertRaises(DataError):
            build_options(anchor=100, min_width=1000)

    def test_output_is_write_free_static_configuration(self) -> None:
        for anchor in (None, 100):
            text = render_config(build_options(anchor=anchor, min_width=160 if anchor else 0))
            with self.subTest(anchor=anchor):
                self.assertNotIn("#(", text)  # tmux runs #(...) as a shell command
                for line in text.splitlines()[1:]:
                    self.assertRegex(line, r"\Aset -g '?@?[a-z_\[\]0-9-]+'? '[^'\n]*'\Z")
                for word in ("run-shell", "if-shell", "source", "send-keys", "capture-pane", "@ratatosk_pending '"):
                    self.assertNotIn(word, text)
                self.assertIn(LAYOUT_OPTION, text)
                self.assertIn("#{E:@ratatosk_layout}", text)

    def test_clear_state_uses_only_the_frame_colour(self) -> None:
        style = Style(frame="#767676", label="#FFFFFF", ids="#DB61A2", background="#1A1A1A", bold=True)
        options = dict(build_options(anchor=100, min_width=160, style=style))
        for mode in ("anchor", "centre"):
            clear = options[f"@ratatosk_f_{mode}_clear"]
            with self.subTest(mode=mode):
                self.assertNotIn("#FFFFFF", clear)
                self.assertNotIn("#DB61A2", clear)
                self.assertIn("#[fg=#767676]", clear)
                self.assertTrue(clear.endswith("#[nobold]└── no pending routes ─┐"), clear)
        # Pending work keeps the label and id colours.
        self.assertIn("#[fg=#FFFFFF]#{E:@ratatosk_f_head}: ", options["@ratatosk_f_anchor_plain1"])
        self.assertEqual(options["@ratatosk_f_head"], "#{?#{==:#{@ratatosk_stale},1},stale,pending}")
        # A stale marker without ids draws its word in the label colour.
        for mode in ("anchor", "centre"):
            self.assertTrue(options[f"@ratatosk_f_{mode}_stale"].endswith(
                "#[fg=#767676]#[bold]└── #[fg=#FFFFFF]stale#[fg=#767676] ─┐"))

    def test_options_only_omits_status_format(self) -> None:
        text = render_config(build_options(anchor=None), status_format=False)
        self.assertNotIn("'status-format[0]'", text)


@unittest.skipUnless(
    os.environ.get("RATATOSK_TMUX_INTEGRATION") == "1" and shutil.which("tmux"),
    "set RATATOSK_TMUX_INTEGRATION=1 to exercise only the isolated ratatosk-test socket",
)
class IsolatedLayoutIntegrationTest(unittest.TestCase):
    """Evaluate the generated layout on the isolated socket only (never a shared server)."""

    ANCHOR = 100

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.env = {**os.environ, "TMUX_TMPDIR": os.environ.get("TMPDIR", "/dev/shm")}
        self.tmux("-f", "/dev/null", "new-session", "-d", "-s", "layout", "sleep 60")
        self.tmux("set-option", "-t", "=layout:", "status-left", "#[bold] layout ")
        self.tmux("set-option", "-t", "=layout:", "status-right", " 2026-11-01 14:30 host ")
        self.tmux("set-option", "-g", "window-status-format", " #I win ")
        self.tmux("set-option", "-g", "window-status-current-format", " #I win ")
        # " layout " (8) + " 0 win " (7)
        self.left_width = 15

    def tearDown(self) -> None:
        subprocess.run(
            ["tmux", "-L", "ratatosk-test", "kill-server"],
            env=self.env, stdin=subprocess.DEVNULL, capture_output=True, check=False,
        )
        self.temporary.cleanup()

    def tmux(self, *args: str) -> str:
        result = subprocess.run(
            ["tmux", "-L", "ratatosk-test", *args],
            env=self.env, stdin=subprocess.DEVNULL, capture_output=True, text=True, check=True,
        )
        return result.stdout

    def render(
        self, width: int, identifiers: list[str], *, anchor: int | None, stale: bool | None = None, flags=()
    ) -> str:
        config = render_config(build_options(anchor=anchor, min_width=160 if anchor else 0))
        # A detached session has no client; substitute the width a client would report.
        path = Path(self.temporary.name) / "layout.conf"
        path.write_text(config.replace("#{client_width}", str(width)), encoding="utf-8")
        self.tmux("source-file", str(path))
        data = render_layout_data(
            record(identifiers, flags=flags) if identifiers else record(["ENG-1"], pending=False),
            stale=stale,
        )
        command: list[str] = []
        for name, value in data.items():
            command += ["set-option", "-t", "=layout:", f"@ratatosk_{name}", value, ";"]
        self.tmux(*command[:-1])
        drawn = self.tmux("display-message", "-t", "=layout:", "-p", "#{E:@ratatosk_layout}")
        return re.sub(r"#\[[^\]]*\]", "", drawn.rstrip("\n"))

    def parts(self, text: str) -> tuple[list[str], list[str], int]:
        left = text.split(" ──┴")[0].strip().removeprefix("[─ ") if "┴" in text else ""
        right = re.split("──» (?:pending|stale): ", text)[1].removesuffix(" ─┐")
        hidden = 0
        match = re.search(r" ?\+([0-9]+)\Z", right)
        if match:
            hidden = int(match.group(1))
            right = right[: match.start()]
        split = lambda value: [token for token in value.strip().split(", ") if token]  # noqa: E731
        return split(left), split(right), hidden

    def test_anchor_layout_keeps_the_corner_and_one_plus_count(self) -> None:
        for width, count in ((200, 1), (200, 7), (200, 9), (200, 14), (200, 40), (300, 30), (161, 12)):
            with self.subTest(width=width, count=count):
                text = self.render(width, ids(count), anchor=self.ANCHOR)
                corner = "┴" if "┴" in text else "└"
                if corner == "┴":
                    # The left end is a closed cap; arrows point only left to right.
                    self.assertTrue(text.lstrip(" ").startswith("[─ "), text)
                self.assertNotIn("«", text)
                self.assertEqual(text.index(corner) + self.left_width, self.ANCHOR)
                left, right, hidden = self.parts(text)
                self.assertEqual(len(left) + len(right) + hidden, count)
                self.assertEqual(right + left, ids(count)[: len(right) + len(left)])
                self.assertLessEqual(len(left), len(right) // 3)
                self.assertLessEqual(self.left_width + len(text) + len(" 2026-11-01 14:30 host "), width)

    def test_narrow_client_and_centre_layout_never_grow_left(self) -> None:
        for anchor in (self.ANCHOR, None):
            text = self.render(120, ids(12), anchor=anchor)
            with self.subTest(anchor=anchor):
                self.assertNotIn("┴", text)
                self.assertNotIn("[─", text)
                self.assertTrue(text.startswith("└──» pending: ENG-100"), text)
                left, right, hidden = self.parts(text)
                self.assertEqual(len(right) + hidden, 12)

    def test_clear_state_has_no_route_arrow(self) -> None:
        text = self.render(200, [], anchor=self.ANCHOR)
        self.assertEqual(text.strip(), "└── no pending routes ─┐")
        self.assertEqual(text.index("└") + self.left_width, self.ANCHOR)

    def test_stale_layout_keeps_ids_and_shows_the_fixed_word_without_them(self) -> None:
        # the reader marks a silent watcher through @ratatosk_stale.
        for anchor in (self.ANCHOR, None):
            with self.subTest(anchor=anchor):
                text = self.render(200, ids(3), anchor=anchor, stale=True)
                self.assertEqual(text.strip(), "└──» stale: ENG-100, ENG-101, ENG-102 ─┐")
                self.assertEqual(self.render(200, ids(3), anchor=anchor, stale=False).strip(),
                                 "└──» pending: ENG-100, ENG-101, ENG-102 ─┐")
                self.assertEqual(self.render(200, [], anchor=anchor, stale=True).strip(), "└── stale ─┐")
                unrouted = self.render(200, ["ENG-1"], anchor=anchor, stale=True, flags=("route_unconfigured",))
                self.assertEqual(unrouted.strip(), "└── stale ─┐")
        text = self.render(200, ids(40), anchor=self.ANCHOR, stale=True)
        left, right, hidden = self.parts(text)
        self.assertEqual(len(left) + len(right) + hidden, 40)
        self.assertEqual(text.index("┴" if "┴" in text else "└") + self.left_width, self.ANCHOR)

    def test_legacy_reader_text_still_shows(self) -> None:
        self.render(200, ids(2), anchor=None)
        for name in ("state", "count"):
            self.tmux("set-option", "-u", "-t", "=layout:", f"@ratatosk_{name}")
        self.tmux("set-option", "-t", "=layout:", "@ratatosk_pending", "└──» pending: ENG-100, ENG-101 ─┐")
        drawn = self.tmux("display-message", "-t", "=layout:", "-p", "#{E:@ratatosk_layout}")
        self.assertEqual(re.sub(r"#\[[^\]]*\]", "", drawn.strip()), "└──» pending: ENG-100, ENG-101 ─┐")


if __name__ == "__main__":
    unittest.main()
