"""Generate the Ratatosk-owned tmux layout for the persistent marker.

The reader publishes data options (``@ratatosk_state``, ``@ratatosk_count``,
``@ratatosk_id_1`` .. ``@ratatosk_id_24`` and, with a heartbeat bound, ``@ratatosk_stale``)
next to the unchanged ``@ratatosk_pending`` text. This module turns host inputs (colours and an optional anchor column) into tmux
configuration lines that lay those options out. Hosts never parse marker text and never
cut the identifier list: Ratatosk owns the fit and the single ``+N``.

The output is static tmux configuration. It contains no shell, no ``run-shell``, and no
command that reads the server; tmux evaluates it while drawing the status line.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .common import DataError, is_plain_int
from .relay import TMUX_LAYOUT_MAX_IDS


PREFIX = "@ratatosk_f_"
LAYOUT_OPTION = "@ratatosk_layout"
COLOUR_RE = re.compile(r"(#[0-9A-Fa-f]{6}|default|colou?r[0-9]{1,3}|[a-z]{3,16})\Z")
MAX_COLUMN = 999
# Fixed display widths of the frame pieces. tmux cannot measure literal text without a
# format inside it, so the generator adds these constants and tmux measures only ids.
CORNER_W = 1  # "└" or "┴"
HEAD_W = 13  # "──» pending: "; the stale head "──» stale: " is narrower, so the fit stays safe
TAIL_W = 3  # " ─┐"
LEFT_W = 6  # "[─ " cap plus " ──" into the corner; arrows point only with the flow
# The left side holds at most one id for every three on the right (owner design: 1/4 to 1/3).
LEFT_RATIO = 3
CLEAR_TEXT = "no pending routes"

COUNT = "#{@ratatosk_count}"
STATE = "#{@ratatosk_state}"
# The reader sets 1 while the watcher heartbeat is stale, 0 otherwise.
STALE = "#{==:#{@ratatosk_stale},1}"
LEFT_BLOCK = "#{E:status-left}#{W:#{E:window-status-format},#{E:window-status-current-format}}"


@dataclass(frozen=True)
class Style:
    frame: str = "default"
    label: str = "default"
    ids: str = "default"
    background: str | None = None
    bold: bool = False

    def validate(self) -> None:
        if not isinstance(self.bold, bool):
            raise DataError("bold must be a boolean")
        for value in (self.frame, self.label, self.ids, self.background):
            if value is not None and COLOUR_RE.fullmatch(value) is None:
                raise DataError(f"colour {value!r} must be #RRGGBB, colourN, or a tmux colour name")


def _opt(name: str) -> str:
    return f"#{{E:{PREFIX}{name}}}"


def _sub(left: str, right: str | int) -> str:
    return f"#{{e|-|:{left},{right}}}"


def _add(left: str, right: str | int) -> str:
    return f"#{{e|+|:{left},{right}}}"


def _le(left: str, right: str) -> str:
    return f"#{{e|<=|:{left},{right}}}"


def _ge(left: str, right: str | int) -> str:
    return f"#{{e|>=|:{left},{right}}}"


def _and(left: str, right: str) -> str:
    return f"#{{&&:{left},{right}}}"


def _if(condition: str, then: str, otherwise: str) -> str:
    return f"#{{?{condition},{then},{otherwise}}}"


def _ids(first: int, last: int) -> str:
    """Identifiers first..last (1-based, inclusive), joined with an escaped ', '."""
    return "#, ".join(f"#{{@ratatosk_id_{index}}}" for index in range(first, last + 1))


def _hidden(shown: int) -> str:
    return _sub(COUNT, shown)


def _suffix_width(shown: int) -> str:
    hidden = _hidden(shown)
    return _if(f"#{{e|>|:{hidden},0}}", _add(f"#{{w:{hidden}}}", 2), "0")


def _colours(style: Style) -> dict[str, str]:
    # One attribute per #[...] directive: a comma inside a directive would split a tmux
    # conditional that embeds it.
    attributes = "#[bold]" if style.bold else "#[nobold]"
    base = f"#[bg={style.background}]" if style.background else "#[bg=default]"
    return {
        "frame": f"{base}#[fg={style.frame}]{attributes}",
        "label": f"#[fg={style.label}]",
        "ids": f"#[fg={style.ids}]",
        "frame_only": f"#[fg={style.frame}]",
    }


def _right(k: int, shown: str, colours: dict[str, str]) -> str:
    """The marker from its corner rightwards, without the corner glyph."""
    hidden = _sub(COUNT, shown)
    body = f"{colours['frame_only']}──» {colours['label']}{_opt('head')}: "
    if k:
        body += f"{colours['ids']}{_opt(f'ids{k}')}"
        plus = f" {colours['label']}+{hidden}"
    else:
        plus = f"{colours['label']}+{hidden}"
    body += _if(f"#{{e|>|:{hidden},0}}", plus, "")
    return body + f"{colours['frame_only']} ─┐"


def build_options(
    *,
    anchor: int | None,
    min_width: int = 0,
    style: Style = Style(),
) -> list[tuple[str, str]]:
    """Return ordered (option, value) pairs. ``anchor=None`` gives the centred layout."""
    style.validate()
    if anchor is not None and (not is_plain_int(anchor) or not 1 <= anchor <= MAX_COLUMN):
        raise DataError(f"anchor column must be 1-{MAX_COLUMN}")
    if not is_plain_int(min_width) or not 0 <= min_width <= MAX_COLUMN:
        raise DataError(f"minimum width must be 0-{MAX_COLUMN}")
    colours = _colours(style)
    options: list[tuple[str, str]] = []

    def put(name: str, value: str) -> None:
        options.append((PREFIX + name, value))

    put("left", LEFT_BLOCK)
    put("head", _if(STALE, "stale", "pending"))
    put("lw", f"#{{w:{_opt('left')}}}")
    put("rw", "#{w:#{E:status-right}}")
    for k in range(1, TMUX_LAYOUT_MAX_IDS + 1):
        put(f"ids{k}", _ids(1, k))
        put(f"iw{k}", f"#{{w:{_opt(f'ids{k}')}}}")

    def layout(mode: str) -> str:
        """Build one layout ('anchor' or 'centre') and return its top-level expression."""
        anchored = mode == "anchor"
        p = f"{mode}_"
        if anchored:
            put(p + "room", _sub(_sub(_sub("#{client_width}", anchor), _opt("rw")), 1))
            put(p + "lroom", _sub(_sub(str(anchor), _opt("lw")), 1))
            put(p + "pad", f"#[default]#{{R: ,{_sub(str(anchor), _opt('lw'))}}}")
        else:
            widest = _if(f"#{{e|>|:{_opt('lw')},{_opt('rw')}}}", _opt("lw"), _opt("rw"))
            put(p + "room", _sub(_sub("#{client_width}", f"#{{e|*|:{widest},2}}"), 2))
            put(p + "pad", "#[align=absolute-centre]")
        room = _opt(p + "room")
        pad = _opt(p + "pad")

        def fits(k: int) -> str:
            width = _add(_add(_opt(f"iw{k}"), CORNER_W + HEAD_W + TAIL_W), _suffix_width(k))
            return _and(_ge(COUNT, k), _le(width, room))

        # Every drawn variant lives in its own option, so conditionals only ever embed
        # #{E:...} references and never split on text inside a variant.
        for k in range(TMUX_LAYOUT_MAX_IDS, 0, -1):
            put(f"{p}fit{k}", fits(k))
            put(f"{p}plain{k}", f"{pad}{colours['frame']}└{_right(k, str(k), colours)}")
            choice = _opt(f"{p}plain{k}")
            left_max = min(k // LEFT_RATIO, TMUX_LAYOUT_MAX_IDS - k) if anchored else 0
            # Ascending j nests the largest left side outermost: the most left ids that fit win.
            for j in range(1, left_max + 1):
                left_ids = _ids(k + 1, k + j)
                left_w = _add(f"#{{w:{left_ids}}}", LEFT_W)
                put(f"{p}lfit{k}_{j}", _and(_ge(COUNT, k + j), _le(left_w, _opt(p + "lroom"))))
                left_pad = f"#[default]#{{R: ,{_sub(_sub(str(anchor), _opt('lw')), left_w)}}}"
                put(
                    f"{p}draw{k}_{j}",
                    f"{left_pad}{colours['frame']}[─ {colours['ids']}{left_ids}"
                    f"{colours['frame_only']} ──┴{_right(k, str(k + j), colours)}",
                )
                choice = _if(_opt(f"{p}lfit{k}_{j}"), _opt(f"{p}draw{k}_{j}"), choice)
            put(f"{p}pick{k}", choice)

        put(p + "plain0", f"{pad}{colours['frame']}└{_right(0, '0', colours)}")
        pending = _opt(p + "plain0")
        for k in range(1, TMUX_LAYOUT_MAX_IDS + 1):
            pending = _if(_opt(f"{p}fit{k}"), _opt(f"{p}pick{k}"), pending)
        put(p + "pending", pending)
        put(
            p + "unrouted",
            f"{pad}{colours['frame']}└──» {colours['label']}unrouted: "
            f"{colours['ids']}{COUNT}{colours['frame_only']} ─┐",
        )
        # A silent watcher with no route id to show: one fixed word in the label colour.
        put(p + "stale", f"{pad}{colours['frame']}└── {colours['label']}stale{colours['frame_only']} ─┐")
        # The clear state recedes: all of it in the frame colour, never bold, so only
        # pending work draws the eye.
        put(p + "clear", f"{pad}{colours['frame']}#[nobold]└── {CLEAR_TEXT} ─┐")
        # A reader older than this layout publishes only the text marker; show it unchanged.
        put(p + "legacy", f"{pad}{colours['frame']}{colours['ids']}#{{@ratatosk_pending}}")
        state = _if(
            f"#{{==:{STATE},pending}}",
            _opt(p + "pending"),
            _if(
                STALE,
                _opt(p + "stale"),
                _if(
                    f"#{{==:{STATE},unrouted}}",
                    _opt(p + "unrouted"),
                    _if(
                        f"#{{==:{STATE},clear}}",
                        _opt(p + "clear"),
                        _if("#{@ratatosk_pending}", _opt(p + "legacy"), ""),
                    ),
                ),
            ),
        )
        put(p + "marker", state)
        return _opt(p + "marker")

    centre = layout("centre")
    if anchor is None:
        top = centre
    else:
        anchored = layout("anchor")
        top = anchored if min_width == 0 else _if(_ge("#{client_width}", min_width), anchored, centre)
    options.append((LAYOUT_OPTION, top))
    return options


STATUS_FORMAT = (
    "#[align=left]#{E:status-left}#[list=on align=left]"
    "#{W:#{E:window-status-format},#{E:window-status-current-format}}"
    "#[nolist align=left]#{E:@ratatosk_layout}#[default]#[align=right]#{E:status-right}"
)


def render_config(options: list[tuple[str, str]], *, status_format: bool = True) -> str:
    lines = [
        "# Generated by ratatoskctl tmux-format. Regenerate instead of editing; see PROVISIONING.md section 6.",
    ]
    for name, value in options:
        if "'" in value or "\n" in value:
            raise DataError("generated tmux value cannot be quoted safely")
        lines.append(f"set -g {name} '{value}'")
    if status_format:
        lines.append(f"set -g 'status-format[0]' '{STATUS_FORMAT}'")
    return "\n".join(lines) + "\n"
