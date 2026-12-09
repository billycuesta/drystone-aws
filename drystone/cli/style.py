"""Tokyo Night palette, ANSI true-color helpers and terminal width math.

Color is decided once per stream: it is on for a TTY, off when ``NO_COLOR`` is
set (https://no-color.org), and forced on by ``FORCE_COLOR``. Every renderer
receives a ``Style`` so tests can compare plain text.

The width helpers are shared by the banner and the chat panel renderers. They count
terminal cells, not characters: East Asian wide characters take two cells and
ANSI escape sequences take none.
"""

import os
import re
import unicodedata
from dataclasses import dataclass
from typing import TextIO

from drystone.brand import TOKYO_NIGHT, Palette
from drystone.brand import sanitize_text as sanitize_text

RESET = "\033[0m"
BOLD = "\033[1m"

#: One ANSI escape sequence: a control sequence introducer or an FE escape.
ANSI_ESCAPE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[@-Z\\-_]")
ELLIPSIS = "…"


def hex_to_rgb(value: str) -> tuple[int, int, int]:
    value = value.lstrip("#")
    return int(value[0:2], 16), int(value[2:4], 16), int(value[4:6], 16)


def rgb_to_hex(rgb: tuple[int, int, int]) -> str:
    return "#{:02x}{:02x}{:02x}".format(*rgb)


def gradient(stops: tuple[str, ...], position: float) -> str:
    """Color at ``position`` (0..1) of a linear gradient through ``stops``."""
    if len(stops) == 1:
        return stops[0]
    position = min(max(position, 0.0), 1.0)
    scaled = position * (len(stops) - 1)
    index = min(int(scaled), len(stops) - 2)
    local = scaled - index
    start, end = hex_to_rgb(stops[index]), hex_to_rgb(stops[index + 1])
    mixed = tuple(round(a + (b - a) * local) for a, b in zip(start, end, strict=True))
    return rgb_to_hex(mixed)  # type: ignore[arg-type]


def color_enabled(stream: TextIO, environ: dict[str, str] | None = None) -> bool:
    env = os.environ if environ is None else environ
    if env.get("NO_COLOR"):
        return False
    if env.get("FORCE_COLOR"):
        return True
    isatty = getattr(stream, "isatty", None)
    return bool(isatty and isatty())


@dataclass(frozen=True)
class Style:
    """Paints text with palette colors, or returns it unchanged when color is off."""

    color: bool = True
    palette: Palette = TOKYO_NIGHT

    def paint(self, text: str, hex_color: str, *, bold: bool = False) -> str:
        if not self.color or not text:
            return text
        r, g, b = hex_to_rgb(hex_color)
        prefix = f"{BOLD if bold else ''}\033[38;2;{r};{g};{b}m"
        return f"{prefix}{text}{RESET}"

    def bold(self, text: str) -> str:
        return f"{BOLD}{text}{RESET}" if self.color and text else text


# --- Terminal width helpers --------------------------------------------------


def _char_cells(char: str) -> int:
    return 2 if unicodedata.east_asian_width(char) in ("W", "F") else 1


def display_width(text: str) -> int:
    """Terminal cell width; wide characters (emoji, CJK) take two cells."""
    return sum(_char_cells(char) for char in text)


def strip_ansi(text: str) -> str:
    """Remove ANSI escape sequences, leaving the text the reader sees."""
    return ANSI_ESCAPE.sub("", text)


def _visible_width(text: str) -> int:
    return display_width(strip_ansi(text))


def _split_cells(text: str, limit: int) -> tuple[str, str]:
    """Split ``text`` where it fills ``limit`` visible cells; escapes stay attached."""
    head: list[str] = []
    used = 0
    position = 0
    while position < len(text):
        escape = ANSI_ESCAPE.match(text, position)
        if escape:
            head.append(escape.group())
            position = escape.end()
            continue
        char = text[position]
        width = _char_cells(char)
        if used + width > limit:
            break
        head.append(char)
        used += width
        position += 1
    return "".join(head), text[position:]


def _seal(head: str, rest: str) -> str:
    """Reset a painted fragment so a cut cannot bleed into the text after it."""
    if rest and ANSI_ESCAPE.search(head) and not head.endswith(RESET):
        return head + RESET
    return head


def truncate(text: str, width: int) -> str:
    """Cut ``text`` to ``width`` cells, marking the cut with an ellipsis."""
    if width <= 0:
        return ""
    if _visible_width(text) <= width:
        return text
    if width == 1:
        return ELLIPSIS
    head, rest = _split_cells(text, width - 1)
    return _seal(head, rest) + ELLIPSIS


def wrap_text(text: str, width: int, indent: str = "", hanging: str = "") -> str:
    """Wrap ``text`` to ``width`` cells, collapsing runs of spaces.

    ``indent`` prefixes the first line and ``hanging`` every continuation line, so a
    labelled block stays readable: ``wrap_text(risk, 60, "Risk: ", "      ")``. Words
    that cannot fit on a line of their own are broken at the cell boundary, which may
    overflow by one cell for a single wide character.
    """
    width = max(width, 1)
    lines: list[str] = []
    for source_line in text.split("\n"):
        words = source_line.split()
        if not words:
            lines.append("")
            continue
        prefix = indent
        while words:
            limit = max(width - _visible_width(prefix), 1)
            fill: list[str] = []
            used = 0
            while words:
                word = words[0]
                cells = _visible_width(word)
                extra = cells + 1 if fill else cells
                if used + extra > limit:
                    break
                fill.append(word)
                words.pop(0)
                used += extra
            if not fill:
                head, rest = _split_cells(words[0], limit)
                if not strip_ansi(head) and strip_ansi(words[0]):
                    head, rest = _split_cells(words[0], limit + 1)
                if strip_ansi(rest):
                    words[0] = rest
                else:
                    head += rest
                    words.pop(0)
                fill.append(head)
            line = prefix + " ".join(fill)
            lines.append(_seal(line, " ".join(words)) if words else line)
            prefix = hanging
    return "\n".join(lines)
