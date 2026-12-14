"""Shared, renderer-neutral Drystone branding and safe text helpers."""

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Palette:
    """Tokyo Night colors, as hex strings: night by default, day for the light variant."""

    name: str = "dark"
    fg: str = "#c0caf5"
    bg: str = "#1a1b26"
    black: str = "#15161e"
    bright_black: str = "#414868"
    white: str = "#a9b1d6"
    selection: str = "#33467c"
    comment: str = "#a9b1d6"
    red: str = "#f7768e"
    orange: str = "#ff9e64"
    yellow: str = "#e0af68"
    green: str = "#9ece6a"
    teal: str = "#73daca"
    cyan: str = "#7dcfff"
    blue: str = "#7aa2f7"
    magenta: str = "#bb9af7"


TOKYO_NIGHT = Palette()

#: Tokyo Night Day colors, the automatic light variant of the same theme.
TOKYO_NIGHT_DAY = Palette(
    name="light",
    fg="#3760bf",
    bg="#e1e2e7",
    black="#e9e9ed",
    bright_black="#a1a6c5",
    white="#6172b0",
    selection="#99a7df",
    comment="#6172b0",
    red="#f52a65",
    orange="#b15c00",
    yellow="#8c6c3e",
    green="#587539",
    teal="#118c74",
    cyan="#007197",
    blue="#2e7de9",
    magenta="#9854f1",
)

ART = (
    " ██████╗ ██████╗ ██╗   ██╗███████╗████████╗ ██████╗ ███╗   ██╗███████╗",
    " ██╔══██╗██╔══██╗╚██╗ ██╔╝██╔════╝╚══██╔══╝██╔═══██╗████╗  ██║██╔════╝",
    " ██║  ██║██████╔╝ ╚████╔╝ ███████╗   ██║   ██║   ██║██╔██╗ ██║█████╗",
    " ██║  ██║██╔══██╗  ╚██╔╝  ╚════██║   ██║   ██║   ██║██║╚██╗██║██╔══╝",
    " ██████╔╝██║  ██║   ██║   ███████║   ██║   ╚██████╔╝██║ ╚████║███████╗",
    " ╚═════╝ ╚═╝  ╚═╝   ╚═╝   ╚══════╝   ╚═╝    ╚═════╝ ╚═╝  ╚═══╝╚══════╝",
)

#: Art gradient, left to right: magenta -> blue -> cyan.
GRADIENT = (TOKYO_NIGHT.magenta, TOKYO_NIGHT.blue, TOKYO_NIGHT.cyan)

#: Complete CSI, OSC/DCS/APC or FE escape sequences in untrusted data.
ANSI_SEQUENCE = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[PX^_][^\x1b]*\x1b\\|[@-Z\\-_])"
)
CONTROL_CHARACTERS = re.compile(
    "[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]"
)


def sanitize_text(text: str) -> str:
    """Remove terminal controls and neutralize untrusted visible text."""
    from drystone.privacy.redact import neutralize_untrusted

    return neutralize_untrusted(CONTROL_CHARACTERS.sub("", ANSI_SEQUENCE.sub("", text)))
