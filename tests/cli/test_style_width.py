"""Tests for the width helpers: display width, ANSI stripping, wrapping, truncating."""

import pytest

from drystone.cli.style import Style, display_width, strip_ansi, truncate, wrap_text

PLAIN = Style(color=False)
COLOR = Style(color=True)

CJK = "説明文です"  # five wide characters: ten terminal cells
LOCKED = "🔒 locked resource"


def test_display_width_counts_terminal_cells() -> None:
    assert display_width("abc") == 3
    assert display_width(CJK) == 10
    assert display_width(LOCKED) == 18  # the emoji takes two cells


def test_strip_ansi_removes_paint_but_keeps_text() -> None:
    painted = COLOR.bold("root") + " " + COLOR.paint("failed", COLOR.palette.red, bold=True)
    assert "\033[" in painted
    assert strip_ansi(painted) == "root failed"
    assert strip_ansi("plain") == "plain"
    assert strip_ansi("") == ""


@pytest.mark.parametrize(
    ("text", "width", "expected"),
    [
        ("hello world", 20, "hello world"),
        ("hello world", 11, "hello world"),
        ("hello world", 8, "hello w…"),
        ("", 40, ""),
        ("a", 1, "a"),
        ("abc", 1, "…"),
        ("abc", 0, ""),
        (CJK, 10, CJK),
        (CJK, 7, "説明文…"),
        (CJK, 6, "説明…"),
        (LOCKED, 8, "🔒 lock…"),
    ],
)
def test_truncate_cuts_to_cells_and_adds_an_ellipsis(text: str, width: int, expected: str) -> None:
    assert truncate(text, width) == expected
    assert display_width(strip_ansi(truncate(text, width))) <= max(width, 0)


def test_truncate_keeps_ansi_sequences_intact() -> None:
    painted = COLOR.paint("hello world", COLOR.palette.blue)

    cut = truncate(painted, 8)

    assert strip_ansi(cut) == "hello w…"
    assert cut.startswith("\033[")  # the escape survives so the terminal can reset
    assert display_width(strip_ansi(cut)) == 8


@pytest.mark.parametrize("width", [20, 40, 80, 120])
def test_wrap_text_never_exceeds_the_width(width: int) -> None:
    text = (
        "Unprotected root credentials can expose account-wide control, including security "
        "settings, data access, and billing, and they are frequently shared by several "
        "administrators without any rotation policy or audit trail at all."
    )

    wrapped = wrap_text(text, width)

    for line in wrapped.split("\n"):
        assert display_width(line) <= width
    assert strip_ansi(wrapped).replace("\n", " ") == text


def test_wrap_text_uses_first_line_and_hanging_indents() -> None:
    text = "one two three four five six"

    wrapped = wrap_text(text, 20, indent="Fix:  ", hanging="      ")

    assert wrapped == "Fix:  one two three\n      four five six"


def test_wrap_text_counts_wide_characters() -> None:
    assert wrap_text(CJK, 6) == "説明文\nです"
    assert wrap_text(LOCKED, 10) == "🔒 locked\nresource"


def test_wrap_text_breaks_words_longer_than_the_width() -> None:
    assert wrap_text("supercalifragilistic", 10) == "supercalif\nragilistic"
    assert wrap_text(CJK, 5) == "説明\n文で\nす"


def test_wrap_text_handles_empty_and_blank_input() -> None:
    assert wrap_text("", 40) == ""
    assert wrap_text("   ", 40) == ""
    assert wrap_text("a\n\nb", 40) == "a\n\nb"


def test_wrap_text_collapses_repeated_spaces() -> None:
    assert wrap_text("done.  Move on.", 40) == "done. Move on."


def test_wrap_text_preserves_ansi_without_counting_it() -> None:
    painted = COLOR.paint("hello world", COLOR.palette.green)

    wrapped = wrap_text(painted, 5)

    assert [strip_ansi(line) for line in wrapped.split("\n")] == ["hello", "world"]
    for line in wrapped.split("\n"):
        assert display_width(strip_ansi(line)) <= 5


def test_wrap_text_survives_an_indent_wider_than_the_width() -> None:
    wrapped = wrap_text("alpha beta", 4, indent="Risk: ", hanging="      ")

    assert strip_ansi(wrapped).replace("\n", " ").startswith("Risk:")
