import random

import pytest
from ttylib import screen


def lines(data: bytes, columns: int = 20, rows: int = 4):
    return screen.render(data, columns, rows)


@pytest.mark.parametrize(
    "data, expected",
    [
        (b"one\r\ntwo", ["one", "two"]),
        (b"one\r\n\x1b[31mred\x1b[0m", ["one", "red"]),
        (b"50%\r100%", ["100%"]),
        (b"ett\x08 \x08c", ["etc"]),
        (b"a\tb", ["a       b"]),
        (b"abcdef\x1b[3D\x1b[K", ["abc"]),
        (b"abcdef\x1b[4D\x1b[2P", ["abef"]),
        (b"abef\x1b[2D\x1b[2@cd", ["abcdef"]),
        (b"\x1b[2;3Hx", ["  x"]),
        (b"\x1b(0lqk\x1b(B", ["+-+"]),
        ("€ é\r\n".encode(), ["€ é"]),
        (b"", []),
    ],
)
def test_rendering(data, expected):
    assert lines(data) == expected


def test_scrolled_lines_are_kept():
    data = b"\r\n".join(b"line %d" % number for number in range(50))
    assert lines(data) == [f"line {number}" for number in range(50)]


def test_cleared_screen_is_kept():
    assert lines(b"secret plan\r\n\x1b[H\x1b[2Jclean") == ["secret plan", "clean"]


def test_long_line_wraps_at_the_window_width():
    assert lines(b"abcdefgh", columns=5) == ["abcde", "fgh"]


def test_line_of_exactly_the_window_width_does_not_add_a_line():
    assert lines(b"abcde\r\nf", columns=5) == ["abcde", "f"]


def test_editor_screen_is_separated():
    found = lines(b"$ vi x\r\n\x1b[?1049h\x1b[HHELLO\x1b[?1049l$ ")
    assert found == [
        "$ vi x",
        "--- full-screen program ---",
        "HELLO",
        "--- end of full-screen program ---",
        "$",
    ]


def test_window_title_is_not_on_the_screen():
    data = b"\x1b]0;root@host: /tmp\x07$ "
    assert screen.render(data, 20, 4) == ["$"]


def test_scroll_region_does_not_fill_the_transcript():
    data = b"head\r\n\x1b[2;4r\x1b[4;1H" + b"\nx\r" * 20
    assert lines(data)[0] == "head"
    assert len(lines(data)) <= 4


@pytest.mark.parametrize("columns, rows", [(0, 0), (1, 1), (65535, 65535)])
def test_odd_window_sizes(columns, rows):
    assert screen.render(b"ab\r\ncd\x1b[H\x1b[2J", columns, rows)


def test_random_bytes_do_not_break_it():
    generator = random.Random(1)
    pieces = [b"\x1b[", b"\x1b]", b"\x1b", b"9999", b"1049", b"\n", b"\r", b"ab"]
    pieces += [bytes([value]) for value in b";?HrLMST@PJh"]
    for _ in range(300):
        lines(b"".join(generator.choice(pieces) for _ in range(200)))
        lines(bytes(generator.randrange(256) for _ in range(500)))


@pytest.mark.parametrize(
    "data, expected",
    [
        (b"08;user=x;host=y\x1b\\$ id", ["$ id"]),
        (b"ost: /tmp\x07$ id", ["$ id"]),
        (b"[0m$ id", ["$ id"]),
        (b"1;32m$ id", ["$ id"]),
        (b"12m of rope\r\n$ id\x07", ["12m of rope", "$ id"]),
        (b"half a line\r\n$ id", ["half a line", "$ id"]),
    ],
)
def test_sequence_whose_start_was_overwritten(data, expected):
    assert screen.render(data, 40, 5, start_lost=True) == expected
