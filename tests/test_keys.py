import pytest
from ttylib import keys


def texts(data: bytes, **kwargs):
    return [line.text for line in keys.typed_lines(data, **kwargs)]


@pytest.mark.parametrize(
    "data, expected",
    [
        (b"id\rls\r", ["id", "ls"]),
        (b"id\nls\n", ["id", "ls"]),
        (b"lss\x7f -l\r", ["ls -l"]),
        (b"ls\x08\x08id\r", ["id"]),
        (b"\x7f\x7fid\r", ["id"]),
        (b"wrong\x15right\r", ["right"]),
        (b"rm old new\x17\x17fresh\r", ["rm fresh"]),
        (b"at\x1b[D\x1b[Dc\r", ["cat"]),
        (b"at\x01c\x05 x\r", ["cat x"]),
        (b"at\x1bOHc\x1bOF y\r", ["cat y"]),
        (b"abc\x1b[D\x1b[D\x0b\r", ["a"]),
        (b"abc\x1b[D\x1b[D\x1b[3~\r", ["ac"]),
        ("echo é€😀\x7f\r".encode(), ["echo é€"]),
        (b"a\xffb\r", ["a\\xffb"]),
        (b"", []),
    ],
)
def test_line_editing(data, expected):
    assert texts(data) == expected


def test_keys_show_what_the_text_hides():
    (line,) = keys.typed_lines(b"rm -rf /\x7f\x7f\x7fx\r")
    assert line.keys == "rm -rf /<Backspace x3>x<Enter>"
    assert line.notes == ["edited"]


def test_recalled_history_is_not_guessed():
    (line,) = keys.typed_lines(b"\x1b[A\x1b[A -v\r")
    assert line.text == "<recalled line> -v"
    assert line.keys == "<Up x2> -v<Enter>"
    assert "from history" in line.notes


def test_completion_is_marked():
    (line,) = keys.typed_lines(b"cat /srv/le\t\r")
    assert (line.text, line.notes) == ("cat /srv/le<Tab>", ["completion"])


def test_paste_with_a_line_break_is_one_line():
    (line,) = keys.typed_lines(b"\x1b[200~echo a\necho b\x1b[201~\r")
    assert (line.text, line.notes) == ("echo a <newline> echo b", ["pasted"])


@pytest.mark.parametrize("cut", [b"200~id", b"[200~id", b"0~id", b"~id"])
def test_paste_whose_start_was_overwritten(cut):
    (line,) = keys.typed_lines(cut + b"\x1b[201~\r", start_lost=True)
    assert (line.text, line.notes, line.start_lost) == ("id", ["pasted"], True)


def test_ctrl_c_ends_a_line():
    first, second = keys.typed_lines(b"rm x\x03id\r")
    assert (first.text, first.notes) == ("rm x", ["cancelled"])
    assert second.text == "id"


def test_ctrl_d_on_an_empty_line_is_end_of_input():
    (line,) = keys.typed_lines(b"\x04")
    assert (line.keys, line.notes) == ("<Ctrl-D>", ["end of input"])


def test_unfinished_line():
    (line,) = keys.typed_lines(b"shutd")
    assert (line.text, line.finished) == ("shutd", False)


def test_terminal_replies_are_not_typed_text():
    assert texts(b"\x1b[24;80Rid\x1b[?1;2c\x1b]11;rgb:0/0/0\x07\r") == ["id"]


def test_erased_password_leaves_a_note():
    (line,) = keys.typed_lines(bytes(12) + b"id\r")
    assert line.text == "id"
    assert line.notes == ["hidden input, erased by the kernel"]


def test_every_byte_sequence_is_accepted():
    for first in range(256):
        for second in (0, 0x1B, 0x5B, 0x7F, 0xC3, 0xFF):
            keys.typed_lines(bytes([first, second, first]) * 2)


def test_automatic_answers_of_the_terminal_are_not_typed_text():
    assert keys.typed_lines(b"\x1b[24;80R\x1b[?6c") == []
    assert keys.typed_lines(b"\x1b[24;80Rid\r")[0].text == "id"
