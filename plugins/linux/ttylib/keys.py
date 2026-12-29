# Copyright (c) 2026 Adham Momen
# Licensed under the Volatility Software License 1.0:
# https://www.volatilityfoundation.org/license/vsl-v1.0
"""Turning raw keystrokes back into the lines somebody typed."""

import dataclasses
import re
from typing import Iterator, List, Optional, Set, Tuple

# A shorter run of zero bytes could be somebody pressing Ctrl-Space
_WIPED_MINIMUM = 3

_ESCAPE = re.compile(
    rb"\x1b(?:"
    rb"\[(?P<params>[0-?]*)[ -/]*(?P<final>[@-~])"  # CSI
    rb"|O(?P<ss3>[ -~])"  # SS3, used by some terminals for arrows and F1 to F4
    rb"|\](?P<osc>[^\x07\x1b]*)(?:\x07|\x1b\\)"  # OSC, a reply to a query
    rb"|P[^\x1b]*\x1b\\"  # DCS, a reply to a query
    rb"|(?P<alt>[ -~\x7f])"  # Alt plus a key
    rb")"
)
_CSI_FINAL = {
    b"A": "Up", b"B": "Down", b"C": "Right", b"D": "Left",
    b"H": "Home", b"F": "End", b"Z": "Shift-Tab",
}  # fmt: skip
_CSI_TILDE = {
    b"1": "Home", b"2": "Insert", b"3": "Delete", b"4": "End", b"5": "PageUp",
    b"6": "PageDown", b"7": "Home", b"8": "End",
    b"200": "PasteStart", b"201": "PasteEnd",
}  # fmt: skip
_CONTROL = {
    0x08: "Backspace", 0x7F: "Backspace", 0x09: "Tab", 0x0A: "Enter", 0x0D: "Enter",
    0x1B: "Esc",
}  # fmt: skip
# What is left when the start of an escape sequence has been overwritten
_CUT_SEQUENCE = re.compile(rb"\[?[0-9;]*~|\[?[0-9;]+[A-DFHR]")
#: Sent by the terminal program itself, not by a person
_REPLIES = {b"R", b"c", b"n", b"I", b"O", b"M", b"m", b"y", b"t", b"u"}


@dataclasses.dataclass(frozen=True)
class Key:
    """One key press. ``name`` is empty for an ordinary character."""

    char: str = ""
    name: str = ""
    count: int = 1

    def __str__(self) -> str:
        if not self.name:
            return self.char
        return f"<{self.name}>" if self.count == 1 else f"<{self.name} x{self.count}>"


@dataclasses.dataclass
class TypedLine:
    """What was typed up to one Enter (or the end of the buffer)."""

    text: str
    keys: str
    notes: List[str]
    start_lost: bool = False
    finished: bool = True


def _escape_name(match: "re.Match[bytes]") -> str:
    final, params = match.group("final"), match.group("params")
    if final is not None:
        if final == b"~":
            return _CSI_TILDE.get(params.split(b";")[0], "Key")
        # Shift/Ctrl plus an arrow arrives as "1;5C": the final byte still names it
        if final in _CSI_FINAL:
            return _CSI_FINAL[final]
        return "Reply" if final in _REPLIES else "Key"
    if match.group("ss3") is not None:
        return _CSI_FINAL.get(match.group("ss3"), "Key")
    if match.group("alt") is not None:
        character = match.group("alt")
        return "Alt-Backspace" if character == b"\x7f" else f"Alt-{character.decode()}"
    return "Reply"


def _character(data: bytes, position: int) -> Tuple[str, int]:
    """Decodes one UTF-8 character; a broken one becomes a visible escape."""
    first = data[position]
    length = 1 if first < 0x80 else 2 if first < 0xE0 else 3 if first < 0xF0 else 4
    try:
        return data[position : position + length].decode("utf-8"), length
    except UnicodeDecodeError:
        return f"\\x{first:02x}", 1


def tokenise(data: bytes) -> Iterator[Key]:
    """Splits raw input bytes into key presses."""
    position = 0
    while position < len(data):
        byte = data[position]
        if byte == 0:
            end = position
            while end < len(data) and data[end] == 0:
                end += 1
            if end - position >= _WIPED_MINIMUM:
                yield Key(name="erased by the kernel")
            else:
                for _ in range(end - position):
                    yield Key(name="Ctrl-@")
            position = end
            continue
        if byte == 0x1B:
            match = _ESCAPE.match(data, position)
            if match:
                yield Key(name=_escape_name(match))
                position = match.end()
                continue
        if byte in _CONTROL:
            yield Key(name=_CONTROL[byte])
            position += 1
        elif byte < 0x20:
            yield Key(name=f"Ctrl-{chr(byte + 0x40)}")
            position += 1
        else:
            char, length = _character(data, position)
            yield Key(char=char)
            position += length


class _LineEditor:
    """Replays the default (emacs style) line editing keys of readline.

    Text that came from the shell and not from the keyboard, such as a recalled
    history entry or a completed file name, is not in the input buffer. It is
    shown as a marker instead of being guessed.
    """

    def __init__(self) -> None:
        self.cells: List[str] = []
        self.cursor = 0
        self.keys: List[Key] = []
        self.notes: Set[str] = set()
        self.pasting = False

    def insert(self, text: str) -> None:
        self.cells.insert(self.cursor, text)
        self.cursor += 1

    def _erase_word(self) -> None:
        end = self.cursor
        while self.cursor and self.cells[self.cursor - 1] == " ":
            self.cursor -= 1
        while self.cursor and self.cells[self.cursor - 1] != " ":
            self.cursor -= 1
        del self.cells[self.cursor : end]

    def press(self, key: Key) -> None:
        self.keys.append(key)
        name = key.name
        if not name:
            self.insert(key.char)
            if self.pasting:
                self.notes.add("pasted")
        elif name == "Backspace":
            self.notes.add("edited")
            if self.cursor:
                self.cursor -= 1
                del self.cells[self.cursor]
        elif name in ("Delete", "Ctrl-D"):
            self.notes.add("edited")
            del self.cells[self.cursor : self.cursor + 1]
        elif name in ("Ctrl-W", "Alt-Backspace"):
            self.notes.add("edited")
            self._erase_word()
        elif name == "Ctrl-U":
            self.notes.add("edited")
            del self.cells[: self.cursor]
            self.cursor = 0
        elif name == "Ctrl-K":
            self.notes.add("edited")
            del self.cells[self.cursor :]
        elif name in ("Left", "Ctrl-B"):
            self.cursor = max(0, self.cursor - 1)
        elif name in ("Right", "Ctrl-F"):
            self.cursor = min(len(self.cells), self.cursor + 1)
        elif name in ("Home", "Ctrl-A"):
            self.cursor = 0
        elif name in ("End", "Ctrl-E"):
            self.cursor = len(self.cells)
        elif name in ("Up", "Down", "Ctrl-P", "Ctrl-N"):
            self.notes.add("from history")
            self.cells = ["<recalled line>"]
            self.cursor = 1
        elif name == "Ctrl-R":
            self.notes.add("history search")
            self.insert("<search>")
        elif name == "Tab":
            self.notes.add("completion")
            self.insert("<Tab>")
        elif name == "PasteStart":
            self.pasting = True
        elif name == "PasteEnd":
            self.pasting = False
            self.notes.add("pasted")
        elif name == "Enter":  # only inside a paste, where it does not run anything
            self.insert(" <newline> ")
        elif name == "erased by the kernel":
            self.notes.add("hidden input, erased by the kernel")
        elif name != "Reply":
            self.notes.add("control keys")

    def finish(self, start_lost: bool, finished: bool) -> TypedLine:
        return TypedLine(
            text="".join(self.cells),
            keys="".join(str(key) for key in _merge(self.keys)),
            notes=sorted(self.notes),
            start_lost=start_lost,
            finished=finished,
        )


def _merge(keys: List[Key]) -> Iterator[Key]:
    """Joins repeated named keys: <Backspace x3> instead of three of them."""
    previous: Optional[Key] = None
    for key in keys:
        if previous and key.name and key.name == previous.name:
            previous = Key(name=key.name, count=previous.count + 1)
            continue
        if previous:
            yield previous
        previous = key
    if previous:
        yield previous


def typed_lines(data: bytes, start_lost: bool = False) -> List[TypedLine]:
    """Reconstructs the lines typed in a piece of terminal input.

    Args:
        data: raw input bytes, oldest first
        start_lost: whether the beginning of the first line was overwritten
    """
    lines: List[TypedLine] = []
    editor = _LineEditor()
    if start_lost:
        cut = _CUT_SEQUENCE.match(data)
        if cut:
            data = data[cut.end() :]
    for key in tokenise(data):
        ends_line = (key.name == "Enter" and not editor.pasting) or key.name == "Ctrl-C"
        if key.name == "Ctrl-D" and not editor.cells:
            ends_line = True
        if not ends_line:
            editor.press(key)
            continue
        editor.keys.append(key)
        if key.name == "Ctrl-C":
            editor.notes.add("cancelled")
        elif key.name == "Ctrl-D":
            editor.notes.add("end of input")
        lines.append(editor.finish(start_lost and not lines, True))
        # A paste cut by the start of the buffer must not swallow later lines
        editor = _LineEditor()
    # What a terminal sends by itself is not worth a line without an Enter
    if any(key.name != "Reply" for key in editor.keys):
        lines.append(editor.finish(start_lost and not lines, False))
    return lines
