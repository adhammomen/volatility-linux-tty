# Copyright (c) 2026 Adham Momen
# Licensed under the Volatility Software License 1.0:
# https://www.volatilityfoundation.org/license/vsl-v1.0
"""A small terminal emulator that keeps everything which scrolled by."""

import re
from typing import Dict, List

_MAX_COLUMNS = 1000
_LINE_DRAWING = dict(zip("jklmnqtuvwx`a", "+++++-++++|*#"))
_SEQUENCE = re.compile(
    r"\x1b(?:"
    r"\[(?P<private>[<-?]?)(?P<params>[0-9;:]*)[ -/]*(?P<final>[@-~])"
    r"|\](?P<osc>[^\x07\x1b]*)(?:\x07|\x1b\\)"
    r"|[PX^_][^\x1b]*\x1b\\"
    r"|(?P<charset>[()*+])(?P<set>.)"
    r"|#."
    r"|(?P<simple>[ -~])"
    r")",
    re.DOTALL,
)


class Screen:
    """Renders terminal output to plain text.

    Unlike a real terminal it never throws a line away: lines that scroll off
    the top stay in the transcript, and so does a screen that is cleared. That
    is what an investigator wants after somebody typed ``clear``.
    """

    def __init__(self, columns: int = 80, rows: int = 24) -> None:
        # A terminal without a size (a raw pseudo-terminal from a script) says 0
        self.columns = min(columns, _MAX_COLUMNS) if columns > 0 else 80
        self.rows = min(rows, _MAX_COLUMNS) if rows > 0 else 24
        self.transcript: List[str] = []
        self._grid: List[Dict[int, str]] = [{} for _ in range(self.rows)]
        self._row = self._column = 0
        self._saved = (0, 0)
        self._top, self._bottom = 0, self.rows - 1
        self._drawing = False
        self._alternate = False

    @property
    def lines(self) -> List[str]:
        """The transcript followed by what is on the screen now."""
        return _trim(self.transcript + self._visible())

    def _visible(self) -> List[str]:
        return [_text(row) for row in self._grid]

    def _keep(self) -> None:
        """Moves the visible screen to the transcript before it disappears."""
        self.transcript.extend(_trim(self._visible()))
        self._grid = [{} for _ in range(self.rows)]

    def feed(self, data: bytes) -> "Screen":
        text = data.decode("utf-8", errors="replace").replace("\0", "")
        position = 0
        while position < len(text):
            char = text[position]
            if char == "\x1b":
                match = _SEQUENCE.match(text, position)
                if match:
                    self._sequence(match)
                    position = match.end()
                    continue
            elif char == "\r":
                self._column = 0
            elif char in "\n\x0b\x0c":
                self._line_feed()
            elif char == "\b":
                self._column = max(0, self._column - 1)
            elif char == "\t":
                self._column = min(self.columns - 1, (self._column // 8 + 1) * 8)
            elif char in "\x0e\x0f":
                self._drawing = char == "\x0e"
            elif char >= " " and char != "\x7f":
                self._put(char)
            position += 1
        return self

    def _put(self, char: str) -> None:
        if self._column >= self.columns:
            self._column = 0
            self._line_feed()
        if self._drawing:
            char = _LINE_DRAWING.get(char, char)
        self._grid[self._row][self._column] = char
        self._column += 1

    def _line_feed(self) -> None:
        if self._row == self._bottom:
            self._scroll_up()
        elif self._row < self.rows - 1:
            self._row += 1

    def _scroll_up(self) -> None:
        line = self._grid.pop(self._top)
        # Text leaving a full-screen program or a part of the screen is a redraw
        if self._top == 0 and not self._alternate:
            self.transcript.append(_text(line))
        self._grid.insert(self._bottom, {})

    def _scroll_down(self) -> None:
        self._grid.pop(self._bottom)
        self._grid.insert(self._top, {})

    def _sequence(self, match: "re.Match[str]") -> None:
        if match.group("osc") is not None:
            return  # a window title, a link or a colour: nothing that is on the screen
        if match.group("charset"):
            if match.group("charset") == "(":
                self._drawing = match.group("set") == "0"
        elif match.group("simple"):
            self._simple(match.group("simple"))
        elif match.group("final"):
            numbers = re.split("[;:]", match.group("params"))
            self._control(
                match.group("private"),
                [int(number) if number else 0 for number in numbers],
                match.group("final"),
            )

    def _simple(self, code: str) -> None:
        if code == "7":
            self._saved = (self._row, self._column)
        elif code == "8":
            self._row, self._column = self._saved
        elif code == "M":
            if self._row == self._top:
                self._scroll_down()
            else:
                self._row = max(0, self._row - 1)
        elif code in "DE":
            self._line_feed()
            if code == "E":
                self._column = 0
        elif code == "c":
            self._keep()
            self._row = self._column = 0

    def _control(self, private: str, numbers: List[int], final: str) -> None:
        first = numbers[0]
        count = min(max(first, 1), _MAX_COLUMNS)
        row = self._grid[self._row]
        if private:
            if final in "hl" and private == "?" and set(numbers) & {47, 1047, 1049}:
                self._switch(final == "h")
        elif final == "A":
            self._row = max(0, self._row - count)
        elif final in "Be":
            self._row = min(self.rows - 1, self._row + count)
        elif final in "Ca":
            self._column = min(self.columns - 1, self._column + count)
        elif final == "D":
            self._column = max(0, self._column - count)
        elif final in "G`":
            self._column = min(self.columns, count) - 1
        elif final == "d":
            self._row = min(self.rows, count) - 1
        elif final in "Hf":
            second = numbers[1] if len(numbers) > 1 else 1
            self._row = min(self.rows, count) - 1
            self._column = min(self.columns, max(second, 1)) - 1
        elif final == "J":
            self._erase_display(first)
        elif final == "K":
            start = 0 if first else self._column
            end = self._column + 1 if first == 1 else self.columns
            for column in range(start, end):
                row.pop(column, None)
        elif final == "X":
            for column in range(self._column, self._column + count):
                row.pop(column, None)
        elif final in "P@":
            self._shift(row, -count if final == "P" else count)
        elif final in "LM" and self._top <= self._row <= self._bottom:
            for _ in range(min(count, self.rows)):
                self._grid.pop(self._bottom if final == "L" else self._row)
                self._grid.insert(self._row if final == "L" else self._bottom, {})
        elif final in "ST":
            for _ in range(min(count, self.rows)):
                self._scroll_up() if final == "S" else self._scroll_down()
        elif final == "r":
            self._set_region(numbers)
        elif final == "s":
            self._saved = (self._row, self._column)
        elif final == "u":
            self._row, self._column = self._saved

    def _shift(self, row: Dict[int, str], amount: int) -> None:
        moved: Dict[int, str] = {}
        for column, char in row.items():
            if column < self._column:
                moved[column] = char
            elif self._column <= column + amount < self.columns:
                moved[column + amount] = char
        row.clear()
        row.update(moved)

    def _set_region(self, numbers: List[int]) -> None:
        top = max(numbers[0], 1) - 1
        bottom = numbers[1] if len(numbers) > 1 and numbers[1] else self.rows
        bottom = min(bottom, self.rows) - 1
        self._top, self._bottom = (top, bottom) if top < bottom else (0, self.rows - 1)
        self._row = self._column = 0

    def _erase_display(self, mode: int) -> None:
        if mode in (2, 3) or (self._row, self._column) == (0, 0):
            if mode != 3:
                self._keep()
            return
        row = self._grid[self._row]
        before = mode == 1
        for column in list(row):
            if (column <= self._column) if before else (column >= self._column):
                del row[column]
        rows = range(self._row) if before else range(self._row + 1, self.rows)
        for index in rows:
            self._grid[index] = {}

    def _switch(self, alternate: bool) -> None:
        """Enters or leaves the screen that editors and pagers draw on."""
        if alternate == self._alternate and alternate:
            return
        if not alternate and any(self._grid):
            self.transcript.append("--- full-screen program ---")
        self._keep()
        if not alternate:
            self.transcript.append("--- end of full-screen program ---")
        self._alternate = alternate
        self._top, self._bottom = 0, self.rows - 1
        self._row = self._column = 0


def _text(row: Dict[int, str]) -> str:
    if not row:
        return ""
    return "".join(row.get(column, " ") for column in range(max(row) + 1)).rstrip()


def _trim(lines: List[str]) -> List[str]:
    first, last = 0, len(lines)
    while first < last and not lines[first]:
        first += 1
    while last > first and not lines[last - 1]:
        last -= 1
    return lines[first:last]


# The rest of a sequence whose start is lost: a window title or similar up to its
# end mark, or numbers that can not be anything else
_CUT_SEQUENCE = re.compile(
    rb"[^\x07\x1b\r\n]*(?:\x07|\x1b\\)|\[[0-9;?]*[@-~]|[0-9?]*;[0-9;]*[A-HJKfhlmr]"
)


def render(data: bytes, columns: int, rows: int, start_lost: bool = False) -> List[str]:
    """Returns the text lines found in terminal output.

    Args:
        data: what was written to the terminal, oldest first
        columns: width of the window
        rows: height of the window
        start_lost: whether older output has been overwritten, in which case the
            data can begin in the middle of an escape sequence
    """
    if start_lost:
        cut = _CUT_SEQUENCE.match(data)
        if cut:
            data = data[cut.end() :]
    return Screen(columns, rows).feed(data).lines
