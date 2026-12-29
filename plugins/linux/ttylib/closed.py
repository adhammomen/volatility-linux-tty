# Copyright (c) 2026 Adham Momen
# Licensed under the Volatility Software License 1.0:
# https://www.volatilityfoundation.org/license/vsl-v1.0
"""Recognising a freed terminal buffer in a page of physical memory."""

import dataclasses
import re
import struct
from typing import Dict, List, Optional

from . import ring

#: Nobody types or prints this much on one terminal
_MAX_COUNT = 1 << 40
_COUNTERS = (
    "read_head", "commit_head", "canon_head", "echo_head", "echo_commit", "echo_mark",
)  # fmt: skip
MEMBERS = _COUNTERS + ("char_map", "overrun_time", "read_buf")

# n_tty_open() stores the tick counter in overrun_time, so the field is never
# empty. The counter starts 300 seconds before it passes 2**32, at 1000 ticks a
# second or fewer.
_FIRST_TICK = (1 << 32) - 300 * 1000
_LAST_TICK = 1 << 40
_MAX_CLOCK_ERROR = 30.0

# Bytes that terminals carry. The other control characters are rare enough that
# a page with many of them is something else.
_TEXT = bytes(range(0x20, 0x7F)) + b"\0\t\n\r\x1b\x08\x7f\x07"
_MAX_ODD_SHARE = 0.03
_MINIMUM_TEXT = 2
# The kernel looks up special characters in char_map. Only control characters can
# be in there, and never NUL, which means "switched off".
_SPECIAL = sum(1 << code for code in list(range(1, 0x20)) + [0x7F])
_SCREEN_OUTPUT = re.compile(rb"\r\n|\x1b\[[0-9;?]*[mhlHJK]")


@dataclasses.dataclass(frozen=True)
class Closed:
    """The readable part of the buffer of a terminal that no longer exists."""

    head: int
    is_output: bool
    #: Value of the kernel's tick counter when the terminal was opened
    opened_tick: int
    fragments: List[ring.Fragment]


def _is_text(data: bytes) -> bool:
    content = data.replace(b"\0", b"")
    if len(content) < _MINIMUM_TEXT:
        return False
    odd = content.translate(None, _TEXT)
    try:
        odd = b"" if content.decode("utf-8").isprintable() else odd
    except UnicodeDecodeError:
        pass
    high = sum(byte >= 0x80 for byte in odd)
    if high:
        # UTF-8 text decodes almost completely; binary data does not
        broken = content.decode("utf-8", errors="replace").count("\ufffd")
        odd = odd[: len(odd) - high] + b"?" * broken
    return len(odd) <= max(1, int(len(content) * _MAX_ODD_SHARE))


def parse_page(
    page: bytes, offsets: Dict[str, int], buffer_size: int
) -> Optional[Closed]:
    """Checks whether a page starts with an n_tty_data structure.

    The structure covers three pages and only the first one, which holds the
    counters and nearly the whole input buffer, can be recognised by itself.

    Args:
        page: one page of physical memory
        offsets: where the members of n_tty_data are, from the symbol table
        buffer_size: the size of read_buf

    Returns:
        The contents, or None if the page is something else
    """
    counters = [struct.unpack_from("<Q", page, offsets[name])[0] for name in _COUNTERS]
    (tick,) = struct.unpack_from("<Q", page, offsets["overrun_time"])
    if not _FIRST_TICK <= tick < _LAST_TICK or max(counters) >= _MAX_COUNT:
        return None
    head, committed, canonical, echo_head, echo_commit, echo_mark = counters
    special = int.from_bytes(
        page[offsets["char_map"] : offsets["char_map"] + 32], "little"
    )
    if special & ~_SPECIAL or (not special and (not head or echo_head)):
        return None
    if committed > head or head - committed > buffer_size or canonical > head:
        return None
    if max(echo_commit, echo_mark) > echo_head or echo_head - echo_commit > buffer_size:
        return None

    data = page[offsets["read_buf"] :]
    if not _is_text(data):
        return None
    return Closed(
        head=head,
        is_output=not special and bool(_SCREEN_OUTPUT.search(data)),
        opened_tick=tick,
        fragments=_fragments(data, head, buffer_size),
    )


@dataclasses.dataclass(frozen=True)
class Clock:
    """Translates the kernel's tick counter to wall-clock time."""

    ticks_per_second: int
    #: Unix time at which the counter passed 2**32
    base: float

    def time_of(self, tick: int) -> float:
        return self.base + (tick - (1 << 32)) / self.ticks_per_second


def clock_from(
    tick: int, moment: float, uptime: float, tick_length: float
) -> Optional[Clock]:
    """Builds a clock from the state of the kernel when the image was taken.

    Args:
        tick: the tick counter
        moment: the Unix time
        uptime: seconds since the system started
        tick_length: seconds between two ticks

    Returns:
        The clock, or None if the values contradict each other
    """
    if not 0.0005 < tick_length < 0.02:
        return None
    rate = round(1 / tick_length)
    # The counter starts 300 seconds before it passes 2**32
    if abs((tick - (1 << 32)) / rate + 300 - uptime) > _MAX_CLOCK_ERROR:
        return None
    return Clock(rate, moment - (tick - (1 << 32)) / rate)


def _fragments(data: bytes, head: int, buffer_size: int) -> List[ring.Fragment]:
    """Like ring.split_ring, for a buffer whose last bytes are on another page."""
    position = head % buffer_size
    wrapped = head >= buffer_size
    found = []
    older, newer = data[position:].rstrip(b"\0"), data[:position]
    if older:
        found.append(ring.Fragment(older, True, not wrapped))
    if newer:
        found.append(ring.Fragment(newer, wrapped, False))
    return found
