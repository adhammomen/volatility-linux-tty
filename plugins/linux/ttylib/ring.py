# Copyright (c) 2026 Adham Momen
# Licensed under the Volatility Software License 1.0:
# https://www.volatilityfoundation.org/license/vsl-v1.0
"""Putting the kernel's circular terminal buffer back in order."""

import dataclasses
from typing import List


@dataclasses.dataclass(frozen=True)
class Fragment:
    """A run of bytes from a terminal buffer, oldest byte first."""

    data: bytes
    #: True if the text in front of this fragment has been overwritten
    start_lost: bool
    #: True if it was left behind by a flush. Such text is older than the current
    #: fragment. After several flushes it can hold pieces from different times, and
    #: then the piece that comes first is the newest of them.
    before_flush: bool


def split_ring(data: bytes, head: int) -> List[Fragment]:
    """Orders a circular buffer.

    The kernel never wraps ``read_head``: it counts every byte since the last
    flush, and the write position is that count modulo the buffer size. A flush
    (Ctrl-C, or a program such as sudo asking for a password) sets the count to
    zero without clearing the buffer, so older text can survive behind it. Every
    flush starts again at the front. Behind the current text there can be a rest
    from the last flush, then a rest from the one before it, and so on. Nothing in
    the buffer marks the borders, so they are not guessed.

    Args:
        data: the whole buffer
        head: the value of ``read_head``

    Returns:
        The fragments that hold any data. Text from before a flush comes first
    """
    if not data or head < 0:
        return []
    position = head % len(data)
    if head >= len(data):
        return [Fragment(data[position:] + data[:position], head > len(data), False)]

    fragments = []
    older = data[position:].rstrip(b"\0")
    if older:
        fragments.append(Fragment(older, True, True))
    if position:
        fragments.append(Fragment(data[:position], False, False))
    return fragments
