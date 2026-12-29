import random
import struct

from ttylib import closed

SIZE = 4096
OFFSETS = {name: index * 8 for index, name in enumerate(closed.MEMBERS[:6])}
OFFSETS.update(char_map=48, overrun_time=80, read_buf=94)
TICK = (1 << 32) + 5000
LINE_MODE = sum(1 << code for code in (3, 4, 10, 13, 17, 19, 21, 26, 28, 127))


def page(text: bytes, head=None, special=0, counters=None, tick=TICK) -> bytes:
    head = len(text) if head is None else head
    values = counters or (head, head, 0, 0, 0, 0)
    data = struct.pack("<6Q", *values) + special.to_bytes(32, "little")
    data += struct.pack("<Q", tick) + bytes(6)
    return (data + text).ljust(4096, b"\0")[:4096]


def parse(data: bytes):
    return closed.parse_page(data, OFFSETS, SIZE)


def test_typed_text():
    found = parse(page(b"id\rwhoami\r", special=LINE_MODE))
    assert not found.is_output
    assert [part.data for part in found.fragments] == [b"id\rwhoami\r"]


def test_screen_output():
    found = parse(page(b"$ id\r\nuid=0(root)\r\n"))
    assert found.is_output


def test_text_left_behind_by_a_flush():
    found = parse(page(b"rm -rf /tmp/x\r", head=0, special=LINE_MODE))
    assert [part.before_flush for part in found.fragments] == [True]


def test_wrapped_buffer_is_ordered():
    text = b"new" + b"old " * 2000
    found = parse(page(text[: SIZE - 94], head=SIZE + 3))
    assert found.fragments[0].data.startswith(b"old ")
    assert found.fragments[-1].data == b"new"


def test_other_pages_are_rejected():
    assert parse(bytes(4096)) is None
    assert parse(b"plain text " * 372 + b"abcd") is None
    # Text at the right place, but the counters contradict each other
    assert parse(page(b"id\rls\r", counters=(6, 9, 0, 0, 0, 0))) is None
    assert parse(page(b"id\rls\r", counters=(6, 6, 9, 0, 0, 0))) is None
    # A letter can not be a special character
    assert parse(page(b"id\rls\r", special=1 << ord("a"))) is None
    # The tick counter never has these values
    assert parse(page(b"id\rls\r", tick=0)) is None
    assert parse(page(b"id\rls\r", tick=1 << 41)) is None
    # Good counters, but no text
    assert parse(page(bytes(range(128, 256)) * 20, head=2560)) is None


def test_random_pages_are_rejected():
    generator = random.Random(2)
    for _ in range(2000):
        body = generator.randbytes(4096 - 94)
        assert parse(page(body, head=generator.randrange(1, 9000))) is None


def test_opening_tick():
    assert parse(page(b"id\rls\r")).opened_tick == TICK


def test_clock():
    boot = 1_800_000_000
    for rate in (100, 250, 300, 1000):
        now = (1 << 32) + (9000 - 300) * rate
        clock = closed.clock_from(now, boot + 9000, 9000, 1.0001 / rate)
        assert clock.ticks_per_second == rate
        assert clock.time_of((1 << 32) - 100 * rate) == boot + 200


def test_clock_refuses_contradictions():
    assert closed.clock_from(1 << 33, 1_800_000_300, 300, 0.001) is None
    assert closed.clock_from(1 << 32, 1_800_000_300, 300, 0.0) is None
    assert closed.clock_from(1 << 32, 1_800_000_300, 300, 3.0) is None
