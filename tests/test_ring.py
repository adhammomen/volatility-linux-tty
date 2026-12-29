from ttylib import ring


def write(size: int, *generations: bytes) -> "tuple[bytes, int]":
    """Fills a buffer the way the kernel does, with a flush between generations."""
    buffer, head = bytearray(size), 0
    for text in generations:
        head = 0
        for byte in text:
            buffer[head % size] = byte
            head += 1
    return bytes(buffer), head


def test_empty_buffer_has_no_fragments():
    assert ring.split_ring(bytes(8), 0) == []


def test_partly_filled():
    assert ring.split_ring(*write(8, b"abc")) == [ring.Fragment(b"abc", False, False)]


def test_exactly_full_has_lost_nothing():
    assert ring.split_ring(*write(4, b"abcd")) == [ring.Fragment(b"abcd", False, False)]


def test_wrapped_is_put_in_order():
    assert ring.split_ring(*write(4, b"abcdef")) == [
        ring.Fragment(b"cdef", True, False)
    ]


def test_text_from_before_a_flush_survives_behind_the_new_text():
    assert ring.split_ring(*write(8, b"abcdef", b"XY")) == [
        ring.Fragment(b"cdef", True, True),
        ring.Fragment(b"XY", False, False),
    ]


def test_flush_without_new_text():
    assert ring.split_ring(*write(8, b"abc", b"")) == [
        ring.Fragment(b"abc", True, True)
    ]


def test_nonsense_counter():
    assert ring.split_ring(b"abc", -1) == []


def test_after_two_flushes_the_older_text_is_not_in_order():
    # "first" was typed first, "2nd" after one flush and "3" after another
    buffer = b"3" + b"nd" + b"st" + bytes(11)
    fragments = ring.split_ring(buffer, 1)
    assert [(part.data, part.before_flush) for part in fragments] == [
        (b"ndst", True),
        (b"3", False),
    ]
