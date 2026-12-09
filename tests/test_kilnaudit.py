import os
import random
import struct
import tempfile
import tracemalloc
import unittest
import zlib
from array import array

from kilnaudit import (
    AMEND_MAGIC,
    FOOTER_SIZE,
    MAX_PAGES,
    PAGE_SIZE,
    SEED_MAGIC,
    Card,
    InvalidCardError,
    page,
    seed,
)

SEED = 9173
MEM_BUDGET = 384 * 1024


def original_pages(n, seed_value=SEED):
    rng = random.Random(seed_value)
    for _ in range(n):
        yield rng.randbytes(PAGE_SIZE)


def original_page(n, index, seed_value=SEED):
    rng = random.Random(seed_value)
    for current in range(n):
        data = rng.randbytes(PAGE_SIZE)
        if current == index:
            return data
    raise IndexError(index)


def changed_page(data, byte_index):
    result = bytearray(data)
    result[byte_index] = (result[byte_index] + 1) & 0xFF
    return bytes(result)


def roll_chunks(n, pages, bad_crc=False, bad_magic=False, bad_count=False,
                truncate=None, trailing=None, chunk_size=4096):
    """Stream a KA01 roll in bounded chunks without materializing the roll."""
    # Keep the rolling CRC over every byte before the terminating CRC32.
    crc = 0
    header = bytearray(b"XX01" if bad_magic else b"KA01")
    header.extend(struct.pack("<H", n + 1 if bad_count else n))
    buffer = bytearray()
    total = 0

    def emit(data):
        nonlocal crc, total
        view = memoryview(data)
        while view:
            room = chunk_size - len(buffer)
            segment = view[: min(room, view.nbytes)]
            buffer.extend(segment)
            crc = zlib.crc32(segment, crc)
            total += len(segment)
            view = view[len(segment) :]
            if len(buffer) == chunk_size:
                yield bytes(buffer)
                buffer.clear()

    yield from emit(header)
    for data in pages:
        yield from emit(data)

    if bad_crc:
        crc ^= 0x01020304
    checksum = struct.pack("<I", crc & 0xFFFFFFFF)
    if truncate is not None:
        checksum = checksum[: max(0, 4 - truncate)]
        # Also support truncation into the last page when more than 4 bytes
        # were requested by trimming already buffered/future output.
        if truncate > 4:
            excess = truncate - 4
            if excess <= len(buffer):
                del buffer[-excess:]
            else:
                raise ValueError("truncation exceeds buffered output")
    if checksum:
        yield from emit(checksum)
    if buffer:
        yield bytes(buffer)
        buffer.clear()
    if trailing is not None:
        yield trailing


def seed_card(n, card, seed_value=SEED):
    return seed(n, original_pages(n, seed_value), card.append)


def footer(read, size):
    data = read(size - FOOTER_SIZE, FOOTER_SIZE)
    return struct.unpack("<8sBBHIIIII", data)


class CountingReader:
    def __init__(self, card):
        self.card = card
        self.bytes_requested = 0
        self.calls = 0

    def read(self, offset, n):
        self.bytes_requested += n
        self.calls += 1
        return self.card.read(offset, n)


class ProtocolTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)

    def make_card(self, name="card.bin"):
        card = Card(os.path.join(self.temp.name, name))
        self.addCleanup(card.close)
        return card

    def test_seed_published_footer_and_exact_size(self):
        n = 7
        card = self.make_card()
        writer = seed_card(n, card)
        size = n * PAGE_SIZE + FOOTER_SIZE
        self.assertEqual(card.size, size)

        magic, version, kind, stored_n, changed, original_crc, roll_crc, offset, footer_crc = footer(
            card.read, size
        )
        self.assertEqual(magic, SEED_MAGIC)
        self.assertEqual(version, 1)
        self.assertEqual(kind, 1)
        self.assertEqual(stored_n, n)
        self.assertEqual(changed, 0xFFFFFFFF)
        self.assertEqual(offset, 0)
        self.assertEqual(roll_crc, original_crc)
        self.assertEqual(footer_crc, zlib.crc32(card.read(size - FOOTER_SIZE, 28)) & 0xFFFFFFFF)
        self.assertFalse(writer.closed)

        original = b"".join(original_pages(n))
        read_back = b"".join(
            card.read(start, min(PAGE_SIZE, len(original) - start))
            for start in range(0, len(original), PAGE_SIZE)
        )
        self.assertEqual(read_back, original)

    def test_seed_rejects_bad_page_count_and_bad_chunks(self):
        card = self.make_card()
        for bad in (0, 513, -1, True, 1.5):
            with self.assertRaises(ValueError):
                seed(bad, original_pages(1), card.append)
        self.assertEqual(card.size, 0)

        with self.assertRaises(ValueError):
            seed(1, [b"x" * (PAGE_SIZE + 1)], card.append)
        self.assertEqual(card.size, 0)

        with self.assertRaises(ValueError):
            seed(2, original_pages(1), card.append)

    def test_all_amend_rejection_modes_append_nothing_and_can_continue(self):
        n = 5
        card = self.make_card()
        writer = seed_card(n, card)
        initial_size = card.size

        def modified_pages():
            pages = list(original_pages(n))
            pages[0] = changed_page(pages[0], 0)
            return pages

        rejection_specs = [
            ("bad magic", lambda: roll_chunks(n, modified_pages(), bad_magic=True)),
            ("bad count", lambda: roll_chunks(n, modified_pages(), bad_count=True)),
            ("truncated", lambda: roll_chunks(n, modified_pages(), truncate=3)),
            ("trailing", lambda: roll_chunks(n, modified_pages(), trailing=b"\x00")),
            ("bad crc", lambda: roll_chunks(n, modified_pages(), bad_crc=True)),
        ]
        for label, make_chunks in rejection_specs:
            with self.subTest(label):
                self.assertIsNone(writer.amend(make_chunks()))
                self.assertEqual(card.size, initial_size)
                self.assertFalse(writer.closed)

        # The rejected attempts leave the original roll cold-readable.
        for i in range(n):
            self.assertEqual(page(card.read, i), original_page(n, i))

        # The same writer accepts a later qualified roll.
        result = writer.amend(roll_chunks(n, modified_pages()))
        self.assertEqual(result, 0)
        self.assertTrue(writer.closed)
        self.assertEqual(card.size, initial_size + PAGE_SIZE + FOOTER_SIZE)

    def test_no_change_returns_minus_one(self):
        n = 4
        card = self.make_card()
        writer = seed_card(n, card)
        initial_size = card.size

        result = writer.amend(roll_chunks(n, original_pages(n)))
        self.assertEqual(result, -1)
        self.assertTrue(writer.closed)
        self.assertEqual(card.size, initial_size + FOOTER_SIZE)

        magic, _version, kind, stored_n, changed, _crc, _roll, replacement, _fcrc = footer(
            card.read, card.size
        )
        self.assertEqual((magic, kind, stored_n, changed, replacement),
                         (AMEND_MAGIC, 2, n, 0xFFFFFFFF, 0))

    def test_multiple_changed_pages_are_rejected(self):
        n = 4
        card = self.make_card()
        writer = seed_card(n, card)
        pages = [changed_page(data, 0) for data in original_pages(n)]
        pages[1] = changed_page(pages[1], PAGE_SIZE - 1)

        self.assertIsNone(writer.amend(roll_chunks(n, pages)))
        self.assertEqual(card.size, n * PAGE_SIZE + FOOTER_SIZE)
        self.assertFalse(writer.closed)

    def test_first_and_last_page_first_and_last_byte_correction_matrix(self):
        n = 8
        for target in (0, n - 1):
            for byte_index in (0, PAGE_SIZE - 1):
                with self.subTest(target=target, byte_index=byte_index):
                    card = self.make_card(f"p{target}-{byte_index}.bin")
                    writer = seed_card(n, card)
                    pages = list(original_pages(n))
                    pages[target] = changed_page(pages[target], byte_index)

                    result = writer.amend(roll_chunks(n, pages))
                    self.assertEqual(result, target)
                    self.assertEqual(page(card.read, target), pages[target])

                    for i in range(n):
                        expected = pages[i]
                        self.assertEqual(page(card.read, i), expected)

    def test_512_page_first_and_last_corrections_and_public_format_budget(self):
        for target in (0, MAX_PAGES - 1):
            for byte_index in (0, PAGE_SIZE - 1):
                with self.subTest(target=target, byte_index=byte_index):
                    card = self.make_card(f"full-{target}-{byte_index}.bin")
                    writer = seed_card(MAX_PAGES, card)
                    seed_size = MAX_PAGES * PAGE_SIZE + FOOTER_SIZE
                    self.assertEqual(card.size, seed_size)

                    pages = (
                        changed_page(data, byte_index) if i == target else data
                        for i, data in enumerate(original_pages(MAX_PAGES))
                    )
                    result = writer.amend(roll_chunks(MAX_PAGES, pages))
                    self.assertEqual(result, target)
                    self.assertLessEqual(
                        card.size,
                        MAX_PAGES * PAGE_SIZE + 4160,
                    )
                    self.assertEqual(
                        page(card.read, target),
                        changed_page(original_page(MAX_PAGES, target), byte_index),
                    )
                    if target != 0:
                        self.assertEqual(page(card.read, 0), original_page(MAX_PAGES, 0))
                    if target != MAX_PAGES - 1:
                        self.assertEqual(
                            page(card.read, MAX_PAGES - 1),
                            original_page(MAX_PAGES, MAX_PAGES - 1),
                        )

    def test_page_index_validation_and_byte_reader_contract(self):
        n = 3
        card = self.make_card()
        seed_card(n, card)

        for bad in (-1, n, 100, True):
            with self.assertRaises(ValueError):
                page(card.read, bad)

        # The generic byte reader is short only at the card tail.
        size = card.size
        self.assertEqual(len(card.read(size - 2, 4096)), 2)
        self.assertEqual(card.read(size, 1), b"")
        with self.assertRaises(ValueError):
            card.read(-1, 1)
        with self.assertRaises(ValueError):
            card.read(0, 0)
        with self.assertRaises(ValueError):
            card.read(0, 4097)

    def test_cold_reads_use_no_write_endpoint_and_measure_request_budget(self):
        n = 6
        card = self.make_card()
        writer = seed_card(n, card)
        pages = list(original_pages(n))
        pages[2] = changed_page(pages[2], 17)
        writer.amend(roll_chunks(n, pages))

        # page() receives a plain reader; there is no card or append object here.
        reader = CountingReader(card)
        self.assertEqual(page(reader.read, 2), pages[2])
        self.assertLessEqual(reader.bytes_requested, 8256)
        self.assertLessEqual(reader.calls, 32)

        reader = CountingReader(card)
        self.assertEqual(page(reader.read, 0), pages[0])
        self.assertLessEqual(reader.bytes_requested, 8256)

    def test_corrupt_footer_is_detected(self):
        n = 2
        card = self.make_card()
        seed_card(n, card)
        size = card.size

        with open(card.path, "r+b", buffering=0) as raw:
            os.pwrite(raw.fileno(), b"\xff", size - 1)
        with self.assertRaises(InvalidCardError):
            page(card.read, 0)

    def test_full_workflow_memory_increment_is_within_384_kib(self):
        n = MAX_PAGES
        card_path = os.path.join(self.temp.name, "memory-card.bin")
        card = Card(card_path)
        try:
            tracemalloc.start(1)
            try:
                before, _ = tracemalloc.get_traced_memory()
                writer = seed(n, original_pages(n), card.append)
                bad_pages = (
                    changed_page(data, 0) if i == 0 else data
                    for i, data in enumerate(original_pages(n))
                )
                self.assertIsNone(writer.amend(roll_chunks(n, bad_pages, bad_crc=True)))

                good_pages = (
                    changed_page(data, PAGE_SIZE - 1) if i == n - 1 else data
                    for i, data in enumerate(original_pages(n))
                )
                self.assertEqual(writer.amend(roll_chunks(n, good_pages)), n - 1)

                for i in range(n):
                    expected = (
                        changed_page(original_page(n, i), PAGE_SIZE - 1)
                        if i == n - 1
                        else original_page(n, i)
                    )
                    self.assertEqual(page(card.read, i), expected)

                current, peak = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()

            self.assertLessEqual(peak - before, MEM_BUDGET)
            self.assertLessEqual(card.size, n * PAGE_SIZE + 4160)
        finally:
            card.close()


if __name__ == "__main__":
    unittest.main()
