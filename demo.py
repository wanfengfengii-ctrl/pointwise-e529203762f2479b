#!/usr/bin/env python3
"""End-to-end demonstration of reject, continue, and source-removal cold reads."""

from __future__ import annotations

import os
import random
import struct
import sys
import tempfile
import zlib
from pathlib import Path

from kilnaudit import AMEND_MAGIC, FOOTER_SIZE, PAGE_SIZE, Card, page, seed

PAGES = 4
SEED_VALUE = 9173


def original_pages(n):
    rng = random.Random(SEED_VALUE)
    for _ in range(n):
        yield rng.randbytes(PAGE_SIZE)


def original_page(n, index):
    rng = random.Random(SEED_VALUE)
    for current in range(n):
        data = rng.randbytes(PAGE_SIZE)
        if current == index:
            return data
    raise IndexError(index)


def all_pages():
    return [original_page(PAGES, i) for i in range(PAGES)]


def stream_roll(n, pages, *, bad_magic=False, bad_crc=False, trailing=False):
    crc = 0
    header = bytearray(b"XX01" if bad_magic else b"KA01")
    header.extend(struct.pack("<H", n))
    buffer = bytearray()

    def emit(data):
        nonlocal crc
        view = memoryview(data)
        while view:
            segment = view[: min(PAGE_SIZE - len(buffer), view.nbytes)]
            buffer.extend(segment)
            crc = zlib.crc32(segment, crc)
            view = view[len(segment) :]
            if len(buffer) == PAGE_SIZE:
                yield bytes(buffer)
                buffer.clear()

    yield from emit(header)
    for item in pages:
        yield from emit(item)
    if bad_crc:
        crc ^= 0x01020304
    yield from emit(struct.pack("<I", crc & 0xFFFFFFFF))
    if buffer:
        yield bytes(buffer)
    if trailing:
        yield b"TAIL"


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="kilnaudit-demo-") as directory:
        card_path = Path(directory) / "audit-card.bin"
        card = Card(card_path)
        try:
            writer = seed(PAGES, original_pages(PAGES), card.append)
            print(f"seeded {PAGES} pages; card={card.size} bytes")

            original_first = original_page(PAGES, 0)
            corrected = bytearray(original_first)
            corrected[0] = (corrected[0] + 1) & 0xFF
            corrected = bytes(corrected)

            # First present a malformed roll. It must be rejected without appending.
            size_before_bad = card.size
            bad_pages = all_pages()
            bad_pages[0] = corrected
            bad_result = writer.amend(
                stream_roll(
                    PAGES,
                    bad_pages,
                    bad_crc=True,
                )
            )
            print(f"bad-CRC amend result={bad_result!r}; size change={card.size - size_before_bad}")
            if bad_result is not None or card.size != size_before_bad:
                print("ERROR: malformed roll changed the card", file=sys.stderr)
                return 2

            # The same writer continues and accepts the complete qualified roll.
            pages = all_pages()
            pages[0] = corrected
            result = writer.amend(stream_roll(PAGES, pages))
            print(f"qualified amend result={result}; card={card.size} bytes")
            if result != 0:
                print("ERROR: expected zero-based changed page 0", file=sys.stderr)
                return 3

            footer = card.read(card.size - FOOTER_SIZE, FOOTER_SIZE)
            magic = footer[:8]
            print(f"footer magic={magic!r}; expected={AMEND_MAGIC!r}")
            if magic != AMEND_MAGIC:
                print("ERROR: wrong final footer", file=sys.stderr)
                return 4

            # Retain only a byte-reader callback for the cold-read phase.
            read = card.read
            writer = None
            pages = None
            bad_pages = None

            cold_first = page(read, 0)
            cold_last = page(read, PAGES - 1)
            print("cold page 0 first/last bytes:", cold_first[0], cold_first[-1])
            print("cold page", PAGES - 1, "first/last bytes:", cold_last[0], cold_last[-1])
            print("card path:", os.fspath(card_path))

            if cold_first != corrected:
                print("ERROR: corrected page was not cold-read", file=sys.stderr)
                return 5
        finally:
            card.close()

    print("demo OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
