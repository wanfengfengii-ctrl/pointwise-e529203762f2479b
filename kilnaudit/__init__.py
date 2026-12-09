"""Kilnaudit append-only audit-roll protocol.

The package implements two one-pass rolls:

* the original sealed roll written by :func:`seed`;
* a complete replacement roll consumed by :meth:`Writer.amend`.

The write endpoint holds only an append callback and never receives a card
reader.  Random-access reads after the source is removed use only the ``read``
callback supplied to :func:`page`.
"""

from __future__ import annotations

import operator
import os
import struct
import zlib
from array import array
from typing import Callable, Iterable, Optional, Tuple

PAGE_SIZE = 4096
MAX_PAGES = 512
CHUNK_MAX = 4096
FOOTER_SIZE = 32
MAX_CARD_SIZE = MAX_PAGES * PAGE_SIZE + 4160

WIRE_MAGIC = b"KA01"
SEED_MAGIC = b"KILNSEED"
AMEND_MAGIC = b"KILNAMND"
VERSION = 1
SEED_KIND = 1
AMEND_KIND = 2
NO_CHANGE = 0xFFFFFFFF

_FOOTER_HEADER = struct.Struct("<8sBBHIIII")
_FOOTER = struct.Struct("<8sBBHIIIII")


class KilnauditError(Exception):
    """Base class for kilnaudit protocol errors."""


class InvalidCardError(KilnauditError, ValueError):
    """Raised when card contents do not match the published format."""


def _crc32(data: bytes, value: int = 0) -> int:
    return zlib.crc32(data, value) & 0xFFFFFFFF


def _make_footer(
    magic: bytes,
    kind: int,
    page_count: int,
    changed_index: int,
    original_crc: int,
    roll_crc: int,
    replacement_offset: int,
) -> bytes:
    head = _FOOTER_HEADER.pack(
        magic,
        VERSION,
        kind,
        page_count,
        changed_index & 0xFFFFFFFF,
        original_crc & 0xFFFFFFFF,
        roll_crc & 0xFFFFFFFF,
        replacement_offset & 0xFFFFFFFF,
    )
    return _FOOTER.pack(
        magic,
        VERSION,
        kind,
        page_count,
        changed_index & 0xFFFFFFFF,
        original_crc & 0xFFFFFFFF,
        roll_crc & 0xFFFFFFFF,
        replacement_offset & 0xFFFFFFFF,
        _crc32(head),
    )


def _parse_footer(data: bytes) -> Tuple[bytes, int, int, int, int, int, int]:
    if not isinstance(data, (bytes, bytearray)) or len(data) != FOOTER_SIZE:
        raise InvalidCardError("footer must be exactly 32 bytes")
    (
        magic,
        version,
        kind,
        page_count,
        changed_index,
        original_crc,
        roll_crc,
        replacement_offset,
        footer_crc,
    ) = _FOOTER.unpack(data)
    if _crc32(data[:28]) != footer_crc:
        raise InvalidCardError("bad footer CRC32")
    if version != VERSION or magic not in (SEED_MAGIC, AMEND_MAGIC):
        raise InvalidCardError("unknown footer format")
    if kind not in (SEED_KIND, AMEND_KIND) or not 1 <= page_count <= MAX_PAGES:
        raise InvalidCardError("invalid footer metadata")
    if kind == SEED_KIND and changed_index != NO_CHANGE:
        raise InvalidCardError("seed footer cannot name a replacement")
    return magic, kind, page_count, changed_index, original_crc, roll_crc, replacement_offset


class Card:
    """A small file-backed append-only card.

    ``append`` is the only write operation.  A separate read-only descriptor
    backs :meth:`read`, which performs byte-granularity random access and is
    allowed to return a short result only at the card end.
    """

    def __init__(self, path: os.PathLike[str] | str) -> None:
        self._path = os.fspath(path)
        self._write_fd = os.open(
            self._path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_APPEND,
            0o600,
        )
        self._read_fd = os.open(self._path, os.O_RDONLY)
        self._closed = False

    @property
    def path(self) -> str:
        return self._path

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def size(self) -> int:
        if self._closed:
            raise RuntimeError("card is closed")
        return os.fstat(self._read_fd).st_size

    def append(self, data: bytes) -> int:
        """Append a contiguous bytes-like object of at most 4096 bytes."""
        if self._closed:
            raise RuntimeError("card is closed")
        view = memoryview(data)
        if not view.contiguous:
            raise ValueError("only contiguous bytes-like objects are supported")
        length = view.nbytes
        if length > CHUNK_MAX:
            raise ValueError("a card append cannot exceed 4096 bytes")
        while view:
            wrote = os.write(self._write_fd, view)
            if wrote <= 0:
                raise OSError("short append to card")
            view = view[wrote:]
        return length

    def read(self, offset: int, n: int) -> bytes:
        """Read up to ``n`` bytes at ``offset``; short only at card end."""
        if self._closed:
            raise RuntimeError("card is closed")
        if not isinstance(offset, int) or isinstance(offset, bool) or offset < 0:
            raise ValueError("offset must be a non-negative integer")
        if not isinstance(n, int) or isinstance(n, bool) or not 1 <= n <= CHUNK_MAX:
            raise ValueError("n must be between 1 and 4096 bytes")
        return os.pread(self._read_fd, n, offset)

    def close(self) -> None:
        if not self._closed:
            os.close(self._write_fd)
            os.close(self._read_fd)
            self._closed = True

    def __enter__(self) -> "Card":
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.close()


class Writer:
    """Append-only write endpoint returned by :func:`seed`."""

    __slots__ = (
        "_append",
        "_page_count",
        "_page_crcs",
        "_original_crc",
        "_original_size",
        "_closed",
    )

    def __init__(
        self,
        append: Callable[[bytes], int],
        page_count: int,
        page_crcs: array,
        original_crc: int,
        original_size: int,
    ) -> None:
        self._append = append
        self._page_count = page_count
        self._page_crcs = page_crcs
        self._original_crc = original_crc
        self._original_size = original_size
        self._closed = False

    @property
    def closed(self) -> bool:
        return self._closed

    def amend(self, chunks: Iterable[bytes]) -> Optional[int]:
        """Consume one complete KA01 retransmission.

        Returns the zero-based changed page index, ``-1`` for an unchanged
        qualified roll, or ``None`` for an invalid roll.  An invalid roll
        causes no card append.
        """
        if self._closed:
            raise RuntimeError("this writer has already accepted a qualified roll")

        parsed = self._parse_amend(chunks)
        if parsed is None:
            return None

        changed_index, changed_page, roll_crc = parsed
        if changed_page is None:
            replacement_offset = 0
            changed_index = NO_CHANGE
        else:
            replacement_offset = self._original_size + FOOTER_SIZE
            self._append(changed_page)

        self._append(
            _make_footer(
                AMEND_MAGIC,
                AMEND_KIND,
                self._page_count,
                changed_index,
                self._original_crc,
                roll_crc,
                replacement_offset,
            )
        )
        self._closed = True
        return -1 if changed_index == NO_CHANGE else changed_index

    def _parse_amend(self, chunks: Iterable[bytes]):
        header = bytearray()
        checksum = bytearray()
        page_buffer = bytearray(PAGE_SIZE)
        page_used = 0
        page_index = 0
        page_crc = 0
        roll_crc = 0
        changed_index = -1
        changed_page: Optional[bytes] = None

        HEADER = 1
        PAGES = 2
        CHECKSUM = 3
        DONE = 4
        state = HEADER

        for chunk in chunks:
            view = memoryview(chunk)
            if not view.contiguous or view.nbytes > CHUNK_MAX:
                raise ValueError("chunks must be contiguous and at most 4096 bytes")
            pos = 0

            while pos < view.nbytes:
                if state == HEADER:
                    take = min(6 - len(header), view.nbytes - pos)
                    segment = view[pos : pos + take]
                    header.extend(segment)
                    roll_crc = _crc32(segment, roll_crc)
                    pos += take
                    if len(header) == 6:
                        if bytes(header[:4]) != WIRE_MAGIC:
                            return None
                        wire_count = struct.unpack_from("<H", header, 4)[0]
                        if wire_count != self._page_count:
                            return None
                        state = PAGES

                elif state == PAGES:
                    take = min(PAGE_SIZE - page_used, view.nbytes - pos)
                    segment = view[pos : pos + take]
                    page_buffer[page_used : page_used + take] = segment
                    page_crc = _crc32(segment, page_crc)
                    roll_crc = _crc32(segment, roll_crc)
                    page_used += take
                    pos += take

                    if page_used == PAGE_SIZE:
                        if page_crc != self._page_crcs[page_index]:
                            # The collector contract permits at most one changed
                            # page in a qualified roll.
                            if changed_index != -1:
                                return None
                            changed_index = page_index
                            changed_page = bytes(page_buffer)
                        page_index += 1
                        page_used = 0
                        page_crc = 0
                        if page_index == self._page_count:
                            state = CHECKSUM

                elif state == CHECKSUM:
                    take = min(4 - len(checksum), view.nbytes - pos)
                    checksum.extend(view[pos : pos + take])
                    pos += take
                    if len(checksum) == 4:
                        stored_crc = struct.unpack("<I", checksum)[0]
                        if stored_crc != roll_crc:
                            return None
                        state = DONE

                else:
                    # Any byte after the terminating CRC32 is trailing data.
                    return None

        if state != DONE or page_index != self._page_count:
            return None
        return changed_index, changed_page, roll_crc


def seed(
    page_count: int,
    chunks: Iterable[bytes],
    append: Callable[[bytes], int],
) -> Writer:
    """Seal ``page_count`` original 4096-byte pages and return a writer."""
    if (
        not isinstance(page_count, int)
        or isinstance(page_count, bool)
        or not 1 <= page_count <= MAX_PAGES
    ):
        raise ValueError("page_count must be an integer from 1 through 512")
    if not callable(append):
        raise TypeError("append must be callable")

    expected_size = page_count * PAGE_SIZE
    page_crcs: array = array("I")
    page_used = 0
    page_crc = 0
    total_size = 0
    original_crc = 0

    for chunk in chunks:
        view = memoryview(chunk)
        if not view.contiguous or view.nbytes > CHUNK_MAX:
            raise ValueError("chunks must be contiguous and at most 4096 bytes")
        if total_size + view.nbytes > expected_size:
            raise ValueError("original roll is longer than the declared page count")
        if view.nbytes:
            append(chunk)
        total_size += view.nbytes
        original_crc = _crc32(view, original_crc)

        pos = 0
        while pos < view.nbytes:
            take = min(PAGE_SIZE - page_used, view.nbytes - pos)
            segment = view[pos : pos + take]
            page_crc = _crc32(segment, page_crc)
            page_used += take
            pos += take
            if page_used == PAGE_SIZE:
                page_crcs.append(page_crc)
                page_used = 0
                page_crc = 0

    if total_size != expected_size or page_used != 0 or len(page_crcs) != page_count:
        raise ValueError("original roll is truncated or does not contain complete pages")

    append(
        _make_footer(
            SEED_MAGIC,
            SEED_KIND,
            page_count,
            NO_CHANGE,
            original_crc,
            original_crc,
            0,
        )
    )
    return Writer(append, page_count, page_crcs, original_crc, expected_size)


def _card_size(read: Callable[[int, int], bytes]) -> int:
    if not callable(read):
        raise TypeError("read must be callable")
    if not read(0, 1):
        raise InvalidCardError("card is empty")

    lo = 0
    hi = MAX_CARD_SIZE
    while lo + 1 < hi:
        mid = (lo + hi) // 2
        if read(mid, 1):
            lo = mid
        else:
            hi = mid
    return hi


def page(read: Callable[[int, int], bytes], i: int) -> bytes:
    """Cold-read zero-based page ``i`` using only the card reader."""
    try:
        index = operator.index(i)
    except TypeError as exc:
        raise ValueError("page number must be an integer") from exc
    if isinstance(i, bool) or index < 0:
        raise ValueError("page number must be non-negative")

    card_size = _card_size(read)
    footer_data = read(card_size - FOOTER_SIZE, FOOTER_SIZE)
    (
        magic,
        kind,
        page_count,
        changed_index,
        _original_crc,
        _roll_crc,
        replacement_offset,
    ) = _parse_footer(footer_data)

    if index >= page_count:
        raise ValueError(f"page number {index} is outside 0..{page_count - 1}")

    if kind == AMEND_KIND and changed_index == index:
        if (
            replacement_offset < page_count * PAGE_SIZE + FOOTER_SIZE
            or replacement_offset + PAGE_SIZE > card_size
        ):
            raise InvalidCardError("replacement page offset is invalid")
        offset = replacement_offset
    else:
        offset = index * PAGE_SIZE

    result = read(offset, PAGE_SIZE)
    if len(result) != PAGE_SIZE:
        raise InvalidCardError("truncated page on card")
    return result


__all__ = [
    "Card",
    "InvalidCardError",
    "KilnauditError",
    "Writer",
    "page",
    "seed",
    "PAGE_SIZE",
    "MAX_PAGES",
    "CHUNK_MAX",
    "FOOTER_SIZE",
    "WIRE_MAGIC",
    "SEED_MAGIC",
    "AMEND_MAGIC",
]
