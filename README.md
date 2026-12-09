# kilnaudit

`kilnaudit` is a streaming, append-only audit-roll protocol. It seals an
original 1–512 page roll, validates complete replacement rolls, stores at most
one corrected 4096-byte page, and supports random-access cold reads after the
source writer is unavailable.

All page numbers exposed by the Python `page(read, i)` API are zero-based: page
0 is the first page and page `n - 1` is the last page.

## Public Python API

```python
from kilnaudit import Card, seed, page

card = Card("audit.bin")
writer = seed(n, page_chunks, card.append)
result = writer.amend(replacement_chunks)
data = page(card.read, i)
card.close()
```

* `seed(n, chunks, append)` consumes exactly `n` complete 4096-byte pages.
  Each input bytes-like object is contiguous and at most 4096 bytes. It appends
  the original pages and one 32-byte seed footer, then returns a write endpoint.
* `Writer.amend(chunks)` consumes one complete KA01 roll in a single pass. It
  returns:
  * the changed zero-based page index when exactly one page changed;
  * `-1` for a qualified unchanged roll;
  * `None` for a bad magic, wrong page count, truncation, trailing bytes, or
    CRC32 error.
* A rejected amendment performs zero appends. The same writer may continue with
  another roll. The first qualified amendment closes the writer.
* `page(read, i)` uses only the supplied `read(offset, n)` callback. It never
  receives the append endpoint. Invalid page numbers raise `ValueError`.
* `Card.read(offset, n)` reads 1–4096 bytes and returns a short bytes object
  only when the card ends inside the requested range.
* `Card` is file-backed, so the measured workflow keeps roll data outside the
  Python heap.

## KA01 replacement-roll wire format

All multi-byte integers are little-endian.

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | Magic: ASCII `KA01` |
| 4 | 2 | `uint16` page count, 1–512 |
| 6 | `4096 × n` | Pages in page order, unchanged pages exactly as originally sealed |
| `6 + 4096n` | 4 | `uint32` CRC32 of every preceding byte of this roll |

The parser accepts arbitrary byte boundaries, including empty iteration and
header/page/checksum boundaries, while each supplied chunk remains at most
4096 bytes. Any byte after the CRC32 is rejected as trailing data.

## Card artifact format

The card is append-only and contains one of two footer states.

### Seed-only card

```
original page 0
original page 1
...
original page n-1
32-byte seed footer
```

### Amended card with a changed page

```
original page 0
...
original page n-1
32-byte seed footer
the single replacement page (4096 bytes)
32-byte amendment footer
```

For a qualified unchanged roll, the replacement page is omitted.

### 32-byte footer layout

All multi-byte integers are little-endian.

| Offset | Size | Field |
|---:|---:|---|
| 0 | 8 | Magic: `KILNSEED` or `KILNAMND` |
| 8 | 1 | Format version, currently `1` |
| 9 | 1 | Kind: `1` seed, `2` amendment |
| 10 | 2 | `uint16` page count |
| 12 | 4 | Changed zero-based page index; `0xFFFFFFFF` if none |
| 16 | 4 | CRC32 of the complete original page bytes |
| 20 | 4 | CRC32 of the qualified replacement roll bytes before its CRC field |
| 24 | 4 | Absolute card offset of the replacement page; zero if none |
| 28 | 4 | CRC32 of the first 28 footer bytes |

The maximum published artifact size is:

```text
512 × 4096 + 4160 = 2,101,248 bytes
```

The extra 4160 bytes consist of two 32-byte footers plus one 4096-byte
replacement page. A cold page read locates the card end with one-byte binary
search probes, reads the 32-byte footer, and reads one 4096-byte page. Its
cumulative requested bytes remain below the 8256-byte budget.

## Commands

Run the complete verification suite:

```text
python3 -B -m unittest discover -s tests
```

Run the demonstration of malformed-roll rejection, continued reception,
qualified amendment, and source-removal cold reads:

```text
python3 -B demo.py
```
