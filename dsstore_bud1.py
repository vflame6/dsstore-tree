#!/usr/bin/env python3
"""dsstore_bud1 - defensive reader for the .DS_Store ("Bud1") container.

Pure standard library. Written against the raw bytes of real Finder-written
files and cross-checked record-for-record against the `ds-store` PyPI library
on a corpus of several thousand files, so it can replace that dependency.

What it adds over a plain B-tree walk:

  * every read is bounds-checked, cycles and absurd counts are rejected, so a
    hostile file costs microseconds instead of a hang or a RecursionError;
  * `salvage()` recovers records from damaged files (truncated downloads, FTP
    ASCII-mode uploads, zeroed sectors) by carving record-shaped byte runs,
    by using the node addresses Finder mirrors into the file header, and by
    undoing LF->CRLF translation.

Layout (integers big-endian; every "address" is relative to file offset 4):

  offset 0   u32 = 1            alignment word, outside the allocator
  offset 4   "Bud1"             allocator magic
        +4   u32 root_addr      offset of the bookkeeping block
        +8   u32 root_size      its size (2048 in every file seen)
        +12  u32 root_addr      second copy; must match
        +16  4 x u32            copy of block addresses 2..5 (the first B-tree
                                node blocks); documented elsewhere as "unknown"

  bookkeeping block:
      u32 nblocks, u32 0, block addresses padded to a multiple of 256 entries
          address word = offset | log2(size)     (low 5 bits = size class)
      u32 ntoc, ntoc x { u8 len, name, u32 block }     ("DSDB" -> master block)
      32 free lists (list k holds free blocks of 2**k bytes)

  DSDB master block: root node block, height, record count, node count, 0x1000

  node:   u32 P, u32 count
          P == 0  leaf: count records
          P != 0  internal: count x { u32 child block, record }, P = right-most child
          Internal nodes hold real records, not copies: skipping them loses names.

  record: u32 name length (UTF-16 units), name UTF-16BE, 4-byte structure id,
          4-byte data type, value
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Iterator, List, Optional, Tuple

MAGIC = b"\x00\x00\x00\x01Bud1"
TYPE_CODES = (b"long", b"shor", b"bool", b"blob", b"type", b"ustr", b"comp", b"dutc")
MAX_NAME_UNITS = 1024       # the filesystem limit is 255 UTF-16 units
MAX_NODES = 100_000
MAX_DEPTH = 64
MAX_RECORDS = 2_000_000


class ParseError(Exception):
    """The file is not a usable Bud1 container."""


@dataclass
class RawRecord:
    name: str
    code: bytes                 # structure id
    type: bytes                 # data type
    raw: bytes                  # value bytes (blob/ustr: without the length prefix)
    start: int = 0              # file offset of the record
    end: int = 0                # file offset one past it
    node: int = -1              # block number of the node holding it (-1: carved)
    internal: bool = False      # stored in an internal node


@dataclass
class Node:
    block: int
    offset: int
    size: int
    used_end: int
    leaf: bool
    count: int
    depth: int


@dataclass
class Store:
    data: bytes
    root_addr: int = 0
    root_size: int = 0
    header_nodes: Tuple[int, ...] = ()
    block_addrs: List[int] = field(default_factory=list)
    toc: dict = field(default_factory=dict)
    free: dict = field(default_factory=dict)
    master: dict = field(default_factory=dict)
    nodes: List[Node] = field(default_factory=list)
    records: List[RawRecord] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    def block_range(self, num: int) -> Tuple[int, int]:
        if num < 0 or num >= len(self.block_addrs):
            raise ParseError("block number %d out of range" % num)
        a = self.block_addrs[num]
        return (a & ~0x1F) + 4, 1 << (a & 0x1F)


def _u32(data: bytes, off: int) -> int:
    if off < 0 or off + 4 > len(data):
        raise ParseError("read past end of file at 0x%x" % off)
    return struct.unpack_from(">I", data, off)[0]


def _value_span(data: bytes, off: int, typ: bytes, limit: int) -> Tuple[int, int]:
    if typ == b"bool":
        s, e = off, off + 1
    elif typ in (b"long", b"shor", b"type"):
        s, e = off, off + 4
    elif typ in (b"comp", b"dutc"):
        s, e = off, off + 8
    elif typ == b"blob":
        s = off + 4
        e = s + _u32(data, off)
    elif typ == b"ustr":
        s = off + 4
        e = s + 2 * _u32(data, off)
    else:
        raise ParseError("unknown data type %r at 0x%x" % (typ, off))
    if e > limit:
        raise ParseError("value at 0x%x runs past 0x%x" % (off, limit))
    return s, e


def read_record(data: bytes, off: int, limit: Optional[int] = None) -> RawRecord:
    limit = len(data) if limit is None else limit
    n = _u32(data, off)
    if n > MAX_NAME_UNITS:
        raise ParseError("implausible name length %d at 0x%x" % (n, off))
    p = off + 4
    if p + 2 * n + 8 > limit:
        raise ParseError("record at 0x%x runs past 0x%x" % (off, limit))
    name = data[p:p + 2 * n].decode("utf-16-be", "replace")
    p += 2 * n
    s, e = _value_span(data, p + 8, data[p + 4:p + 8], limit)
    return RawRecord(name, data[p:p + 4], data[p + 4:p + 8], data[s:e], off, e)


def parse(data: bytes) -> Store:
    """Walk the B-tree. Raises ParseError when the container itself is unusable;
    damage inside the tree is collected in `store.errors` and everything read up
    to that point is kept."""
    if data[:8] != MAGIC:
        raise ParseError("not a Bud1 file")
    if len(data) < 36:
        raise ParseError("truncated header")
    st = Store(data)
    st.root_addr, st.root_size, addr2 = struct.unpack_from(">III", data, 8)
    st.header_nodes = struct.unpack_from(">4I", data, 20)
    if st.root_addr != addr2:
        raise ParseError("header offset copies differ")
    pos = st.root_addr + 4
    nblocks = _u32(data, pos)
    if nblocks > 1 << 20:
        raise ParseError("implausible block count %d" % nblocks)
    pos += 8
    padded = (nblocks + 255) & ~255
    if pos + 4 * padded > len(data):
        raise ParseError("block table runs past end of file")
    st.block_addrs = list(struct.unpack_from(">%dI" % nblocks, data, pos))
    pos += 4 * padded
    ntoc = _u32(data, pos)
    pos += 4
    if ntoc > 1024:
        raise ParseError("implausible directory count %d" % ntoc)
    for _ in range(ntoc):
        if pos >= len(data):
            raise ParseError("directory runs past end of file")
        ln = data[pos]
        st.toc[data[pos + 1:pos + 1 + ln]] = _u32(data, pos + 1 + ln)
        pos += 5 + ln
    try:                                    # free lists are informative only
        for k in range(32):
            cnt = _u32(data, pos)
            pos += 4
            if cnt > 1 << 16:
                break
            st.free[k] = list(struct.unpack_from(">%dI" % cnt, data, pos)) if cnt else []
            pos += 4 * cnt
    except (ParseError, struct.error):
        pass

    if b"DSDB" not in st.toc:
        raise ParseError("no DSDB entry in the allocator directory")
    moff, _msize = st.block_range(st.toc[b"DSDB"])
    if moff + 20 > len(data):
        raise ParseError("DSDB master block past end of file")
    root, height, nrec, nnodes, page = struct.unpack_from(">5I", data, moff)
    st.master = dict(root=root, height=height, records=nrec, nodes=nnodes, page=page)

    visited = set()

    def walk(block: int, depth: int) -> None:
        if depth > MAX_DEPTH:
            raise ParseError("tree deeper than %d levels" % MAX_DEPTH)
        if block in visited:
            raise ParseError("cycle: node block %d reached twice" % block)
        if len(visited) >= MAX_NODES:
            raise ParseError("too many nodes")
        visited.add(block)
        off, size = st.block_range(block)
        limit = min(off + size, len(data))
        if off + 8 > limit:
            raise ParseError("node block %d lies outside the file" % block)
        P, count = struct.unpack_from(">II", data, off)
        if count > size // 8:               # a record needs at least 12 bytes
            raise ParseError("node %d claims %d records in %d bytes" % (block, count, size))
        node = Node(block, off, size, off + 8, P == 0, count, depth)
        st.nodes.append(node)
        pos = off + 8
        for _ in range(count):
            if P:
                child = _u32(data, pos)
                pos += 4
                walk(child, depth + 1)
            rec = read_record(data, pos, limit)
            rec.node, rec.internal = block, bool(P)
            st.records.append(rec)
            if len(st.records) > MAX_RECORDS:
                raise ParseError("too many records")
            pos = node.used_end = rec.end
        if P:
            walk(P, depth + 1)

    try:
        walk(root, 0)
    except (ParseError, struct.error, IndexError) as e:
        st.errors.append(str(e))
    return st


# ---------------------------------------------------------------------------
# Salvage
# ---------------------------------------------------------------------------

def _plausible_name(name: str) -> bool:
    if not name:
        return False
    for ch in name:
        o = ord(ch)
        if (o < 0x20 and ch != "\r") or o == 0x7F:      # "Icon\r" is a real Finder name
            return False
        if 0xD800 <= o <= 0xDFFF or o in (0xFFFD, 0xFFFE, 0xFFFF):
            return False
    return True


def _plausible_code(code: bytes) -> bool:
    return len(code) == 4 and all(0x20 < c < 0x7F for c in code)


def carve(data: bytes, max_anchors: int = 500_000) -> Iterator[RawRecord]:
    """Yield every record-shaped byte run in `data`, with or without a tree.

    Anchor on a data type code; the four bytes before it must be a printable
    structure id, preceded by a UTF-16BE name whose length word matches, and the
    value must fit in the file. On intact files this returns exactly the live
    records plus stale duplicates of them (0 false names in the test corpus).
    `max_anchors` bounds the work a hostile file can cause."""
    seen = set()
    budget = max_anchors
    for typ in TYPE_CODES:
        p = data.find(typ)
        while p != -1:
            budget -= 1
            if budget < 0:
                return
            code_off = p - 4
            if code_off >= 4 and _plausible_code(data[code_off:p]):
                try:
                    vs, ve = _value_span(data, p + 4, typ, len(data))
                except ParseError:
                    ve = -1
                if ve != -1:
                    for n in range(1, min(255, (code_off - 4) // 2) + 1):
                        loff = code_off - 2 * n - 4
                        if data[loff:loff + 4] != struct.pack(">I", n):
                            continue
                        try:
                            name = data[loff + 4:code_off].decode("utf-16-be")
                        except UnicodeDecodeError:
                            continue
                        if _plausible_name(name) and loff not in seen:
                            seen.add(loff)
                            yield RawRecord(name, data[code_off:p], typ, data[vs:ve], loff, ve)
                        break
            p = data.find(typ, p + 1)


def _header_node_records(data: bytes) -> Iterator[RawRecord]:
    """Read the (up to four) node blocks whose addresses Finder copies into the
    header. Works when the bookkeeping block - usually the last block of the
    file - was cut off by a truncated download."""
    if data[:8] != MAGIC or len(data) < 36:
        return
    for a in struct.unpack_from(">4I", data, 20):
        off, size = (a & ~0x1F) + 4, 1 << (a & 0x1F)
        if not a or off + 8 > len(data) or size > 1 << 20:
            continue
        P, count = struct.unpack_from(">II", data, off)
        pos, limit = off + 8, min(off + size, len(data))
        for _ in range(min(count, size // 8)):
            try:
                if P:
                    pos += 4
                rec = read_record(data, pos, limit)
            except (ParseError, struct.error):
                break
            pos = rec.end
            yield rec


def salvage(data: bytes) -> Tuple[List[RawRecord], List[str]]:
    """Best-effort recovery from a damaged file: (records, methods that contributed)."""
    found: dict = {}
    how: List[str] = []

    def add(recs, label: str) -> None:
        n = 0
        for r in recs:
            key = (r.name, r.code)
            if key not in found:
                found[key] = r
                n += 1
        if n:
            how.append(label)

    try:
        add(parse(data).records, "partial tree")
    except ParseError:
        pass
    add(_header_node_records(data), "node addresses in header")
    add(carve(data), "carved")
    if b"\r\n" in data:                     # FTP ASCII-mode upload turns LF into CRLF
        fixed = data.replace(b"\r\n", b"\n")
        try:
            st = parse(fixed)
            if st.records and not st.errors:
                return st.records, ["CRLF translation undone"]
            add(st.records, "partial tree after CRLF repair")
        except ParseError:
            pass
        add(carve(fixed), "carved after CRLF repair")
    recs = sorted(found.values(), key=lambda r: (r.name.lower(), r.code))
    return recs, how


def load(data: bytes) -> Tuple[List[RawRecord], dict]:
    """Records of a .DS_Store plus how they were obtained.

    info = {"mode": "btree" | "salvaged", "how": [...], "errors": [...]}.
    Raises ParseError only when `data` does not start with the Bud1 magic."""
    if data[:8] != MAGIC:
        raise ParseError("not a Bud1 file")
    errors: List[str] = []
    try:
        st = parse(data)
        if not st.errors:
            return st.records, {"mode": "btree", "how": [], "errors": []}
        errors = st.errors
    except ParseError as e:
        errors = [str(e)]
    recs, how = salvage(data)
    return recs, {"mode": "salvaged", "how": how, "errors": errors}
