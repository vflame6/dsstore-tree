#!/usr/bin/env python3
"""dsstore-tree — discover files and directories via exposed .DS_Store files.

One file, four parts:

  1. The Bud1 container: a bounds-checked reader, and salvage for damaged files.
  2. Record values: put-back paths, directory evidence, sizes, dates, comments,
     alias and bookmark paths, and which Finder generation wrote the file.
  3. The scanner: what is asked of the server and how its answers are read.
  4. Offline mode (-f) and the command line.

Parts 1, 2 and 4 need only the standard library; scanning needs `requests`.

Design rules:
  1. A parsed name is never dropped. The name is the disclosure; HTTP probing
     only enriches it (dir / file / blocked / absent / wildcard / unknown).
  2. The .DS_Store is attacker-controlled input. Names are percent-encoded into
     exactly one path segment, every request stays on the target origin, output
     is escaped before it reaches the terminal, and downloads cannot leave the
     download directory.
  3. Record types are evidence. Finder writes some records only for directories
     and some only for directories it opened as a window; that tells us what a
     name is, and where another .DS_Store is likely, before any request is sent.
  4. Damaged files are salvaged, not discarded.

Record semantics and the figures quoted in comments come from a survey of
several thousand Finder-written files with git ground truth; see the README.
"""

from __future__ import annotations

import argparse
import datetime
import html
import json
import os
import plistlib
import re
import secrets
import struct
import sys
import threading
import time
import unicodedata
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Iterator, List, Optional, Tuple
from urllib.parse import quote, unquote, urljoin, urlparse

try:                        # only the scanner needs these; -f runs without them
    import requests
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
except ImportError:
    requests = None

__version__ = "1.3.0"


# =============================================================================
# 1. The Bud1 container
# =============================================================================
# Written against the raw bytes of real Finder-written files and cross-checked
# record for record against the `ds-store` library on several thousand files.
#
#   * Every read is bounds-checked; cycles and absurd counts are rejected, so a
#     hostile file costs microseconds instead of a hang or a RecursionError.
#   * salvage() recovers records from damaged files (truncated downloads, FTP
#     ASCII-mode uploads, zeroed sectors): it carves record-shaped byte runs,
#     uses the node addresses Finder mirrors into the file header, and undoes
#     LF->CRLF translation.
#
# Layout (integers big-endian; every "address" is relative to file offset 4):
#
#   offset 0   u32 = 1            alignment word, outside the allocator
#   offset 4   "Bud1"             allocator magic
#         +4   u32 root_addr      offset of the bookkeeping block
#         +8   u32 root_size      its size (2048 in every file seen)
#         +12  u32 root_addr      second copy; must match
#         +16  4 x u32            copy of block addresses 2..5 (the first B-tree
#                                 node blocks); documented elsewhere as "unknown"
#
#   bookkeeping block:
#       u32 nblocks, u32 0, block addresses padded to a multiple of 256 entries
#           address word = offset | log2(size)     (low 5 bits = size class)
#       u32 ntoc, ntoc x { u8 len, name, u32 block }     ("DSDB" -> master block)
#       32 free lists (list k holds free blocks of 2**k bytes)
#
#   DSDB master block: root node block, height, record count, node count, 0x1000
#
#   node:   u32 P, u32 count
#           P == 0  leaf: count records
#           P != 0  internal: count x { u32 child block, record }, P = right-most child
#           Internal nodes hold real records, not copies: skipping them loses names.
#
#   record: u32 name length (UTF-16 units), name UTF-16BE, 4-byte structure id,
#           4-byte data type, value

BUD1_MAGIC = b"\x00\x00\x00\x01Bud1"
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


def parse_container(data: bytes) -> Store:
    """Walk the B-tree. Raises ParseError when the container itself is unusable;
    damage inside the tree is collected in `store.errors` and everything read up
    to that point is kept."""
    if data[:8] != BUD1_MAGIC:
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
    if data[:8] != BUD1_MAGIC or len(data) < 36:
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
        add(parse_container(data).records, "partial tree")
    except ParseError:
        pass
    add(_header_node_records(data), "node addresses in header")
    add(carve(data), "carved")
    if b"\r\n" in data:                     # FTP ASCII-mode upload turns LF into CRLF
        fixed = data.replace(b"\r\n", b"\n")
        try:
            st = parse_container(fixed)
            if st.records and not st.errors:
                return st.records, ["CRLF translation undone"]
            add(st.records, "partial tree after CRLF repair")
        except ParseError:
            pass
        add(carve(fixed), "carved after CRLF repair")
    recs = sorted(found.values(), key=lambda r: (r.name.lower(), r.code))
    return recs, how


def load_raw(data: bytes) -> Tuple[List[RawRecord], dict]:
    """Records of a .DS_Store plus how they were obtained.

    info = {"mode": "btree" | "salvaged", "how": [...], "errors": [...]}.
    Raises ParseError only when `data` does not start with the Bud1 magic."""
    if data[:8] != BUD1_MAGIC:
        raise ParseError("not a Bud1 file")
    errors: List[str] = []
    try:
        st = parse_container(data)
        if not st.errors:
            return st.records, {"mode": "btree", "how": [], "errors": []}
        errors = st.errors
    except ParseError as e:
        errors = [str(e)]
    recs, how = salvage(data)
    return recs, {"mode": "salvaged", "how": how, "errors": errors}


# =============================================================================
# 2. Record values
# =============================================================================
# Every record VALUE is read, not just the name it is attached to. mac_alias
# gives the exact alias and bookmark decoding when it is installed; without it a
# byte scan recovers the same path strings.

MAC_EPOCH_OFFSET = 978307200    # 1970 -> 2001 seconds (CFAbsoluteTime base)
MAC_1904_OFFSET = 2082844800    # 1904 -> 1970 seconds ('dutc' base)

# Bookmark TOC keys read here (numbering as in mac_alias/bookmark.py)
BMK_URL = 0x1003
BMK_PATH = 0x1004          # array of POSIX path components
BMK_VOLUME_NAME = 0x2010
BMK_USER_NAME = 0xC011     # the user who created the bookmark

# Structure ids Finder writes for a child only when that child was opened as its
# own window. In the survey 56% of child directories carrying one of these had
# their own .DS_Store in the same tree (2% for children with only an Iloc).
WINDOW_CODES = {b"bwsp", b"vSrn", b"vstl", b"lsvp", b"lsvP", b"lsvC", b"icvp",
                b"icvo", b"icvt", b"fwi0", b"fwsw", b"fwvh", b"icgo", b"icsp",
                b"lssp", b"lsvo", b"lsvt", b"LSVO", b"ICVO", b"GRP0", b"glvp",
                b"BKGD", b"pict", b"pBBk", b"pBB0"}
# Written for a child that was listed/expanded in the parent's window (sizes,
# dates, disclosure triangle). Still directory-only; own .DS_Store 29% of the time.
LISTED_CODES = {b"dscl", b"fdsc", b"lg1S", b"ph1S", b"logS", b"phyS", b"moDD", b"modD"}
# Together the two sets were directory-only against git ground truth: 31,514
# names predicted, 14 wrong (precision 99.96%), 86% of all directories found.
# Seen on regular files only.
FILE_CODES = {b"info"}

# Free text typed by the user. GRP0 is the "group by" view setting ("Name",
# "Kind", ...), not a comment, and is deliberately not listed here.
TEXT_CODES = {b"cmmt"}
# structure ids that carry an Alias or Bookmark blob (embedded path)
ALIAS_CODES = {b"pict", b"pBBk", b"pBB0"}


@dataclass
class Record:
    filename: str
    code: str
    type: str
    value: object = None
    note: Optional[str] = None


@dataclass
class Disclosure:
    comments: list = field(default_factory=list)       # {name, code, text}
    paths: list = field(default_factory=list)          # {name, source, path, username, volume, url}
    plist_strings: list = field(default_factory=list)  # {name, code, key, value}
    sizes: dict = field(default_factory=dict)          # name -> {logical, physical}
    dates: dict = field(default_factory=dict)          # name -> iso
    browsed: list = field(default_factory=list)        # names opened as their own Finder window
    new_fetch_targets: list = field(default_factory=list)  # {path, basename, source, record_name[, rel]}
    putbacks: list = field(default_factory=list)       # {name, original_name, original_dir, username, renamed}
    dir_evidence: dict = field(default_factory=dict)   # name -> "window" | "listed"
    file_evidence: list = field(default_factory=list)  # names that carry file-only records
    era: dict = field(default_factory=dict)            # which Finder generation wrote the file
    parse_info: dict = field(default_factory=dict)     # {"mode": "btree" | "salvaged", "how": [...], "errors": [...]}
    rejected_names: list = field(default_factory=list)  # record names that cannot be directory entries


# ---------------------------------------------------------------------------
# Records: structure from the container, values decoded here
# ---------------------------------------------------------------------------

def parse(data: bytes):
    """Return (records, info). `info["mode"]` is "btree" for a clean walk and
    "salvaged" when the file was damaged and records were recovered by carving.
    Raises ValueError when `data` is not a Bud1 file at all.

    The data type of a value is taken from the file, never from a table: the
    same structure id is stored with different types by different macOS
    versions (moDD/modD are 'dutc' up to 10.13 and an 8-byte 'blob' from 10.14)."""
    try:
        raw, info = load_raw(data)
    except ParseError as e:
        raise ValueError(str(e))
    out = []
    for r in raw:
        value, note = decode_raw(r.code, r.type, r.raw)
        out.append(Record(posix_name(r.name), r.code.decode("latin-1"), r.type.decode("latin-1"), value, note))
    return out, info


def posix_name(name: str) -> str:
    """The on-disk spelling of a record name.

    A '/' cannot occur in a filename on disk; Finder shows ':' as '/', and a few
    records keep that display form. In the survey every such record (3 of 60,406
    names) matched a file whose real name had ':' in that place. Mapping it back
    also means a record name can never smuggle in a path separator."""
    return name.replace("/", ":")


def decode_raw(code: bytes, typ: bytes, raw: bytes):
    """Decode one value from its raw bytes -> (value, note)."""
    if typ == b"bool":
        return bool(raw[0]), None
    if typ in (b"long", b"shor"):
        return struct.unpack(">I", raw)[0], None
    if typ == b"type":
        return raw.decode("latin-1"), None
    if typ == b"comp":
        return struct.unpack(">Q", raw)[0], None
    if typ == b"dutc":
        v = struct.unpack(">Q", raw)[0]
        if code in (b"moDD", b"modD"):
            unix = v / 65536.0 - MAC_1904_OFFSET
            return {"_kind": "date", "unix": unix, "iso": _iso(unix), "hex": raw.hex()}, "dutc"
        return v, "dutc 1/65536s since 1904"
    if typ == b"ustr":
        return raw.decode("utf-16-be", "replace"), "utf-16be"
    if typ == b"blob":
        return decode_blob(code, bytes(raw)), None
    raise ValueError("unknown data type %r" % typ)


def _iso(unix):
    try:
        return datetime.datetime.fromtimestamp(unix, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (OverflowError, OSError, ValueError):
        return None


def decode_blob(code, raw):
    if raw[:8] == b"bplist00":
        try:
            return {"_kind": "bplist", "plist": plistlib.loads(raw)}
        except Exception:
            return {"_kind": "bplist?", "hex": raw.hex()}
    if code == b"Iloc" and len(raw) >= 8:
        x, y = struct.unpack_from(">II", raw, 0)
        return {"_kind": "Iloc", "x": x, "y": y}
    if code in (b"moDD", b"modD") and len(raw) == 8:
        unix, iso = _date_from_double(raw)
        return {"_kind": "date", "unix": unix, "iso": iso, "hex": raw.hex()}
    if code == b"BKGD" and len(raw) == 12:
        tag = raw[:4]
        if tag == b"PctB":
            blen, _ = struct.unpack_from(">II", raw, 4)
            return {"_kind": "BKGD", "mode": "picture", "pict_blob_len": blen,
                    "note": "image alias/bookmark is in the sibling 'pict'/'pBBk' record"}
        if tag == b"ClrB":
            r, g, b = struct.unpack_from(">HHH", raw, 4)
            return {"_kind": "BKGD", "mode": "color", "rgb16": [r, g, b]}
        if tag == b"DefB":
            return {"_kind": "BKGD", "mode": "default"}
        return {"_kind": "BKGD", "mode": "?", "hex": raw.hex()}
    if code in ALIAS_CODES:
        out = {"_kind": "alias_or_bookmark", "len": len(raw)}
        info = extract_path_info(raw)
        out.update(info)
        return out
    return {"_kind": "blob", "len": len(raw),
            "hex": raw.hex() if len(raw) <= 48 else raw[:48].hex() + "..."}


def _date_from_double(b8):
    """8-byte blob date: IEEE double, seconds since 2001-01-01 UTC. Little-endian
    in every surveyed file (32,501 values, none later than the commit that
    contained it); big-endian is only tried if that reading is out of range."""
    for order in ("<d", ">d"):
        val = struct.unpack(order, b8)[0]
        if val == val and -300_000_000 < val < 1_500_000_000:
            return val + MAC_EPOCH_OFFSET, _iso(val + MAC_EPOCH_OFFSET)
    return None, None


# ---------------------------------------------------------------------------
# Alias / Bookmark path extraction
# ---------------------------------------------------------------------------

def extract_path_info(raw: bytes) -> dict:
    """Return {path, components, username, volume, url, all_paths} recovered from
    a CFURL Bookmark ('book') or classic Alias ('alis') blob."""
    out = {"path": None, "components": None, "username": None,
           "volume": None, "url": None, "all_paths": []}

    # ---- authoritative: mac_alias ----
    try:
        import mac_alias
        magic = raw[:4]
        if magic == b"book" or raw[4:8] == b"book":
            try:
                bm = mac_alias.Bookmark.from_bytes(bytes(raw))
                comps = bm.get(BMK_PATH, None)
                if comps:
                    out["components"] = list(comps)
                    out["path"] = "/" + "/".join(comps)
                    out["all_paths"].append(out["path"])
                user = bm.get(BMK_USER_NAME, None)
                if user:
                    out["username"] = user
                vol = bm.get(BMK_VOLUME_NAME, None)
                if vol:
                    out["volume"] = vol
                url = bm.get(BMK_URL, None)
                if url is not None:
                    out["url"] = getattr(url, "absolute", str(url))
            except Exception:
                pass
        if magic == b"alis" or (len(raw) >= 8 and _looks_like_alias(raw)):
            try:
                al = mac_alias.Alias.from_bytes(bytes(raw))
                tp = getattr(al.target, "posix_path", None)
                fn = getattr(al.target, "filename", None)
                vn = getattr(al.volume, "name", None)
                if tp:
                    full = tp if tp.startswith("/") else ("/" + tp)
                    out["path"] = out["path"] or full
                    out["all_paths"].append(full)
                if vn and not out["volume"]:
                    out["volume"] = vn
                if fn and not out["components"]:
                    out["all_paths"].append(fn)
            except Exception:
                pass
    except Exception:
        pass

    # ---- dependency-free fallback (only when the structured decode found nothing:
    #       keeps clean mac_alias output free of byte-scan noise) ----
    if not out["components"] and not out["path"]:
        for p in _scan_paths(raw):
            if p not in out["all_paths"]:
                out["all_paths"].append(p)
    if not out["path"]:
        # pick the most path-like candidate
        cands = [p for p in out["all_paths"] if p.startswith("/") and "/" in p[1:]]
        if cands:
            out["path"] = max(cands, key=len)
    # username from a /Users/<name>/ path if not already set
    if not out["username"]:
        for p in out["all_paths"]:
            m = re.search(r"/Users/([^/]+)/", p + "/")
            if m:
                out["username"] = m.group(1)
                break
    return out


def _looks_like_alias(raw):
    # classic alias v2/v3: appinfo(4) recsize(2) version(2 in {2,3})
    try:
        ver = struct.unpack_from(">h", raw, 6)[0]
        return ver in (2, 3) and len(raw) >= 150
    except Exception:
        return False


def _scan_paths(raw: bytes) -> list:
    out = []
    # UTF-8 / ASCII runs that look like POSIX paths or path components
    for m in re.finditer(rb"[\x20-\x7e]{3,}", raw):
        s = m.group().decode("latin-1")
        if ("/" in s and len(s) > 4) or s in ("Macintosh HD",) or s.startswith(("Users", "Volumes", "private")):
            out.append(s.strip())
    # UTF-16LE runs (bookmark strings are utf-8, but alias unicode names are utf-16)
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){3,}", raw):
        try:
            out.append(m.group().decode("utf-16le").strip())
        except Exception:
            pass
    # de-dupe, keep order
    seen, res = set(), []
    for s in out:
        if s and s not in seen:
            seen.add(s)
            res.append(s)
    return res


# ---------------------------------------------------------------------------
# Strings inside the view plists (bwsp / icvp / lsvp)
# ---------------------------------------------------------------------------

_INTERESTING_PLIST_KEY = re.compile(r"(url|path|target|location|file|book|alias|server|host)", re.I)


def mine_plist(name, code, plist, out: list):
    """Collect path-like strings and embedded bookmarks/aliases from a view plist.

    A corrupted binary plist can decode into a structure that contains itself,
    so the walk tracks the containers it has entered and stops at a fixed depth."""
    seen = set()

    def walk(node, keypath, depth):
        if depth > 32:
            return
        if isinstance(node, (dict, list, tuple)):
            if id(node) in seen:
                return
            seen.add(id(node))
        if isinstance(node, dict):
            for k, v in node.items():
                walk(v, keypath + [str(k)], depth + 1)
        elif isinstance(node, (list, tuple)):
            for v in node:
                walk(v, keypath, depth + 1)
        elif isinstance(node, bytes):
            # embedded bookmark/alias inside a plist value
            if node[:4] in (b"book", b"alis") or node[4:8] == b"book":
                info = extract_path_info(node)
                if info.get("path"):
                    out.append({"name": name, "code": code,
                                "key": "/".join(keypath), "value": info["path"],
                                "kind": "embedded-bookmark"})
        elif isinstance(node, str):
            key = keypath[-1] if keypath else ""
            looks_pathy = node.startswith(("/", "file:", "http:", "https:", "smb:", "afp:")) \
                or (_INTERESTING_PLIST_KEY.search(key) and ("/" in node or "." in node))
            if looks_pathy and len(node) > 3 and not node.startswith("{{"):
                out.append({"name": name, "code": code,
                            "key": "/".join(keypath), "value": node})
    walk(plist, [], 0)


# ---------------------------------------------------------------------------
# Which Finder wrote this?  (markers dated by when they first show up in the wild)
# ---------------------------------------------------------------------------

# (macOS version, release year, first seen in the survey, description). The
# "first seen" month is measured; the version is the release it lines up with.
ERA_MARKERS = [
    ("10.6", 2009, "2009-09", "bwsp / lsvp / icvp view plists"),
    ("10.7", 2011, "2011-09", "vSrn"),
    ("10.8", 2012, "2012-09", "lg1S / ph1S directory sizes"),
    ("10.9", 2013, "2013-11", "bwsp.ShowTabView"),
    ("10.10", 2014, "2014-11", "bwsp.PreviewPaneVisibility"),
    ("10.11", 2015, "2016-02", "bwsp.SidebarWidthTenElevenOrLater"),
    ("10.12", 2016, "2016-12", "lsvC list-view plist"),
    ("10.14", 2018, "2018-10", "moDD/modD stored as 8-byte float"),
    ("10.15", 2019, "2020-02", "put-back path in System/Volumes/Data form"),
    ("14", 2023, "2024-01", "axTextSize in view plists"),
]


def finder_era(records: list[Record]) -> dict:
    """Newest Finder generation that left a trace in the file.

    Records accumulate over the years, so only the lower bound is meaningful:
    "written or updated by this macOS version or later"."""
    hit = set()
    for r in records:
        c = r.code
        keys = r.value.get("plist") if isinstance(r.value, dict) and r.value.get("_kind") == "bplist" else None
        keys = keys if isinstance(keys, dict) else {}
        if c in ("bwsp", "lsvp", "icvp"):
            hit.add("10.6")
        if c == "vSrn":
            hit.add("10.7")
        if c in ("lg1S", "ph1S"):
            hit.add("10.8")
        if c == "bwsp" and "ShowTabView" in keys:
            hit.add("10.9")
        if c == "bwsp" and "PreviewPaneVisibility" in keys:
            hit.add("10.10")
        if c == "bwsp" and "SidebarWidthTenElevenOrLater" in keys:
            hit.add("10.11")
        if c == "lsvC":
            hit.add("10.12")
        if c in ("moDD", "modD") and r.type == "blob":
            hit.add("10.14")
        if c == "ptbL" and isinstance(r.value, str) and r.value.startswith("System/Volumes/Data/"):
            hit.add("10.15")
        if "axTextSize" in keys:
            hit.add("14")
    markers = [{"macos": v, "released": y, "first_seen": fs, "marker": what}
               for v, y, fs, what in ERA_MARKERS if v in hit]
    legacy = sorted({r.code for r in records if r.code in ("fwi0", "fwsw", "fwvh", "icgo", "icsp", "lsvo", "lssp")}
                    | ({"dutc dates"} if any(r.code in ("moDD", "modD") and r.type == "dutc" for r in records) else set()))
    out = {"markers": markers, "legacy_records": legacy}
    if markers:
        out["not_before"] = {"macos": markers[-1]["macos"], "year": markers[-1]["released"],
                             "why": markers[-1]["marker"]}
    return out


# ---------------------------------------------------------------------------
# Records -> Disclosure
# ---------------------------------------------------------------------------

def _putback_dir(ptbl: str) -> str:
    """ptbL is stored without a leading slash and, from macOS 10.15, in firmlink
    form (System/Volumes/Data/Users/...). Return the path the user would see."""
    p = ptbl
    if p.startswith("System/Volumes/Data/"):
        p = p[len("System/Volumes/Data/"):]
    return "/" + p.lstrip("/")


def analyse(records: list[Record], known_names: Optional[set] = None,
            parse_info: Optional[dict] = None) -> Disclosure:
    known_names = {n.lower() for n in (known_names or set())}
    d = Disclosure()
    d.parse_info = parse_info or {}
    logical = {}
    physical = {}
    ptb: dict = {}
    for r in records:
        codeb = r.code.encode("latin-1")
        # comments / free text
        if codeb in TEXT_CODES and isinstance(r.value, str) and r.value.strip():
            d.comments.append({"name": r.filename, "code": r.code, "text": r.value})
        # alias/bookmark paths
        if codeb in ALIAS_CODES and isinstance(r.value, dict):
            info = r.value
            if info.get("path") or info.get("all_paths"):
                d.paths.append({"name": r.filename, "source": r.code,
                                "path": info.get("path"),
                                "components": info.get("components"),
                                "username": info.get("username"),
                                "volume": info.get("volume"),
                                "url": info.get("url"),
                                "all_paths": info.get("all_paths", [])})
        # plists -> mine strings
        if isinstance(r.value, dict) and r.value.get("_kind") in ("bplist", "bplist?"):
            pl = r.value.get("plist")
            if pl is not None:
                mine_plist(r.filename, r.code, pl, d.plist_strings)
        # sizes (recursive byte size of a child directory, as cached by Finder).
        # 0 means "not calculated", not "empty": 11% of the size records in the
        # survey are 0, and 130 of 131 such directories checked held files.
        if r.code in ("lg1S", "logS") and isinstance(r.value, int) and r.value > 0:
            logical[r.filename] = r.value
        if r.code in ("ph1S", "phyS") and isinstance(r.value, int) and r.value > 0:
            physical[r.filename] = r.value
        # dates: moDD and modD agree in 96% of pairs; keep the later one
        if r.code in ("moDD", "modD") and isinstance(r.value, dict) and r.value.get("iso"):
            if r.value["iso"] > d.dates.get(r.filename, ""):
                d.dates[r.filename] = r.value["iso"]
        # put-back records
        if r.code in ("ptbL", "ptbN") and isinstance(r.value, str):
            ptb.setdefault(r.filename, {})[r.code] = r.value
        # directory / file evidence
        if codeb in WINDOW_CODES:
            d.dir_evidence[r.filename] = "window"
            if r.filename not in d.browsed:
                d.browsed.append(r.filename)
        elif codeb in LISTED_CODES:
            d.dir_evidence.setdefault(r.filename, "listed")
        elif codeb in FILE_CODES and r.filename not in d.file_evidence:
            d.file_evidence.append(r.filename)
    for n in sorted(set(logical) | set(physical)):
        d.sizes[n] = {"logical": logical.get(n), "physical": physical.get(n)}

    # put-back: where the item lived before it went through the Trash
    for name, v in ptb.items():
        odir = _putback_dir(v["ptbL"]) if v.get("ptbL") else None
        oname = posix_name(v["ptbN"]) if v.get("ptbN") else None
        m = re.search(r"/Users/([^/]+)/", odir or "")
        d.putbacks.append({"name": name, "original_name": oname, "original_dir": odir,
                           "username": m.group(1) if m else None,
                           "renamed": bool(oname) and oname != name})

    # new fetch targets: any path/basename not already a known sibling name
    def consider(path, source, name, rel="root"):
        if not path:
            return
        base = path.rstrip("/").split("/")[-1]
        if base and base.lower() not in known_names:
            d.new_fetch_targets.append({"path": path, "basename": base, "source": source,
                                        "record_name": name, "rel": rel})
    # a former name is a second filename for the same directory: of 190 such
    # names in the survey, 26% existed there at that commit and 87% at some point
    for pb in d.putbacks:
        if pb["renamed"]:
            consider(pb["original_name"], "ptbN", pb["name"], rel="dir")
    for p in d.paths:
        for ap in (p.get("all_paths") or [p.get("path")]):
            consider(ap, p["source"], p["name"])
    for s in d.plist_strings:
        if isinstance(s.get("value"), str) and s["value"].startswith("/"):
            consider(s["value"], s["code"], s["name"])
    # comments can name files too (e.g. "mirror at /path/x.bak")
    for c in d.comments:
        for m in re.finditer(r"https?://[^\s\"'<>)]+", c["text"]):
            d.new_fetch_targets.append({"path": m.group(0), "basename": m.group(0).rstrip("/").split("/")[-1],
                                        "source": c["code"], "record_name": c["name"], "rel": "root"})
        for m in re.finditer(r"(?<![\w:/.])(/[\w.\-]+(?:/[\w.\-]+)*)", c["text"]):
            consider(m.group(1), c["code"], c["name"])
    d.era = finder_era(records)
    return d


# =============================================================================
# 3. The scanner
# =============================================================================

DEFAULT_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/148.0.0.0 Safari/537.36")

REDIRECTS = (301, 302, 303, 307, 308)

BANNER = r"""       __          __                        __
  ____/ /_________/ /_____  ________        / /_________  ___
 / __  / ___/ ___/ __/ __ \/ ___/ _ \______/ __/ ___/ _ \/ _ \
/ /_/ (__  |__  ) /_/ /_/ / /  /  __/_____/ /_/ /  /  __/  __/
\__,_/____/____/\__/\____/_/   \___/      \__/_/   \___/\___/
"""

COLOR_DIR = "\033[1;34m"
COLOR_FILE = "\033[0;32m"
COLOR_DL = "\033[0;36m"
COLOR_ERR = "\033[0;31m"
COLOR_INFO = "\033[0;33m"
COLOR_HI = "\033[1;35m"   # bold magenta — high-value
COLOR_RESET = "\033[0m"

_BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A)) | {0x200E, 0x200F, 0x061C, 0x2028, 0x2029}
_WIN_RESERVED = {"CON", "PRN", "AUX", "NUL"} | {"COM%d" % i for i in range(1, 10)} | {"LPT%d" % i for i in range(1, 10)}


def _c(color: str, text: str, use_color: bool) -> str:
    return f"{color}{text}{COLOR_RESET}" if use_color else text


def _clean(text) -> str:
    """Make attacker-controlled text safe to print: control characters (ESC
    included) and bidi overrides are shown as escapes instead of being sent to
    the terminal."""
    out = []
    for ch in str(text):
        o = ord(ch)
        if o < 0x20 or 0x7F <= o < 0xA0:
            out.append("\\x%02x" % o)
        elif o in _BIDI:
            out.append("\\u%04x" % o)
        else:
            out.append(ch)
    return "".join(out)


def _seg(name: str) -> str:
    """Encode one name as exactly one URL path segment. '/', '#', '?', '%' and
    ':' are all escaped, so a name can never add a segment, a query, a fragment
    or a scheme."""
    return quote(name, safe="")


def _join(base: str, *names: str) -> str:
    return base.rstrip("/") + "".join("/" + _seg(n) for n in names)


def _safe_component(name: str) -> str:
    """One path component that is harmless on Windows, macOS and Linux."""
    out = "".join("_" if (ch in '<>:"/\\|?*' or ord(ch) < 0x20 or ord(ch) == 0x7F) else ch for ch in name)
    out = out.rstrip(" .")
    if not out or out in (".", ".."):
        out = "_"
    if out.split(".")[0].upper() in _WIN_RESERVED:
        out = "_" + out
    return out[:240]


def _name_variants(name: str) -> list:
    """The stored spelling first, then the other Unicode normalisation forms.
    HFS+ decomposes names (NFD), most other tools compose them (NFC); a server
    that received the files through such a tool has the other spelling."""
    out = [name]
    for form in ("NFC", "NFD"):
        v = unicodedata.normalize(form, name)
        if v not in out:
            out.append(v)
    return out


def _shape(name: str) -> tuple:
    """What a server may route on: a leading dot and the last extension.
    "report.PDF" -> ("", ".pdf"); ".env" -> (".", ""); "admin" -> ("", "").
    Soft-404 behaviour is calibrated once per directory and shape, because
    "deny every dotfile" and "send every *.php to the front controller" are
    rules about the shape of a name, not about the name."""
    dot = "." if name.startswith(".") else ""
    body = name[1:] if dot else name
    ext = ""
    if "." in body:
        tail = body.rsplit(".", 1)[1]
        if 0 < len(tail) <= 8 and tail.isascii() and tail.isalnum():
            ext = "." + tail.lower()
    return dot, ext


def _text_shape(body: bytes) -> tuple:
    """Lines and words of a page: what stays the same when a page carries a
    nonce or a timestamp."""
    return body.count(b"\n"), len(body.split())


def _total_size(resp) -> Optional[int]:
    """Size of the whole resource from a (possibly ranged) response."""
    cr = resp.headers.get("Content-Range", "")
    m = re.match(r"bytes\s+\d+-\d+/(\d+)", cr)
    if m:
        return int(m.group(1))
    if resp.status_code == 200:
        cl = resp.headers.get("Content-Length", "")
        if cl.isdigit():
            return int(cl)
    return None


class OutOfScope(Exception):
    pass


@dataclass
class Entry:
    """A discovered file or directory. `kind` records how HTTP classified it:
    dir | dir_nods | file | blocked | absent | wildcard | unknown. "wildcard"
    means the server gives the same answer to a name that cannot exist, so the
    answer says nothing. A name is emitted even when it could not be fetched —
    the name itself is the disclosure."""
    path: str
    is_dir: bool
    url: str
    downloaded: bool = False
    kind: str = "unknown"
    status: Optional[int] = None
    browsed: bool = False          # parent .DS_Store: opened as its own Finder window
    size: Optional[int] = None     # recursive size Finder cached for a directory (lg1S/logS)
    candidate: bool = False        # discovered inside a record VALUE, not a sibling name
    source_code: Optional[str] = None  # record code a candidate came from (ptbN/pBBk/cmmt/...)
    http_size: Optional[int] = None    # size the server reported for a file
    dir_evidence: Optional[str] = None  # "window" | "listed": records say it is a directory
    note: Optional[str] = None
    ds_status: Optional[int] = None    # answer to the request for this name's own .DS_Store (-1: no answer)


@dataclass
class ScanResult:
    base_url: str
    entries: list = field(default_factory=list)
    comments: list = field(default_factory=list)       # {dir, name, code, text}
    value_paths: list = field(default_factory=list)    # {dir, name, source, path, username, volume, ...}
    plist_strings: list = field(default_factory=list)  # {name, code, key, value}
    dates: dict = field(default_factory=dict)          # "<dir>/<name>" -> UTC timestamp
    putbacks: list = field(default_factory=list)       # {dir, name, original_name, original_dir, username, renamed}
    salvaged: list = field(default_factory=list)       # {dir, how, errors}: damaged .DS_Store files that were recovered
    era: dict = field(default_factory=dict)            # dir -> {macos, year, why}
    coverage: list = field(default_factory=list)       # {path, finder_bytes, discovered_bytes, ratio, unsized_files}
    rejected_names: list = field(default_factory=list)  # names that cannot be real directory entries
    out_of_scope_blocked: int = 0

    @property
    def dirs(self) -> list:
        return [e for e in self.entries if e.is_dir]

    @property
    def files(self) -> list:
        return [e for e in self.entries if not e.is_dir and e.kind == "file"]

    @property
    def unreached(self) -> list:
        # names the .DS_Store disclosed that we could not fetch/classify
        return [e for e in self.entries if e.kind in ("blocked", "unknown", "absent", "wildcard")]

    @property
    def high_value(self) -> list:
        """Opened-in-Finder children whose own .DS_Store may exist but could not
        be read here: the directory or the request for its .DS_Store was
        refused, redirected or went unanswered. A plain 404 is not a lead: 44%
        of the directories Finder opened have no .DS_Store of their own."""
        return [e for e in self.entries if e.browsed and e.kind != "dir" and (
            e.kind in ("blocked", "unknown", "wildcard")
            or (e.ds_status is not None and e.ds_status not in (200, 404, 410)))]

    @property
    def blind_dirs(self) -> list:
        """Directories that exist on the server and have no .DS_Store: nothing
        discloses their contents. These are the places for a wordlist."""
        return [e for e in self.entries if e.kind == "dir_nods"]

    def to_dict(self) -> dict:
        return {
            "base_url": self.base_url,
            "directories": [e.path for e in self.dirs],
            "files": [{"path": e.path, "url": e.url, "downloaded": e.downloaded, "size": e.http_size}
                      for e in self.files],
            "disclosed_but_unreached": [
                {"path": e.path, "url": e.url, "kind": e.kind, "status": e.status,
                 "browsed_in_finder": e.browsed, "size": e.size,
                 "directory_by_records": e.dir_evidence, "note": e.note}
                for e in self.unreached
            ],
            "high_value_targets": [
                {"path": e.path, "url": e.url, "status": e.status, "size": e.size,
                 "dsstore_status": e.ds_status,
                 "hint": "opened as a Finder window and the request for its own .DS_Store was "
                         "refused or redirected; retry via the direct origin / without the WAF"}
                for e in self.high_value
            ],
            "directories_without_dsstore": [           # exist, contents not disclosed: wordlist targets
                {"path": e.path.rstrip("/") + "/", "url": e.url.rstrip("/") + "/", "status": e.status,
                 "browsed_in_finder": e.browsed}
                for e in self.blind_dirs
            ],
            "comments": self.comments,
            "value_paths": self.value_paths,          # absolute FS paths + usernames from pict/pBBk
            "putbacks": self.putbacks,                # original path + former name of items that went through the Trash
            "plist_strings": self.plist_strings,
            "fetch_candidates": [                      # targets discovered inside record VALUES
                {"path": e.path, "url": e.url, "source": e.source_code,
                 "kind": e.kind, "status": e.status, "downloaded": e.downloaded}
                for e in self.entries if e.candidate
            ],
            "dates": self.dates,
            "coverage": self.coverage,
            "salvaged": self.salvaged,
            "finder_era": self.era,
            "rejected_names": self.rejected_names,
            "summary": {
                "directories": len(self.dirs),
                "files": len(self.files),
                "disclosed_but_unreached": len(self.unreached),
                "high_value_targets": len(self.high_value),
                "directories_without_dsstore": len(self.blind_dirs),
                "comments": len(self.comments),
                "value_paths": len(self.value_paths),
                "putbacks": len(self.putbacks),
                "usernames": sorted({p["username"] for p in self.putbacks + self.value_paths if p.get("username")}),
                "fetch_candidates": len([e for e in self.entries if e.candidate]),
                "out_of_scope_requests_blocked": self.out_of_scope_blocked,
            },
        }


class Scanner:
    # A redirect whose target lands on one of these front-controller error / login
    # routes is NOT a directory (e.g. 302 -> /oops/403, /login) -> classify "blocked".
    ERROR_ROUTE_HINTS = ("/oops", "/403", "/404", "/login", "/signin", "/sign-in",
                         "/error", "/denied", "/forbidden", "/auth")

    def __init__(
        self,
        url: str,
        *,
        download: bool = False,
        quiet: bool = False,
        color: bool = True,
        max_depth: int = 0,
        timeout: int = 10,
        threads: int = 10,
        proxy: Optional[str] = None,
        headers: Optional[dict] = None,
        json_output: bool = False,
        user_agent: Optional[str] = None,
        delay: float = 0.0,
        records: bool = False,
        scope: Optional[list] = None,
        appledouble: bool = False,
        max_ds_size: int = 32 * 1024 * 1024,
        verify_tls: bool = False,
    ):
        self.url = url.rstrip("/")
        self.download = download
        self.download_dir = "dsstore-tree_" + _safe_component(urlparse(url).netloc)
        self.quiet = quiet
        self.color = color and not json_output
        self.max_depth = max_depth
        self.timeout = timeout
        self.threads = threads
        self.json_output = json_output
        self.delay = delay
        self.records = records
        self.scope = scope or []            # extra hosts requests may go to
        self.appledouble = appledouble
        self.max_ds_size = max_ds_size
        self.result = ScanResult(base_url=self.url)
        self.scanned_dirs: set = set()
        self.requests_sent = 0

        self._lock = threading.Lock()
        self._ctypes: dict = {}             # url -> Content-Type of the last probe
        self._base_host = self._host_of(self.url)
        self._baselines: dict = {}          # (dir url, dot, ext) -> how the server answers a name that cannot exist
        self._baseline_locks: dict = {}
        self._fixed_pages: dict = {}        # dir url -> fallback pages known not to change between requests
        self._ds_status: dict = {}          # dir url -> status of the last request for its .DS_Store
        self._ds_error: dict = {}           # dir url -> why that request got no answer
        self._file_sizes: dict = {}         # rel path -> size reported by the server
        self._ds_sizes: dict = {}           # rel dir -> size of its .DS_Store
        self._finder_sizes: dict = {}       # rel dir -> recursive size cached by Finder

        if requests is None:
            raise RuntimeError("scanning needs the 'requests' package: pip install 'requests[socks]'")
        self.session = requests.Session()
        self.session.verify = verify_tls
        # A real UA first, so a caller-supplied -H can still override it.
        self.session.headers["User-Agent"] = user_agent or DEFAULT_UA
        if proxy:
            self.session.proxies = {"http": proxy, "https": proxy}
        if headers:
            self.session.headers.update(headers)

    # -- helpers --

    def _log(self, msg: str) -> None:
        if not self.quiet and not self.json_output:
            print(msg)

    def _say(self, color: str, text: str, indent: str = "") -> None:
        """Print one line. `text` may contain names and values taken from the
        target, so it is escaped before colour codes are added."""
        self._log(indent + _c(color, _clean(text), self.color))

    @staticmethod
    def _host_of(url: str) -> str:
        p = urlparse(url)
        host = (p.hostname or "").lower()
        return f"{host}:{p.port}" if p.port else host

    def _in_scope(self, url: str) -> bool:
        """Requests go to the origin the user named (with or without a leading
        "www."), plus any --scope host. Nothing read from the target can widen it."""
        p = urlparse(url)
        if p.scheme not in ("http", "https"):
            return False
        host = self._host_of(url)
        if host == self._base_host or host in {h.lower() for h in self.scope}:
            return True
        return host == "www." + self._base_host or "www." + host == self._base_host

    @staticmethod
    def _is_valid_name(name) -> bool:
        """Can this be an entry of a directory? Record names reach this point in
        their on-disk spelling (dsstore_offensive.posix_name), so '/' is already
        gone; NUL cannot appear in a filename and '.'/'..' are not entries."""
        if not name or not isinstance(name, str) or name in (".", ".."):
            return False
        return "/" not in name and "\x00" not in name

    def _local_path(self, parts) -> Optional[str]:
        """Map a remote path onto the download directory; None if it would land
        outside it."""
        path = os.path.join(self.download_dir, *[_safe_component(p) for p in parts])
        root = os.path.realpath(self.download_dir)
        real = os.path.realpath(path)
        if real != root and not real.startswith(root + os.sep):
            return None
        return path

    def _parse_dsstore(self, content: bytes):
        """Return (names, size_by_name, browsed_names, disclosure).

        `disclosure` is a dsstore_offensive.Disclosure (None when the content is
        not a .DS_Store). A damaged file is salvaged; disclosure.parse_info says how."""
        names: set = set()
        sizes: dict = {}
        browsed: set = set()
        try:
            recs, info = parse(content)
        except Exception as e:
            self._say(COLOR_ERR, f"[ERROR] Failed to parse .DS_Store: {e}")
            return names, sizes, browsed, None
        rejected = set()
        for r in recs:
            if self._is_valid_name(r.filename):
                names.add(r.filename)
                if r.code in ("lg1S", "logS") and isinstance(r.value, int) and r.value > 0:
                    sizes[r.filename] = r.value     # 0 = not calculated, see dsstore_offensive.analyse
            elif r.filename not in (".", ""):
                rejected.add(r.filename)
        kept = [r for r in recs if r.filename in names or r.filename == "."]
        try:
            disclosure = analyse(kept, known_names=names, parse_info=info)
        except Exception as e:              # never lose the names over a value we could not decode
            self._say(COLOR_ERR, f"[WARN] record values could not be analysed: {type(e).__name__}: {e}")
            disclosure = Disclosure(parse_info=info)
        browsed = set(disclosure.browsed) & names
        disclosure.rejected_names = sorted(rejected)
        return names, sizes, browsed, disclosure

    # -- HTTP --

    def _request(self, url: str, *, headers: Optional[dict] = None, stream: bool = True):
        if not self._in_scope(url):
            with self._lock:
                self.result.out_of_scope_blocked += 1
            raise OutOfScope(url)
        if self.delay:
            time.sleep(self.delay)
        with self._lock:
            self.requests_sent += 1
        return self.session.get(url, timeout=self.timeout, allow_redirects=False,
                                headers=headers, stream=stream)

    def _read_capped(self, resp, cap: int) -> Optional[bytes]:
        """Read a body, giving up once it exceeds `cap` bytes or a time budget."""
        cl = resp.headers.get("Content-Length", "")
        if cl.isdigit() and int(cl) > cap:
            resp.close()
            return None
        deadline = time.time() + max(60, self.timeout * 6)
        buf = bytearray()
        try:
            for chunk in resp.iter_content(65536):
                buf += chunk
                if len(buf) > cap or time.time() > deadline:
                    return None
        finally:
            resp.close()
        return bytes(buf)

    def _fetch_dsstore(self, base_url: str) -> Optional[bytes]:
        key = base_url.rstrip("/")
        url = key + "/.DS_Store"
        status = -1                         # no answer
        try:
            r = None
            for _ in range(4):              # follow redirects by hand, in scope only
                r = self._request(url)
                status = r.status_code
                loc = r.headers.get("Location")
                if r.status_code in REDIRECTS and loc:
                    r.close()
                    url = urljoin(url, loc)
                    continue
                break
            if r is None or r.status_code != 200:
                if r is not None:
                    r.close()
                return None
            data = self._read_capped(r, self.max_ds_size)
            # a Bud1 file begins \x00\x00\x00\x01Bud1; guard against a 200 HTML
            # "soft 404" / WAF page masquerading as a hit
            if data is not None and data[:8] == BUD1_MAGIC:
                return data
        except OutOfScope:
            pass
        except Exception as e:
            status = -1
            self._ds_error[key] = f"{type(e).__name__}: {e}"
        finally:
            self._ds_status[key] = status
        return None

    def _signature(self, resp, token_url: str):
        """What a response looks like, minus the part that echoes the request."""
        code = resp.status_code
        if code in REDIRECTS:
            loc = resp.headers.get("Location", "")
            tail = urlparse(token_url).path.rsplit("/", 1)[-1]
            return (code, loc.replace(tail, "{}") if tail else loc)
        if code in (200, 206):
            return (200, None)
        return (code, None)

    BODY_CAP = 65536

    def _body(self, url: str) -> Optional[bytes]:
        """The first 64 KiB of a body, with one full GET; None on failure."""
        try:
            r = self._request(url)
            deadline = time.time() + max(60, self.timeout * 6)
            buf = bytearray()
            for chunk in r.iter_content(16384):
                buf += chunk
                if len(buf) >= self.BODY_CAP or time.time() > deadline:
                    break
            r.close()
            return bytes(buf[:self.BODY_CAP])
        except Exception:
            return None

    def _baseline(self, dir_url: str, name: str = "") -> dict:
        """How this directory answers for a name that cannot exist but has the
        shape of `name` (same leading dot, same extension):

            {"sigs": {signatures of non-200 answers}, "pages": [fallback pages]}

        Servers that answer 200 for anything (SPA fallback, catch-all routes),
        redirect everything to a login page or refuse every dotfile would
        otherwise make every disclosed name look like a hit. Asked for lazily:
        a directory whose probes all come back 404 costs no calibration."""
        dot, ext = _shape(name)
        key = (dir_url.rstrip("/"), dot, ext)
        with self._lock:                    # one calibration at a time per directory
            lock = self._baseline_locks.setdefault(key[0], threading.Lock())
        with lock:
            if key in self._baselines:
                return self._baselines[key]
            base = {"sigs": set(), "pages": []}
            token = dot + secrets.token_hex(8) + ext
            url = _join(key[0], token)
            try:
                r = self._request(url, headers={"Range": "bytes=0-0"})
                sig = self._signature(r, url)
                total = _total_size(r)
                r.close()
                if sig[0] == 200:
                    base["pages"].append(self._fallback_page(key[0], dot, ext, url, token, total))
                elif sig[0] != 404:
                    base["sigs"].add(sig)
            except Exception:
                pass
            base["pages"] = [pg for pg in base["pages"] if pg]
            self._baselines[key] = base
            return base

    def _fallback_page(self, dir_url: str, dot: str, ext: str, url: str, token: str,
                       total: Optional[int] = None) -> Optional[dict]:
        """Fetch the page served for two names that cannot exist. Identical once
        the name is blanked out -> later answers are compared byte for byte.
        Different (nonce, timestamp) -> compared by line and word count."""
        one = self._body(url)
        if one is None:
            return None
        page = {"body": one, "token": token.encode(), "shapes": None, "sizes": (len(one), len(one)), "total": total}
        with self._lock:
            known = list(self._fixed_pages.get(dir_url, ()))
        if any(k["body"].replace(k["token"], page["token"]) == one for k in known):
            return page                     # the page another shape already showed to be fixed
        token2 = dot + secrets.token_hex(8) + ext
        two = self._body(_join(dir_url, token2))
        if two is None or one.replace(token.encode(), b"\x00") != two.replace(token2.encode(), b"\x00"):
            both = [b for b in (one, two) if b is not None]
            page["shapes"] = {_text_shape(b) for b in both}
            page["sizes"] = (min(len(b) for b in both), max(len(b) for b in both))
        else:
            with self._lock:
                self._fixed_pages.setdefault(dir_url, []).append(page)
        return page

    @staticmethod
    def _forms(url: str) -> set:
        """The ways a page may echo the requested name: as sent, decoded, HTML-escaped."""
        seg = urlparse(url).path.rsplit("/", 1)[-1]
        plain = unquote(seg)
        return {seg.encode(), plain.encode("utf-8", "surrogatepass"),
                html.escape(plain).encode("utf-8", "surrogatepass")}

    def _could_be(self, page: dict, url: str, size: Optional[int]) -> bool:
        """Can an answer of `size` bytes be this fallback page? Only a page that
        never changes and whose full length is known can be ruled out without
        reading the body; that keeps a real file on a catch-all server at one
        request."""
        if (size is None or page["shapes"] is not None or page.get("total") is None
                or len(page["body"]) >= self.BODY_CAP):
            return True
        echoes = page["body"].count(page["token"])
        return any(size == page["total"] + echoes * (len(form) - len(page["token"])) for form in self._forms(url))

    def _same_page(self, url: str, pages: list) -> bool:
        """Is the body at `url` one of the pages this directory serves for names
        that cannot exist? (one full GET)"""
        body = self._body(url)
        if body is None:
            return False
        plain = unquote(urlparse(url).path.rsplit("/", 1)[-1])
        forms = self._forms(url)
        cut = self.BODY_CAP // 2
        for page in pages:
            if page["shapes"] is not None:                  # the page changes between requests
                probe = body
                if any(ch.isspace() for ch in plain):       # an echoed name must not add words
                    for form in forms:
                        probe = probe.replace(form, b"x")
                low, high = page["sizes"]
                slack = (high - low) + 32 + 2 * max(len(f) for f in forms)
                if _text_shape(probe) in page["shapes"] and low - slack <= len(body) <= high + slack:
                    return True
                continue
            for form in forms:
                want = page["body"].replace(page["token"], form)
                if want == body or (max(len(want), len(body)) >= self.BODY_CAP and want[:cut] == body[:cut]):
                    return True
        return False

    def _probe(self, url: str, baseline=None):
        """Classify a URL with ONE GET (Range: bytes=0-0, no auto-redirect).
        Returns (kind, status, size): dir | file | blocked | absent | wildcard |
        unknown.

        `baseline` says how the directory answers for names that cannot exist
        (see _baseline); it may be a callable, which is only called when the
        answer is not a plain 404. An answer the server also gives to such a
        name is "wildcard"; a 200 is fetched once and compared with the
        fallback page, so a real file on a catch-all server is still reported."""
        try:
            r = self._request(url, headers={"Range": "bytes=0-0"})
            code = r.status_code
            loc = r.headers.get("Location", "")
            size = _total_size(r)
            sig = self._signature(r, url)
            self._ctypes[url] = r.headers.get("Content-Type", "")
            r.close()
            if code == 404:
                return "absent", code, None
            base = (baseline() if callable(baseline) else baseline) or {}
            if sig in base.get("sigs", ()):
                return "wildcard", code, None       # same answer as a name that cannot exist
            if code in REDIRECTS:
                # a redirect that only appends a trailing slash is Apache/nginx
                # DirectorySlash -> it is a directory
                path = urlparse(url).path
                loc_path = urlparse(loc).path.rstrip("/")
                if any(h in loc_path for h in self.ERROR_ROUTE_HINTS):
                    return "blocked", code, None    # front-controller error/login route
                if loc.rstrip("/").endswith(path.rstrip("/")) and loc.endswith("/"):
                    return "dir", code, None
                return "unknown", code, None        # some other redirect (canonical host, etc.)
            if code in (200, 206):
                pages = [pg for pg in base.get("pages", ()) if self._could_be(pg, url, size)]
                if pages and self._same_page(url, pages):
                    return "absent", code, None     # the catch-all page, not a file
                return "file", code, size
            if code in (401, 403, 405, 423, 429, 451):
                return "blocked", code, None        # exists but gated/edge-blocked
            return "unknown", code, None
        except OutOfScope:
            return "unknown", None, None
        except Exception:
            return "unknown", None, None

    def _probe_appledouble(self, url: str):
        """One ranged GET of an AppleDouble sidecar; True when the body starts with
        the AppleDouble magic (00 05 16 07). Light-touch, opt-in only."""
        try:
            r = self._request(url, headers={"Range": "bytes=0-7"})
            code = r.status_code
            head = b""
            if code in (200, 206):
                head = next(r.iter_content(8), b"")
            r.close()
            return code, head[:4] == b"\x00\x05\x16\x07"
        except Exception:
            return None, False

    def _download_file(self, url: str, local_path: Optional[str]) -> bool:
        if not local_path:
            return False
        try:
            r = self._request(url)
            if r.status_code in (200, 206):
                os.makedirs(os.path.dirname(local_path), exist_ok=True)
                with open(local_path, "wb") as f:
                    for chunk in r.iter_content(chunk_size=65536):
                        f.write(chunk)
                return True
            r.close()
        except OutOfScope:
            pass
        except Exception as e:
            self._say(COLOR_ERR, f"[ERROR] Download failed {url}: {e}")
        return False

    # -- core scanning --

    def _classify_entries(self, base_url: str, names: set, browsed: set, evidence: Optional[dict] = None):
        """Classify every name. NOTHING is dropped — an unreachable name is still
        returned, tagged.

        Request order follows the evidence in the records: a name that Finder
        treated as a directory gets its .DS_Store requested first; any other name
        is probed first and its .DS_Store is only requested when the probe did
        not come back as a plain file. Same findings, about one request saved
        per existing file."""
        evidence = evidence or {}
        dirs_with_ds: list = []
        other: list = []        # (name, kind, status, size, url)

        def probe(name: str):
            last = None

            def baseline():
                return self._baseline(base_url, name)
            for variant in _name_variants(name):
                url = _join(base_url, variant)
                if name in evidence or name in browsed:
                    ds = self._fetch_dsstore(url)
                    if ds is not None:
                        return ("dir_ds", name, ds, 200, None, url)
                    kind, status, size = self._probe(url, baseline)
                else:
                    kind, status, size = self._probe(url, baseline)
                    if kind != "file" or self._may_be_directory_index(name, url):
                        ds = self._fetch_dsstore(url)
                        if ds is not None:
                            return ("dir_ds", name, ds, 200, None, url)
                if last is None or kind != "absent":
                    last = (kind, name, None, status, size, url)
                if kind != "absent":
                    break
            return last

        with ThreadPoolExecutor(max_workers=self.threads) as pool:
            futures = {pool.submit(probe, n): n for n in sorted(names)}
            for future in as_completed(futures):
                kind, name, content, status, size, url = future.result()
                if kind == "dir_ds":
                    dirs_with_ds.append((name, content, url))
                else:
                    other.append((name, kind, status, size, url))

        dirs_with_ds.sort(key=lambda x: x[0])
        other.sort(key=lambda x: x[0])
        return dirs_with_ds, other

    def _may_be_directory_index(self, name: str, url: str) -> bool:
        """Some servers answer 200 with an index page for "/dir" instead of
        redirecting to "/dir/". An HTML answer for a name that is not an HTML
        file is worth one more request for "/dir/.DS_Store"."""
        ctype = self._ctypes.get(url, "").lower()
        return ctype.startswith("text/html") and not name.lower().endswith((".html", ".htm", ".xhtml", ".php", ".asp", ".aspx", ".jsp"))

    def _scan_dir(self, parts: tuple, base_url: str, ds_content: bytes, depth: int) -> None:
        rel_path = "/".join(parts)
        if rel_path in self.scanned_dirs:
            return
        self.scanned_dirs.add(rel_path)
        indent = "  " * depth
        self._ds_sizes[rel_path] = len(ds_content)
        display_path = rel_path + "/" if rel_path else "/"

        if self.max_depth > 0 and depth > self.max_depth:
            # found, but deeper than asked for: keep the name, skip its contents
            self._say(COLOR_DIR, f"[DIR] {display_path}  (has a .DS_Store; not scanned: depth limit)", indent)
            self.result.entries.append(Entry(path=display_path, is_dir=True, url=base_url.rstrip("/") + "/",
                                             kind="dir", note="not scanned: depth limit"))
            return

        self._say(COLOR_DIR, f"[DIR] {display_path}", indent)
        self.result.entries.append(Entry(path=display_path, is_dir=True, url=base_url.rstrip("/") + "/", kind="dir",
                                         size=self._finder_sizes.get(rel_path)))

        if self.download and parts:
            lp = self._local_path(parts)
            if lp:
                os.makedirs(lp, exist_ok=True)

        names, sizes, browsed, disc = self._parse_dsstore(ds_content)
        evidence = disc.dir_evidence if disc is not None else {}

        if disc is not None:
            info = disc.parse_info or {}
            if info.get("mode") == "salvaged":
                how = ", ".join(info.get("how") or ["nothing recoverable"])
                self._say(COLOR_INFO, f"[SALVAGED] damaged .DS_Store, {len(names)} names recovered ({how})", indent + "  ")
                self.result.salvaged.append({"dir": display_path, "how": info.get("how"), "errors": info.get("errors")})
            for bad in disc.rejected_names:
                self.result.rejected_names.append({"dir": display_path, "name": bad})
                self._say(COLOR_ERR, f"[REJECTED] {bad!r} cannot be a directory entry (forged or corrupt record)", indent + "  ")
            if disc.era.get("not_before"):
                self.result.era[display_path] = disc.era["not_before"]

        dirs_with_ds: list = []
        if names:
            dirs_with_ds, other = self._classify_entries(base_url, names, browsed, evidence)

            for name, _content, _url in dirs_with_ds:
                self._finder_sizes[f"{rel_path}/{name}" if rel_path else name] = sizes.get(name)

            for name, kind, status, size, u in other:
                rel = f"{rel_path}/{name}" if rel_path else name
                is_browsed = name in browsed
                ev = evidence.get(name)
                if kind == "file" and ev is not None:
                    kind, size = "dir", None    # the records say directory; the 200 is its index page
                e = Entry(path=rel, is_dir=(kind == "dir"), url=u,
                          kind=("dir_nods" if kind == "dir" else kind),
                          status=status, browsed=is_browsed, size=sizes.get(name),
                          http_size=size, dir_evidence=ev,
                          ds_status=self._ds_status.get(u.rstrip("/")))

                if kind == "file":
                    self._file_sizes[rel] = size
                    self._say(COLOR_FILE, f"[FILE] {rel}  ({status})", indent + "  ")
                    if self.download:
                        lp = self._local_path(parts + (name,))
                        if self._download_file(u, lp):
                            e.downloaded = True
                            self._say(COLOR_DL, f"[DOWNLOAD] {rel}", indent + "  ")
                elif kind == "dir":
                    self._finder_sizes[rel] = sizes.get(name)
                    if e.ds_status in (None, 200, 404, 410):
                        self._say(COLOR_DIR, f"[DIR] {rel}/ (no .DS_Store)", indent + "  ")
                    else:
                        answer = "no answer" if e.ds_status == -1 else str(e.ds_status)
                        self._say(COLOR_HI if is_browsed else COLOR_DIR,
                                  f"[DIR] {rel}/ (request for its .DS_Store: {answer})", indent + "  ")
                elif is_browsed and kind != "absent":
                    # disclosed, Finder-opened, but neither it nor its .DS_Store could be read here
                    self._finder_sizes[rel] = sizes.get(name)
                    self._say(COLOR_HI, f"[HIGH-VALUE] {rel}/  (opened in Finder, .DS_Store unreachable: "
                                        f"{kind} {status}) -> retry via origin/no-WAF", indent + "  ")
                elif ev is not None:
                    self._finder_sizes[rel] = sizes.get(name)
                    self._say(COLOR_DIR, f"[DIR?] {rel}/  (directory according to the records; {kind} {status})",
                              indent + "  ")
                else:
                    self._say(COLOR_INFO, f"[NAME] {rel}  ({kind} {status})", indent + "  ")

                self.result.entries.append(e)

        # value-level disclosure: put-back paths, comments, alias/bookmark paths,
        # plist strings, dates -- plus NEW fetch targets taken from those values.
        if disc is not None:
            self._emit_disclosure(parts, base_url, display_path, indent, disc)

        # opt-in: probe AppleDouble sidecars (._<name>) for each discovered name
        if self.appledouble and names:
            self._scan_appledoubles(parts, base_url, names, indent)

        for name, content, url in dirs_with_ds:
            self._scan_dir(parts + (name,), url, content, depth + 1)

    def _scope_resolve(self, value_path: str) -> Optional[str]:
        """Map a path disclosed inside a record VALUE onto the web root:
          * an absolute http(s) URL is kept only if it is in scope;
          * any other path (/Users/..., /var/www/...) is mapped by its basename,
            encoded as one path segment.
        Returns the candidate URL, or None."""
        if not value_path:
            return None
        if value_path.startswith(("http://", "https://")):
            return value_path if self._in_scope(value_path) else None
        parts = [p for p in value_path.split("/") if p and p not in (".", "..")]
        if not parts:
            return None
        return _join(self.url, parts[-1])

    def _emit_disclosure(self, parts: tuple, base_url: str, display_path: str, indent: str, disc) -> None:
        """Record every decoded value and probe the fetch candidates they yield."""
        rel_path = "/".join(parts)
        pad = indent + "  "
        for pb in disc.putbacks:
            self.result.putbacks.append({"dir": display_path, **pb})
            was = f" (was {pb['original_name']!r})" if pb["renamed"] else ""
            self._say(COLOR_HI, f"[PUT-BACK] {pb['name']}{was}  from {pb['original_dir']}  user={pb['username']}", pad)
        for c in disc.comments:
            self.result.comments.append({"dir": display_path, **c})
            self._say(COLOR_HI, f"[COMMENT] {c['name']} ({c['code']}): {c['text']}", pad)
        for p in disc.paths:
            self.result.value_paths.append({"dir": display_path, **p})
            self._say(COLOR_HI, f"[PATH] {p['source']} -> {p.get('path')}  user={p.get('username')} vol={p.get('volume')}", pad)
        self.result.plist_strings.extend(disc.plist_strings)
        self.result.dates.update(
            {(f"{rel_path}/{k}" if rel_path else k): v for k, v in disc.dates.items()})

        # turn a disclosed path into a retrieved file: classify (and, with -d,
        # mirror) each NEW candidate not already a known sibling name.
        seen = set()
        for t in disc.new_fetch_targets:
            cand = t["path"]
            if t.get("rel") == "dir":           # a former name of an item in this directory
                if not self._is_valid_name(cand):
                    continue
                cu = _join(base_url, cand)
                shown = f"{rel_path}/{cand}" if rel_path else cand
                local_parts = parts + (cand,)
            else:
                cu = self._scope_resolve(cand)   # map onto the web root, or skip
                shown = cand
                local_parts = ("_candidates", t["basename"])
            if cu is None or cu in seen:
                continue
            seen.add(cu)
            cdir, _, cseg = cu.rpartition("/")
            kind, status, size = self._probe(cu, lambda: self._baseline(cdir, unquote(cseg)))
            e = Entry(path=shown, is_dir=False, url=cu, kind=kind, status=status,
                      candidate=True, source_code=t["source"], http_size=size)
            if kind == "file":
                if t.get("rel") == "dir":
                    self._file_sizes[shown] = size
                if self.download:
                    e.downloaded = self._download_file(cu, self._local_path(local_parts))
            self.result.entries.append(e)
            self._say(COLOR_DL, f"[CANDIDATE {kind} {status}] {shown}  (from {t['source']})", pad)

    def _scan_appledoubles(self, parts: tuple, base_url: str, names: set, indent: str) -> None:
        rel_path = "/".join(parts)
        for name in sorted(names):
            adu = _join(base_url, "._" + name)
            status, is_ad = self._probe_appledouble(adu)
            if not is_ad:
                continue
            rel = f"{rel_path}/._{name}" if rel_path else f"._{name}"
            e = Entry(path=rel, is_dir=False, url=adu, kind="file", status=status,
                      candidate=True, source_code="appledouble")
            if self.download:
                e.downloaded = self._download_file(adu, self._local_path(parts + ("._" + name,)))
            self.result.entries.append(e)
            self._say(COLOR_DL, f"[APPLEDOUBLE {status}] {rel}  (sidecar: xattrs, resource fork)", indent + "  ")

    def _coverage(self) -> list:
        """Finder caches the recursive byte size of a directory (lg1S) in the
        parent's .DS_Store. Compare it with what was actually found underneath:
        a match means the mirror of that directory is complete, a shortfall is
        the amount of content that has not been discovered yet."""
        out = []
        for path, finder in sorted(self._finder_sizes.items()):
            if not finder:
                continue
            prefix = path + "/"
            files = [(p, s) for p, s in self._file_sizes.items() if p.startswith(prefix)]
            found = sum(s for _, s in files if s is not None)
            found += sum(s for p, s in self._ds_sizes.items() if p == path or p.startswith(prefix))
            out.append({"path": path + "/", "finder_bytes": finder, "discovered_bytes": found,
                        "ratio": round(found / finder, 4),
                        "unsized_files": sum(1 for _, s in files if s is None)})
        return out

    def scan(self) -> ScanResult:
        self._say(COLOR_INFO, f"[INFO] Scanning {self.url}")
        self._say(COLOR_INFO, "[INFO] Fetching root .DS_Store...")

        root_content = self._fetch_dsstore(self.url)
        if root_content is None:
            msg = f"[ERROR] No .DS_Store found at {self.url}/.DS_Store"
            if self.url in self._ds_error:      # unreachable host, TLS, proxy, missing SOCKS support
                msg = f"[ERROR] No answer from {self.url}: {self._ds_error[self.url]}"
            if self.result.out_of_scope_blocked:
                msg += " (the server redirects to another host; scan that host or allow it with --scope)"
            if self.json_output:
                print(json.dumps({"error": msg}))
            else:
                print(_c(COLOR_ERR, _clean(msg), self.color))
            sys.exit(1)

        self._say(COLOR_INFO, "[INFO] Root .DS_Store found! Starting recursive scan...")
        self._log("")

        if self.download:
            os.makedirs(self.download_dir, exist_ok=True)
            self._say(COLOR_INFO, f"[INFO] Downloading to: {self.download_dir}/")

        self._scan_dir((), self.url, root_content, depth=0)
        self.result.coverage = self._coverage()

        if self.json_output:
            print(json.dumps(self.result.to_dict(), indent=2))
        else:
            self._print_summary()
        return self.result

    def _print_summary(self) -> None:
        res = self.result
        self._log(f"\n{'=' * 60}")
        self._log("[SUMMARY]")
        self._log(f"  Directories:            {len(res.dirs)}")
        if res.blind_dirs:
            self._log(f"    without a .DS_Store:  {len(res.blind_dirs)}  (contents not disclosed: wordlist targets)")
        self._log(f"  Files:                  {len(res.files)}")
        if res.blind_dirs and not any(not e.is_dir and e.dir_evidence is None and not e.candidate for e in res.entries):
            self._say(COLOR_INFO, "    no file is named in these .DS_Store files: Finder records file names with icon "
                                  "positions, and none are stored here")
        self._log(f"  Disclosed but unreached:{len(res.unreached)}")
        self._log(f"  Requests sent:          {self.requests_sent}")
        candidates = [e for e in res.entries if e.candidate]
        if res.comments or res.value_paths or res.putbacks or candidates:
            self._log(f"  Put-back records:       {len(res.putbacks)}")
            self._log(f"  Comments disclosed:     {len(res.comments)}")
            self._log(f"  Value paths disclosed:  {len(res.value_paths)}")
            self._log(f"  Fetch candidates:       {len(candidates)}")
        users = sorted({p["username"] for p in res.putbacks + res.value_paths if p.get("username")})
        if users:
            self._say(COLOR_HI, f"  Local usernames:        {', '.join(users)}")
        if res.era:
            newest = max(res.era.values(), key=lambda v: v["year"])
            self._say(COLOR_INFO, f"  Written by Finder of:   macOS {newest['macos']} or later ({newest['why']})")
        if res.dates:
            self._say(COLOR_INFO, f"  Newest directory date:  {max(res.dates.values())}")
        if res.salvaged:
            self._say(COLOR_INFO, f"  Damaged files salvaged: {len(res.salvaged)}")
        if res.out_of_scope_blocked:
            self._say(COLOR_ERR, f"  Out-of-scope requests blocked: {res.out_of_scope_blocked}")
        gaps = [c for c in res.coverage if c["ratio"] < 0.999]
        full = [c for c in res.coverage if c["ratio"] >= 0.999]
        if res.coverage:
            self._log(f"  Size check (Finder's cached directory size vs bytes found): "
                      f"{len(full)} complete, {len(gaps)} with undiscovered content")
            for c in sorted(gaps, key=lambda c: c["discovered_bytes"] - c["finder_bytes"])[:10]:
                self._say(COLOR_HI, f"      {c['path']}  found {c['discovered_bytes']} of {c['finder_bytes']} bytes "
                                    f"({c['ratio'] * 100:.1f}%)")
        hv = res.high_value
        if hv:
            self._say(COLOR_HI, f"  High-value (opened in Finder; its .DS_Store was refused, redirected or unanswered): {len(hv)}")
            for e in hv:
                self._say(COLOR_HI, f"      {e.path}  -> {e.url}/.DS_Store  (retry via origin)")
        if self.records:
            self._dump_records()
        if self.download:
            self._log(f"  Downloaded to: {self.download_dir}/")
        self._log("=" * 60)

    def _dump_records(self) -> None:
        """Verbose (--records) dump of every decoded record VALUE."""
        self._log(f"\n{'-' * 60}\n[RECORD VALUES]")
        for pb in self.result.putbacks:
            self._say(COLOR_HI, f"  put-back {pb.get('dir')}{pb['name']}: was {pb['original_dir']}{pb['original_name']}"
                                f"  user={pb['username']}")
        for c in self.result.comments:
            self._say(COLOR_HI, f"  comment  {c.get('dir')}{c['name']} ({c['code']}): {c['text']}")
        for p in self.result.value_paths:
            self._say(COLOR_HI, f"  path     {p['source']} -> {p.get('path')}  user={p.get('username')} vol={p.get('volume')}")
        for s in self.result.plist_strings:
            self._say(COLOR_INFO, f"  plist    {s.get('name')} [{s.get('key')}] = {s.get('value')}")
        for e in self.result.entries:
            if e.size is not None:
                self._say(COLOR_INFO, f"  size     {e.path}: {e.size} B (Finder's cached recursive size)")
        for path, iso in sorted(self.result.dates.items(), key=lambda kv: kv[1]):
            self._say(COLOR_INFO, f"  date     {path}: {iso}")


# =============================================================================
# 4. Offline mode and the command line
# =============================================================================

def inspect_file(path: str) -> dict:
    """Parse a local .DS_Store (no network) and return everything it says."""
    with open(path, "rb") as f:
        data = f.read()
    recs, info = parse(data)
    # second key: names that differ only in case must not depend on set order
    names = sorted({r.filename for r in recs if r.filename != "."}, key=lambda n: (n.lower(), n))
    disc = analyse(recs, known_names=set(names), parse_info=info)
    codes: dict = {}
    for r in recs:
        codes.setdefault(r.filename, []).append(r.code)
    return {
        "file": path,
        "parse": info,
        "names": [{"name": n,
                   "type": ("directory" if n in disc.dir_evidence else
                            ("file" if n in disc.file_evidence else "unknown")),
                   "opened_in_finder": n in disc.browsed,
                   "size": (disc.sizes.get(n) or {}).get("logical"),
                   "modified": disc.dates.get(n),
                   "records": sorted(set(codes.get(n, [])))} for n in names],
        "putbacks": disc.putbacks,
        "comments": disc.comments,
        "value_paths": disc.paths,
        "plist_strings": disc.plist_strings,
        "extra_names": sorted({t["basename"] for t in disc.new_fetch_targets if t.get("rel") == "dir"}),
        "finder_era": disc.era,
    }


def print_inspection(rep: dict, color: bool) -> None:
    def say(col, text):
        print(_c(col, _clean(text), color))
    say(COLOR_INFO, f"[FILE] {rep['file']}  ({len(rep['names'])} names)")
    if rep["parse"].get("mode") == "salvaged":
        say(COLOR_INFO, f"  [SALVAGED] damaged file; recovered via: {', '.join(rep['parse'].get('how') or ['nothing'])}")
    for n in rep["names"]:
        tag = {"directory": "[DIR] ", "file": "[FILE]", "unknown": "[NAME]"}[n["type"]]
        extra = []
        if n["opened_in_finder"]:
            extra.append("opened in Finder")
        if n["size"] is not None:
            extra.append(f"{n['size']} B")
        if n["modified"]:
            extra.append(n["modified"])
        col = COLOR_DIR if n["type"] == "directory" else (COLOR_FILE if n["type"] == "file" else COLOR_RESET)
        say(col, f"  {tag} {n['name']}" + (f"  ({'; '.join(extra)})" if extra else ""))
    for pb in rep["putbacks"]:
        was = f" (was {pb['original_name']!r})" if pb["renamed"] else ""
        say(COLOR_HI, f"  [PUT-BACK] {pb['name']}{was}  from {pb['original_dir']}  user={pb['username']}")
    for c in rep["comments"]:
        say(COLOR_HI, f"  [COMMENT] {c['name']}: {c['text']}")
    for p in rep["value_paths"]:
        say(COLOR_HI, f"  [PATH] {p['source']} -> {p.get('path')}  user={p.get('username')} vol={p.get('volume')}")
    if rep["extra_names"]:
        say(COLOR_DL, f"  [EXTRA NAMES] former names worth requesting: {', '.join(rep['extra_names'])}")
    nb = rep["finder_era"].get("not_before")
    if nb:
        say(COLOR_INFO, f"  [ERA] written by the Finder of macOS {nb['macos']} or later ({nb['why']})")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="  dsstore-tree — discover files and directories via exposed .DS_Store files.",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    parser.add_argument("-u", "--url", help="Base URL to scan (e.g., https://example.com)")
    parser.add_argument("-f", "--file", action="append", default=[], metavar="PATH",
                        help="Parse a local .DS_Store instead of scanning (repeatable, no network)")
    parser.add_argument("-d", "--download", action="store_true", help="Download and mirror discovered files")
    parser.add_argument("-q", "--quiet", action="store_true", help="Suppress informational output")
    parser.add_argument("-j", "--json", action="store_true", dest="json_output", help="Output results as JSON")
    parser.add_argument("--no-color", action="store_true", help="Disable colored output")
    parser.add_argument("--depth", type=int, default=0, metavar="N", help="Max recursion depth (0 = unlimited)")
    parser.add_argument("--timeout", type=int, default=10, metavar="SEC", help="HTTP timeout in seconds (default: 10)")
    parser.add_argument("--threads", type=int, default=10, metavar="N", help="Concurrent requests (default: 10)")
    parser.add_argument("--delay", type=float, default=0.0, metavar="SEC", help="Delay between requests (light-touch)")
    parser.add_argument("--proxy", type=str, default=None, metavar="URL", help="HTTP/SOCKS proxy (e.g., http://127.0.0.1:8080)")
    parser.add_argument("-A", "--user-agent", type=str, default=None, metavar="UA", help="Override the default browser User-Agent")
    parser.add_argument("-H", "--header", action="append", default=[], metavar="K:V", help="Custom header (repeatable)")
    parser.add_argument("-o", "--output", type=str, default=None, metavar="FILE", help="Write JSON results to file")
    parser.add_argument("--records", action="store_true",
                        help="Print every record VALUE (put-back paths, comments, sizes, dates)")
    parser.add_argument("--scope", action="append", default=[], metavar="HOST",
                        help="Additional host requests may go to (repeatable); default: the target host only")
    parser.add_argument("--appledouble", action="store_true",
                        help="Also probe ._<name> (AppleDouble sidecar) for each discovered name (light-touch)")
    parser.add_argument("--max-ds-size", type=int, default=32, metavar="MB",
                        help="Give up on a .DS_Store larger than this (default: 32)")
    parser.add_argument("--verify-tls", action="store_true", help="Verify TLS certificates (off by default)")
    parser.add_argument("--version", action="version", version="dsstore-tree " + __version__)

    args = parser.parse_args()
    if bool(args.url) == bool(args.file):
        parser.error("give either -u URL or -f PATH")

    use_color = sys.stdout.isatty() and not args.no_color and not args.json_output

    if args.file:
        reports = []
        for path in args.file:
            try:
                reports.append(inspect_file(path))
            except (OSError, ValueError) as e:
                print(_c(COLOR_ERR, _clean(f"[ERROR] {path}: {e}"), use_color), file=sys.stderr)
                sys.exit(1)
        if args.json_output:
            print(json.dumps(reports if len(reports) > 1 else reports[0], indent=2, default=str))
        else:
            for rep in reports:
                print_inspection(rep, use_color)
        if args.output:
            with open(args.output, "w") as f:
                json.dump(reports if len(reports) > 1 else reports[0], f, indent=2, default=str)
        return

    if requests is None:
        print(_c(COLOR_ERR, "[ERROR] scanning needs the 'requests' package: pip install 'requests[socks]' "
                            "(-f works without it)", use_color), file=sys.stderr)
        sys.exit(2)

    if not args.quiet and not args.json_output:
        print(BANNER)

    headers: dict = {}
    for h in args.header:
        if ":" in h:
            k, v = h.split(":", 1)
            headers[k.strip()] = v.strip()

    scanner = Scanner(
        args.url,
        download=args.download,
        quiet=args.quiet,
        color=use_color,
        max_depth=args.depth,
        timeout=args.timeout,
        threads=args.threads,
        proxy=args.proxy,
        headers=headers or None,
        json_output=args.json_output,
        user_agent=args.user_agent,
        delay=args.delay,
        records=args.records,
        scope=args.scope,
        appledouble=args.appledouble,
        max_ds_size=args.max_ds_size * 1024 * 1024,
        verify_tls=args.verify_tls,
    )

    result = scanner.scan()

    if args.output:
        with open(args.output, "w") as f:
            json.dump(result.to_dict(), f, indent=2)
        if not args.quiet and not args.json_output:
            print(f"[INFO] Results written to {args.output}")


if __name__ == "__main__":
    main()
