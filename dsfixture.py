"""Test helper: build .DS_Store files byte by byte.

Not a general writer. It produces the container layout Finder uses (header with
node-address copies, DSDB master block, B-tree nodes, bookkeeping block last) so
the tests can describe a file as a list of records and choose the tree shape,
including shapes that are awkward to get out of Finder on demand: a two-level
tree, a name that lives only in an internal node, a cycle.
"""
from __future__ import annotations

import plistlib
import struct

MAC_1904 = 2082844800
MAC_2001 = 978307200


def encode_value(typ: str, value) -> bytes:
    if typ == "bool":
        return b"\x01" if value else b"\x00"
    if typ in ("long", "shor"):
        return struct.pack(">I", value)
    if typ == "type":
        return value.encode("latin-1")
    if typ in ("comp", "dutc"):
        return struct.pack(">Q", value)
    if typ == "ustr":
        return struct.pack(">I", len(value.encode("utf-16-be")) // 2) + value.encode("utf-16-be")
    if typ == "blob":
        return struct.pack(">I", len(value)) + value
    raise ValueError(typ)


def encode_record(name: str, code: str, typ: str, value) -> bytes:
    n = name.encode("utf-16-be")
    return struct.pack(">I", len(n) // 2) + n + code.encode("latin-1") + typ.encode("latin-1") + encode_value(typ, value)


# -- convenience constructors for common records ---------------------------------

def iloc(name, x=64, y=64):
    return (name, "Iloc", "blob", struct.pack(">II", x, y) + b"\xff" * 6 + b"\x00\x00")


def bwsp(name):
    return (name, "bwsp", "blob", plistlib.dumps(
        {"WindowBounds": "{{100, 100}, {770, 436}}", "ShowSidebar": True, "ShowStatusBar": False,
         "ShowToolbar": True, "ShowTabView": False, "ContainerShowSidebar": True}, fmt=plistlib.FMT_BINARY))


def folder(name):
    """Records Finder leaves in the parent for a directory opened as a window."""
    return [iloc(name), bwsp(name), (name, "vSrn", "long", 1)]


def size(name, logical, physical=None):
    return [(name, "lg1S", "comp", logical), (name, "ph1S", "comp", physical if physical is not None else (logical + 4095) // 4096 * 4096)]


def date_blob(name, unix):
    """moDD as written by macOS 10.14+: little-endian double, seconds since 2001."""
    return (name, "moDD", "blob", struct.pack("<d", unix - MAC_2001))


def date_dutc(name, unix):
    """moDD as written up to macOS 10.13: 1/65536 s since 1904."""
    return (name, "moDD", "dutc", int((unix + MAC_1904) * 65536))


def putback(name, original_dir, original_name):
    return [(name, "ptbL", "ustr", original_dir), (name, "ptbN", "ustr", original_name)]


# -- container -------------------------------------------------------------------

def _block_size(need: int) -> int:
    k = 5
    while (1 << k) < need:
        k += 1
    return k


def build(records, leaf_records: int = 0) -> bytes:
    """Serialise `records` [(name, code, type, value), ...].

    leaf_records == 0: one leaf node. Otherwise a two-level tree: leaves hold
    `leaf_records` records each and the record between two leaves sits in the
    root (internal) node, exactly as in a real B-tree."""
    recs = sorted(records, key=lambda r: (r[0].lower(), r[1]))
    enc = [encode_record(*r) for r in recs]

    nodes = []      # list of bytes payloads; index 0 is the root
    if not leaf_records or len(enc) <= leaf_records:
        nodes.append(struct.pack(">II", 0, len(enc)) + b"".join(enc))
    else:
        leaves, seps, i = [], [], 0
        while i < len(enc):
            leaves.append(enc[i:i + leaf_records])
            i += leaf_records
            if i < len(enc):
                seps.append(enc[i])
                i += 1
        if len(leaves) == len(seps):            # the last separator needs a right-hand leaf
            leaves.append([])
        # block numbers: 0 bookkeeping, 1 master, 2 root, 3.. leaves
        root = struct.pack(">II", 3 + len(leaves) - 1, len(seps))
        for j, sep in enumerate(seps):
            root += struct.pack(">I", 3 + j) + sep
        nodes.append(root)
        for leaf in leaves:
            nodes.append(struct.pack(">II", 0, len(leaf)) + b"".join(leaf))

    # allocate: header 0x00 (32 bytes), master 0x20 (32 bytes), then the nodes
    addrs = [0, 0x20 | 5]               # [bookkeeping (filled below), master]
    body = bytearray(0x40)
    for payload in nodes:
        k = _block_size(len(payload))
        size_ = 1 << k
        off = (len(body) + size_ - 1) // size_ * size_
        body.extend(b"\x00" * (off - len(body)))
        body.extend(payload.ljust(size_, b"\x00"))
        addrs.append(off | k)
    root_off = (len(body) + 2047) // 2048 * 2048
    body.extend(b"\x00" * (root_off - len(body)))
    addrs[0] = root_off | 11

    book = struct.pack(">II", len(addrs), 0)
    book += b"".join(struct.pack(">I", a) for a in addrs).ljust(1024, b"\x00")
    book += struct.pack(">I", 1) + b"\x04DSDB" + struct.pack(">I", 1)
    book += struct.pack(">I", 0) * 32               # empty free lists
    body.extend(book.ljust(2048, b"\x00"))

    height = 0 if len(nodes) == 1 else 1
    struct.pack_into(">5I", body, 0x20, 2, height, len(enc), len(nodes), 0x1000)
    head = b"Bud1" + struct.pack(">III", root_off, 2048, root_off)
    head += struct.pack(">4I", *((addrs[2:6] + [0, 0, 0, 0])[:4]))
    body[0:32] = head
    return b"\x00\x00\x00\x01" + bytes(body)
