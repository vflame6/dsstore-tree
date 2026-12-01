"""Tests for dsstore_tree.py.

Five parts: a builder that writes .DS_Store files byte by byte, then tests for
the container parser, the record values, the scanner with mocked HTTP, and the
whole tool against HTTP servers on 127.0.0.1. Nothing leaves the machine.

Run one part with -k, for example: pytest -k "TestSalvage or TestProbe".
"""

import http.server
import importlib.util
import json
import ntpath
import os
import plistlib
import socket
import struct
import subprocess
import sys
import threading
import time
import unicodedata
from unittest.mock import Mock, patch

import pytest

import dsstore_tree as dst
from dsstore_tree import (DEFAULT_UA, Entry, OutOfScope, ScanResult, Scanner, _c, _clean, _join,
                          _name_variants, _safe_component, _seg, _shape, main)


# =============================================================================
# 1. Builder: .DS_Store files, byte by byte
# =============================================================================
# Not a general writer. It produces the container layout Finder uses (header with
# node-address copies, DSDB master block, B-tree nodes, bookkeeping block last),
# so a test can describe a file as a list of records and choose the tree shape,
# including shapes that are awkward to get out of Finder on demand: a two-level
# tree, a name that lives only in an internal node, a cycle.

MAC_1904 = 2082844800
MAC_2001 = 978307200


def fx_encode_value(typ: str, value) -> bytes:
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


def fx_encode_record(name: str, code: str, typ: str, value) -> bytes:
    n = name.encode("utf-16-be")
    return struct.pack(">I", len(n) // 2) + n + code.encode("latin-1") + typ.encode("latin-1") + fx_encode_value(typ, value)


# -- records ---------------------------------------------------------------------

def fx_iloc(name, x=64, y=64):
    return (name, "Iloc", "blob", struct.pack(">II", x, y) + b"\xff" * 6 + b"\x00\x00")


def fx_bwsp(name):
    return (name, "bwsp", "blob", plistlib.dumps(
        {"WindowBounds": "{{100, 100}, {770, 436}}", "ShowSidebar": True, "ShowStatusBar": False,
         "ShowToolbar": True, "ShowTabView": False, "ContainerShowSidebar": True}, fmt=plistlib.FMT_BINARY))


def fx_folder(name):
    """Records Finder leaves in the parent for a directory opened as a window."""
    return [fx_iloc(name), fx_bwsp(name), (name, "vSrn", "long", 1)]


def fx_size(name, logical, physical=None):
    return [(name, "lg1S", "comp", logical), (name, "ph1S", "comp", physical if physical is not None else (logical + 4095) // 4096 * 4096)]


def fx_date_blob(name, unix):
    """moDD as written by macOS 10.14+: little-endian double, seconds since 2001."""
    return (name, "moDD", "blob", struct.pack("<d", unix - MAC_2001))


def fx_date_dutc(name, unix):
    """moDD as written up to macOS 10.13: 1/65536 s since 1904."""
    return (name, "moDD", "dutc", int((unix + MAC_1904) * 65536))


def fx_putback(name, original_dir, original_name):
    return [(name, "ptbL", "ustr", original_dir), (name, "ptbN", "ustr", original_name)]


# -- container -------------------------------------------------------------------

def _fx_block_size(need: int) -> int:
    k = 5
    while (1 << k) < need:
        k += 1
    return k


def fx_build(records, leaf_records: int = 0) -> bytes:
    """Serialise `records` [(name, code, type, value), ...].

    leaf_records == 0: one leaf node. Otherwise a two-level tree: leaves hold
    `leaf_records` records each and the record between two leaves sits in the
    root (internal) node, exactly as in a real B-tree."""
    recs = sorted(records, key=lambda r: (r[0].lower(), r[1]))
    enc = [fx_encode_record(*r) for r in recs]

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
        k = _fx_block_size(len(payload))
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


# =============================================================================
# 2. The container parser and its salvage paths
# =============================================================================

def sample_records(n=40):
    recs = [fx_iloc("index.html"), fx_iloc("backup.sql")] + fx_folder("admin") + fx_size("admin", 5000)
    recs += [fx_iloc("img%03d.png" % i) for i in range(n)]
    return recs


def names_of(records):
    return {r.name for r in records}


class TestParse:
    def test_single_leaf(self):
        data = fx_build(sample_records())
        st = dst.parse_container(data)
        assert not st.errors
        assert st.master["height"] == 0 and len(st.nodes) == 1
        assert {"index.html", "backup.sql", "admin", "img000.png"} <= names_of(st.records)
        assert st.master["records"] == len(st.records)

    def test_two_level_tree_keeps_internal_node_records(self):
        # Records in internal nodes are real records. A name whose only record
        # sits there is lost by a leaf-only walk (128 names in 98 of 635
        # multi-level files in the survey).
        data = fx_build(sample_records(), leaf_records=5)
        st = dst.parse_container(data)
        assert not st.errors and st.master["height"] == 1
        internal_only = {r.name for r in st.records if r.internal} - {r.name for r in st.records if not r.internal}
        assert internal_only, "fixture should place at least one name only in the root node"
        assert names_of(st.records) == {r[0] for r in sample_records()}

    def test_records_come_back_in_file_order(self):
        st = dst.parse_container(fx_build(sample_records(), leaf_records=5))
        keys = [(r.name.lower(), r.code) for r in st.records]
        assert keys == sorted(keys)

    def test_header_carries_node_addresses(self):
        st = dst.parse_container(fx_build(sample_records(), leaf_records=5))
        assert list(st.header_nodes) == (st.block_addrs[2:6] + [0, 0, 0, 0])[:4]

    def test_matches_ds_store_library_when_available(self):
        ds_store = pytest.importorskip("ds_store")
        import io
        data = fx_build(sample_records(), leaf_records=5)
        with ds_store.DSStore.open(io.BytesIO(data), "r") as d:
            lib = sorted((e.filename, e.code) for e in d)
        assert sorted((r.name, r.code) for r in dst.parse_container(data).records) == lib

    @pytest.mark.parametrize("junk", [b"", b"<html>404</html>", b"\x00\x00\x00\x01Bud", b"\x00\x00\x00\x01Bud1" + b"\x00" * 8])
    def test_rejects_non_bud1_and_stubs(self, junk):
        with pytest.raises(dst.ParseError):
            dst.parse_container(junk)


class TestHostileInput:
    def _timed(self, data):
        t = time.time()
        recs, info = dst.load_raw(data)
        assert time.time() - t < 2.0, "a hostile file must not buy CPU time"
        return recs, info

    def test_cycle_child_points_to_itself(self):
        data = bytearray(fx_build(sample_records(), leaf_records=5))
        st = dst.parse_container(bytes(data))
        root = st.nodes[0]
        struct.pack_into(">I", data, root.offset + 8, st.master["root"])      # first child -> the root itself
        recs, info = self._timed(bytes(data))
        assert info["mode"] == "salvaged" and any("cycle" in e for e in info["errors"])
        assert {"index.html", "backup.sql", "admin"} <= names_of(recs)             # still recovered by carving

    def test_cycle_rightmost_child(self):
        data = bytearray(fx_build(sample_records(), leaf_records=5))
        st = dst.parse_container(bytes(data))
        struct.pack_into(">I", data, st.nodes[0].offset, st.master["root"])
        recs, info = self._timed(bytes(data))
        assert info["mode"] == "salvaged"

    @pytest.mark.parametrize("field,value", [("count", 0xFFFFFFFF), ("namelen", 0x7FFFFFFF), ("nblocks", 0x40000000), ("ntoc", 0xFFFFFFFF)])
    def test_absurd_counts(self, field, value):
        data = bytearray(fx_build(sample_records()))
        st = dst.parse_container(bytes(data))
        leaf = st.nodes[0]
        off = {"count": leaf.offset + 4, "namelen": leaf.offset + 8,
               "nblocks": st.root_addr + 4, "ntoc": st.root_addr + 4 + 8 + 1024}[field]
        struct.pack_into(">I", data, off, value)
        recs, info = self._timed(bytes(data))
        assert info["mode"] == "salvaged"

    def test_blob_length_past_end(self):
        data = bytearray(fx_build(sample_records()))
        st = dst.parse_container(bytes(data))
        r = next(r for r in st.records if r.type == b"blob")
        struct.pack_into(">I", data, r.end - len(r.raw) - 4, 0xFFFFFFF0)
        recs, info = self._timed(bytes(data))
        assert info["mode"] == "salvaged" and len(recs) >= len(st.records) - 1

    def test_carve_work_is_bounded(self):
        blob = b"\x00\x00\x00\x01Bud1" + b"Ilocblob" * 400_000
        t = time.time()
        list(dst.carve(blob, max_anchors=50_000))
        assert time.time() - t < 5.0


class TestSalvage:
    def test_truncated_download_uses_header_node_addresses(self):
        data = fx_build(sample_records())
        cut = data[:-2048]                      # the bookkeeping block is the last block
        with pytest.raises(dst.ParseError):
            dst.parse_container(cut)
        recs, info = dst.load_raw(cut)
        assert info["mode"] == "salvaged" and "node addresses in header" in info["how"]
        assert names_of(recs) == {r[0] for r in sample_records()}

    def test_half_a_file_still_yields_names(self):
        data = fx_build(sample_records(), leaf_records=5)
        recs, info = dst.load_raw(data[:len(data) // 2])
        assert info["mode"] == "salvaged" and len(names_of(recs)) >= 5

    def test_ftp_ascii_upload_is_undone(self):
        # U+0A0A puts two 0x0A bytes into the file, the byte ASCII mode rewrites
        data = fx_build(sample_records() + [("notes.txt", "cmmt", "ustr", "ਊ")])
        assert b"\n" in data
        damaged = data.replace(b"\n", b"\r\n")
        recs, info = dst.load_raw(damaged)
        assert info["how"] == ["CRLF translation undone"]
        assert sorted((r.name, r.code) for r in recs) == sorted((r.name, r.code) for r in dst.parse_container(data).records)

    def test_zeroed_node_header_is_carved(self):
        data = bytearray(fx_build(sample_records()))
        st = dst.parse_container(bytes(data))
        data[st.nodes[0].offset:st.nodes[0].offset + 8] = b"\x00" * 8    # leaf now claims zero records
        recs = list(dst.carve(bytes(data)))
        assert names_of(recs) == {r[0] for r in sample_records()}

    def test_carving_an_intact_file_invents_no_names(self):
        data = fx_build(sample_records(), leaf_records=5)
        assert names_of(dst.carve(data)) == names_of(dst.parse_container(data).records)

    def test_clean_file_is_not_salvaged(self):
        recs, info = dst.load_raw(fx_build(sample_records()))
        assert info == {"mode": "btree", "how": [], "errors": []}


# =============================================================================
# 3. Record values
# =============================================================================
# The three files in fixtures/ carry a Spotlight comment, a background-image
# bookmark and a classic alias. mac_alias decodes the last two exactly; without
# it a byte scan still recovers the username and the file name, so the two
# assertions that need the exact path or volume name are skipped.

HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.join(HERE, "fixtures")
HAS_MAC_ALIAS = importlib.util.find_spec("mac_alias") is not None


def parse_records(data):
    return dst.parse(data)[0]


def analyse_bytes(data, known_names=None):
    records, info = dst.parse(data)
    return dst.analyse(records, known_names, info)


def load_fixture(name, known=None):
    with open(os.path.join(FIX, name), "rb") as f:
        return analyse_bytes(f.read(), known_names=known)


# ---------------------------------------------------------------------------
# fx_cmmt.DS_Store — Spotlight comments (cmmt), comment-sourced fetch targets
# ---------------------------------------------------------------------------

class TestComments:
    def _disc(self):
        return load_fixture("fx_cmmt.DS_Store", known={"report-final.pdf", "notes.txt"})

    def test_recovers_db_dump_comment(self):
        texts = {c["text"] for c in self._disc().comments}
        assert any("db-prod.sql.gz" in t for t in texts)

    def test_recovers_internal_url_comment(self):
        texts = {c["text"] for c in self._disc().comments}
        assert any("admin.internal.example.com" in t for t in texts)

    def test_queues_comment_path_as_fetch_target(self):
        d = self._disc()
        assert any(t.get("basename") == "db-prod.sql.gz" for t in d.new_fetch_targets)


# ---------------------------------------------------------------------------
# fx_bkgd_bookmark.DS_Store — modern pBBk background Bookmark ("book" blob)
# ---------------------------------------------------------------------------

class TestBackgroundBookmark:
    def _disc(self):
        return load_fixture("fx_bkgd_bookmark.DS_Store", known={"index.html"})

    def test_found_a_background_path_record(self):
        assert self._disc().paths

    def test_recovers_username_from_bookmark(self):
        # recoverable with or without mac_alias (regex on an embedded /Users/<name>/)
        assert self._disc().paths[0]["username"] == "jdoe"

    def test_queues_backdrop_as_new_fetch_target(self):
        # basename is recovered even on the dependency-free fallback path
        d = self._disc()
        assert any(t["basename"] == "backdrop.png" for t in d.new_fetch_targets)

    @pytest.mark.skipif(not HAS_MAC_ALIAS, reason="exact POSIX path needs mac_alias")
    def test_decodes_exact_posix_path(self):
        p = self._disc().paths[0]
        assert p["path"] == "/Users/jdoe/Sites/secret-admin/assets/backdrop.png"

    @pytest.mark.skipif(not HAS_MAC_ALIAS, reason="volume name needs mac_alias")
    def test_recovers_volume_name(self):
        assert self._disc().paths[0]["volume"] == "Macintosh HD"


# ---------------------------------------------------------------------------
# fx_bkgd_alias.DS_Store — classic pict Alias, recovered via string-scan fallback
# ---------------------------------------------------------------------------

class TestClassicAlias:
    def test_recovers_alias_posix_path_via_fallback(self):
        d = load_fixture("fx_bkgd_alias.DS_Store", known={"gallery"})
        allp = [ap for p in d.paths for ap in (p.get("all_paths") or [])]
        assert any("wp-backup" in ap for ap in allp)


# ---------------------------------------------------------------------------
# Records built in memory: dates, put-back, directory evidence, era
# ---------------------------------------------------------------------------

def disc(records, known=None, **kw):
    return analyse_bytes(fx_build(records, **kw), known_names=known)


class TestDates:
    def test_blob_date_is_little_endian_seconds_since_2001(self):
        d = disc([fx_date_blob("assets", 1700000000)])
        assert d.dates["assets"] == "2023-11-14 22:13:20 UTC"

    def test_dutc_date_from_older_macos_is_decoded(self):
        # moDD/modD are typed 'dutc' in files written up to macOS 10.13 (1,020 of
        # the 2,589 dated files in the survey). They used to be dropped.
        d = disc([fx_date_dutc("assets", 1400000000)])
        assert d.dates["assets"] == "2014-05-13 16:53:20 UTC"

    def test_later_of_moDD_and_modD_wins(self):
        later = ("a", "modD", "blob", struct.pack("<d", 1700000500 - MAC_2001))
        d = disc([fx_date_blob("a", 1700000000), later])
        assert d.dates["a"] == "2023-11-14 22:21:40 UTC"


class TestPutBack:
    RECS = (fx_putback("report copy.pdf", "System/Volumes/Data/Users/alice/Sites/shop/private/", "report.pdf")
            + fx_putback("old.txt", "Users/bob/Desktop/", "old.txt") + [fx_iloc("index.html")])

    def test_original_location_and_username(self):
        pb = {p["name"]: p for p in disc(self.RECS).putbacks}
        assert pb["report copy.pdf"]["original_dir"] == "/Users/alice/Sites/shop/private/"
        assert pb["report copy.pdf"]["username"] == "alice"
        assert pb["old.txt"]["original_dir"] == "/Users/bob/Desktop/" and pb["old.txt"]["username"] == "bob"

    def test_former_name_becomes_a_same_directory_fetch_target(self):
        d = disc(self.RECS, known={"report copy.pdf", "old.txt", "index.html"})
        t = [t for t in d.new_fetch_targets if t["source"] == "ptbN"]
        assert [(x["path"], x["rel"]) for x in t] == [("report.pdf", "dir")]

    def test_unrenamed_item_adds_no_target(self):
        d = disc(fx_putback("old.txt", "Users/bob/Desktop/", "old.txt"), known={"old.txt"})
        assert not d.new_fetch_targets


class TestDirectoryEvidence:
    def test_window_listed_and_file_codes(self):
        recs = (fx_folder("admin") + fx_size("uploads", 4096)
                + [("docs", "dscl", "bool", True), fx_iloc("readme.txt"), ("Makefile", "info", "blob", b"\x00" * 48)])
        d = disc(recs)
        assert d.dir_evidence == {"admin": "window", "uploads": "listed", "docs": "listed"}
        assert d.browsed == ["admin"]                  # only window state predicts a child .DS_Store
        assert d.file_evidence == ["Makefile"]
        assert "readme.txt" not in d.dir_evidence      # Iloc says nothing either way

    def test_window_beats_listed(self):
        d = disc(fx_size("a", 1) + fx_folder("a"))
        assert d.dir_evidence["a"] == "window"

    def test_group_by_setting_is_not_a_comment(self):
        d = disc([("img", "GRP0", "ustr", "Name"), ("x.txt", "cmmt", "ustr", "call ops before deploying")])
        assert [c["text"] for c in d.comments] == ["call ops before deploying"]


class TestEra:
    def test_newest_marker_wins(self):
        recs = fx_folder("a") + fx_size("a", 10) + [fx_date_blob("a", 1700000000)]
        nb = disc(recs).era["not_before"]
        assert nb["macos"] == "10.14" and nb["year"] == 2018

    def test_firmlink_putback_means_catalina_or_later(self):
        nb = disc(fx_putback("x", "System/Volumes/Data/Users/u/x/", "x")).era["not_before"]
        assert nb["macos"] == "10.15"

    def test_legacy_only_file_has_no_lower_bound_but_lists_legacy_records(self):
        era = disc([("src", "fwi0", "blob", b"\x00" * 8 + b"icnv" + b"\x00" * 4), fx_date_dutc("src", 1300000000)]).era
        assert "not_before" not in era and era["legacy_records"] == ["dutc dates", "fwi0"]


class TestCommentTargets:
    def test_url_in_comment_is_kept_whole_and_its_path_is_not_split_off(self):
        d = disc([("n.txt", "cmmt", "ustr", "see https://admin.example.com/console and /srv/backup/db.sql.gz")])
        paths = [t["path"] for t in d.new_fetch_targets]
        assert "https://admin.example.com/console" in paths and "/srv/backup/db.sql.gz" in paths
        assert not any(p.startswith("//") for p in paths)


class TestDamagedInput:
    def test_truncated_file_is_salvaged_and_flagged(self):
        data = fx_build(fx_folder("admin") + [fx_iloc("index.html")])
        d = analyse_bytes(data[:-2048])
        assert d.parse_info["mode"] == "salvaged" and d.dir_evidence == {"admin": "window"}

    def test_not_a_ds_store(self):
        with pytest.raises(ValueError):
            analyse_bytes(b"<html>not found</html>")


class TestNames:
    def test_finder_display_slash_maps_to_on_disk_colon(self):
        recs = parse_records(fx_build([fx_iloc("16/13/15"), fx_iloc("a:b")] + fx_putback("x", "Users/u/", "old/name")))
        assert {r.filename for r in recs} == {"16:13:15", "a:b", "x"}
        d = dst.analyse(recs)
        assert d.putbacks[0]["original_name"] == "old:name"


class TestHostilePlist:
    def test_self_referential_plist_does_not_recurse_forever(self):
        loop = {"columns": []}
        loop["columns"].append(loop)            # what plistlib can hand back for a corrupted binary plist
        out = []
        dst.mine_plist("x", "lsvp", loop, out)
        assert out == []

    def test_deeply_nested_plist_is_cut_off(self):
        node = "/tmp/secret"
        for _ in range(5000):
            node = [node]
        out = []
        dst.mine_plist("x", "icvp", node, out)   # must return, with or without the string
        assert out == [] or out[0]["value"] == "/tmp/secret"


# =============================================================================
# 4. The scanner, with mocked HTTP
# =============================================================================

BUD1 = fx_build([fx_iloc("index.html")])


def _resp(status=200, body=b"", headers=None):
    """A stand-in for a streamed requests.Response."""
    r = Mock(status_code=status, headers=headers or {})
    r.iter_content = Mock(side_effect=lambda *a, **k: iter([body] if body else []))
    r.close = Mock()
    return r


# ---------------------------------------------------------------------------
# Output and path helpers: everything that touches attacker-controlled names
# ---------------------------------------------------------------------------

class TestColorHelper:
    def test_color_enabled(self):
        assert _c("\033[1;34m", "hello", True) == "\033[1;34mhello\033[0m"

    def test_color_disabled(self):
        assert _c("\033[1;34m", "hello", False) == "hello"


class TestClean:
    def test_escape_sequences_never_reach_the_terminal(self):
        out = _clean("\x1b[2J\x1b[1;31mPWNED\x1b[0m.txt")
        assert "\x1b" not in out and out.startswith("\\x1b[2J")

    def test_bidi_override_is_made_visible(self):
        assert _clean("invoice\u202efdp.exe") == "invoice\\u202efdp.exe"

    def test_ordinary_unicode_is_untouched(self):
        assert _clean("файл café 日本語.txt") == "файл café 日本語.txt"

    def test_icon_carriage_return(self):
        assert _clean("Icon\r") == "Icon\\x0d"


class TestUrlBuilding:
    @pytest.mark.parametrize("name,encoded", [
        ("report #1.pdf", "report%20%231.pdf"),         # '#' would start a fragment
        ("what?.txt", "what%3F.txt"),                   # '?' would start a query
        ("50%25off.txt", "50%2525off.txt"),             # a literal %25 in the name
        ("a:b.txt", "a%3Ab.txt"),                       # POSIX ':' (Finder shows it as '/')
        ("http://evil.example/x", "http%3A%2F%2Fevil.example%2Fx"),
        ("../../etc/passwd", "..%2F..%2Fetc%2Fpasswd"),
        ("café.txt", "caf%C3%A9.txt"),
    ])
    def test_a_name_is_exactly_one_segment(self, name, encoded):
        assert _seg(name) == encoded
        assert _join("http://t.example/dir", name) == "http://t.example/dir/" + encoded

    def test_join_several(self):
        assert _join("http://t.example/", "a b", "c") == "http://t.example/a%20b/c"

    def test_normalisation_variants(self):
        nfc, nfd = "caf\u00e9.txt", "cafe\u0301.txt"
        assert _name_variants(nfc) == [nfc, nfd] and _name_variants(nfd) == [nfd, nfc]
        assert _name_variants("plain.txt") == ["plain.txt"]


class TestLocalPaths:
    @pytest.mark.parametrize("name", ["C:\\Users\\Public\\evil.bat", "..\\..\\evil.bat", "a/b", "CON", "nul.txt",
                                      "trailing. ", "..", ".", "", 'q"<>|?*'])
    def test_component_is_harmless_on_windows_too(self, name):
        comp = _safe_component(name)
        assert comp and comp not in (".", "..")
        assert not set(comp) & set('<>:"/\\|?*')
        assert ntpath.join("root", comp) == "root\\" + comp          # no drive or absolute-path takeover
        assert comp.split(".")[0].upper() not in {"CON", "NUL", "PRN", "AUX"}

    def test_download_stays_inside_download_dir(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        s = Scanner("http://x.example", quiet=True)
        root = os.path.realpath(s.download_dir)
        for parts in [("..", "..", "etc", "passwd"), ("a", "../../b"), ("C:\\x",), ("ok", "file.txt")]:
            p = s._local_path(parts)
            assert p is not None and os.path.realpath(p).startswith(root + os.sep)

    def test_symlink_out_of_the_download_dir_is_refused(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        s = Scanner("http://x.example", quiet=True)
        os.makedirs(s.download_dir)
        os.symlink(str(tmp_path.parent), os.path.join(s.download_dir, "link"))
        assert s._local_path(("link", "x.txt")) is None

    def test_download_dir_has_no_colon(self):
        # "host:8443" is not a usable directory name on Windows
        assert Scanner("http://host.example:8443/path", quiet=True).download_dir == "dsstore-tree_host.example_8443"


# ---------------------------------------------------------------------------
# Entry / ScanResult
# ---------------------------------------------------------------------------

class TestEntry:
    def test_defaults(self):
        e = Entry(path="a", is_dir=False, url="http://x/a")
        assert e.downloaded is False and e.kind == "unknown" and e.status is None
        assert e.browsed is False and e.size is None and e.dir_evidence is None


class TestScanResult:
    def _result(self):
        r = ScanResult(base_url="http://x")
        r.entries = [
            Entry("d/", True, "http://x/d/", kind="dir"),
            Entry("d/f.txt", False, "http://x/d/f.txt", kind="file", status=200, http_size=12),
            Entry("d/blocked", False, "http://x/d/blocked", kind="blocked", status=403, browsed=True, dir_evidence="window"),
            Entry("d/gone", False, "http://x/d/gone", kind="absent", status=404),
            Entry("d/leaf", True, "http://x/d/leaf", kind="dir_nods", status=301, browsed=True, ds_status=404),
            Entry("d/walled", True, "http://x/d/walled", kind="dir_nods", status=301, browsed=True, ds_status=403),
            Entry("d/closed", False, "http://x/d/closed", kind="absent", status=404, browsed=True, ds_status=404),
            Entry("d/any", False, "http://x/d/any", kind="wildcard", status=302, browsed=True),
        ]
        r.putbacks = [{"dir": "/", "name": "a", "original_name": "b", "original_dir": "/Users/alice/x/",
                       "username": "alice", "renamed": True}]
        return r

    def test_properties(self):
        r = self._result()
        assert [e.path for e in r.dirs] == ["d/", "d/leaf", "d/walled"]
        assert [e.path for e in r.files] == ["d/f.txt"]
        assert {e.path for e in r.unreached} == {"d/blocked", "d/gone", "d/closed", "d/any"}

    def test_high_value_needs_more_than_a_404(self):
        # a 404 for the child's .DS_Store is the normal case; a refusal is a lead
        r = self._result()
        assert [e.path for e in r.high_value] == ["d/blocked", "d/walled", "d/any"]

    def test_directories_without_dsstore_are_listed_for_wordlists(self):
        d = self._result().to_dict()
        assert [(x["path"], x["url"]) for x in d["directories_without_dsstore"]] == [
            ("d/leaf/", "http://x/d/leaf/"), ("d/walled/", "http://x/d/walled/")]
        assert d["summary"]["directories_without_dsstore"] == 2
        assert [x["dsstore_status"] for x in d["high_value_targets"]] == [None, 403, None]

    def test_to_dict_structure(self):
        d = self._result().to_dict()
        for key in ("base_url", "directories", "files", "disclosed_but_unreached", "high_value_targets",
                    "putbacks", "coverage", "salvaged", "finder_era", "rejected_names", "summary"):
            assert key in d
        assert d["files"][0]["size"] == 12
        assert d["summary"]["usernames"] == ["alice"]
        assert d["disclosed_but_unreached"][0]["directory_by_records"] == "window"

    def test_empty_result(self):
        d = ScanResult(base_url="http://x").to_dict()
        assert d["directories"] == [] and d["files"] == []


# ---------------------------------------------------------------------------
# Scanner.__init__ and scope
# ---------------------------------------------------------------------------

class TestScannerInit:
    def test_defaults(self):
        s = Scanner("http://x.com/")
        assert s.url == "http://x.com"
        assert s.threads == 10 and s.timeout == 10 and s.max_depth == 0

    def test_default_user_agent_is_a_browser(self):
        s = Scanner("http://x.com", quiet=True)
        assert s.session.headers["User-Agent"] == DEFAULT_UA
        assert "requests" not in s.session.headers["User-Agent"].lower()

    def test_custom_user_agent_and_header_override(self):
        assert Scanner("http://x.com", quiet=True, user_agent="MyUA/1.0").session.headers["User-Agent"] == "MyUA/1.0"
        s = Scanner("http://x.com", quiet=True, headers={"User-Agent": "Override/9", "X-Custom": "val"})
        assert s.session.headers["User-Agent"] == "Override/9" and s.session.headers["X-Custom"] == "val"

    def test_proxy_set(self):
        s = Scanner("http://x.com", quiet=True, proxy="http://127.0.0.1:8080")
        assert s.session.proxies["http"] == "http://127.0.0.1:8080"

    def test_json_output_disables_color(self):
        assert Scanner("http://x.com", quiet=True, color=True, json_output=True).color is False


class TestScope:
    def test_only_the_target_origin(self):
        s = Scanner("https://shop.example:8443/app", quiet=True)
        assert s._in_scope("https://shop.example:8443/app/x")
        assert s._in_scope("http://shop.example:8443/x")            # scheme may change, host:port may not
        for url in ["https://shop.example/x", "https://evil.example/x", "http://169.254.169.254/latest/meta-data",
                    "file:///etc/passwd", "ftp://shop.example:8443/x", "https://shop.example.evil.test:8443/x"]:
            assert not s._in_scope(url), url

    def test_www_prefix_is_the_same_site(self):
        s = Scanner("http://example.com", quiet=True)
        assert s._in_scope("https://www.example.com/.DS_Store")
        assert Scanner("http://www.example.com", quiet=True)._in_scope("https://example.com/x")

    def test_scope_option_adds_hosts(self):
        s = Scanner("http://example.com", quiet=True, scope=["cdn.example.net"])
        assert s._in_scope("https://cdn.example.net/x") and not s._in_scope("https://other.example.net/x")

    def test_request_refuses_out_of_scope_and_counts_it(self):
        s = Scanner("http://example.com", quiet=True)
        s.session.get = Mock()
        with pytest.raises(OutOfScope):
            s._request("http://evil.example/x")
        s.session.get.assert_not_called()
        assert s.result.out_of_scope_blocked == 1


# ---------------------------------------------------------------------------
# Names
# ---------------------------------------------------------------------------

class TestIsValidName:
    @pytest.mark.parametrize("name", ["index.html", "css", ".env", "a b", "файл", "foo..bar", "\\x", "a:b", "http:"])
    def test_valid_names(self, name):
        assert Scanner._is_valid_name(name) is True

    @pytest.mark.parametrize("name", ["", ".", "..", "../x", "/etc/passwd", "a/b", "http://evil.example/x", "nul\x00byte", None])
    def test_invalid_names(self, name):
        # names with '/' never get here from a .DS_Store (they are mapped to ':' first); this is the backstop
        assert Scanner._is_valid_name(name) is False


class TestParseDsstore:
    def test_names_sizes_browsed(self):
        s = Scanner("http://x.com", quiet=True)
        data = fx_build([fx_iloc("index.html")] + fx_folder("engine") + fx_size("big", 12345) + [fx_date_dutc("model", 1400000000)])
        names, sizes, browsed, disc = s._parse_dsstore(data)
        assert names == {"index.html", "engine", "big", "model"}
        assert sizes == {"big": 12345}
        assert browsed == {"engine"}                    # big/model are directories, but were never opened
        assert disc.dir_evidence == {"engine": "window", "big": "listed", "model": "listed"}

    def test_slash_in_a_record_name_is_the_finder_spelling_of_a_colon(self):
        # as in the survey: the record says "Q3/Q4 report.pdf", the file on disk is "Q3:Q4 report.pdf"
        s = Scanner("http://x.com", quiet=True)
        names, _, _, _ = s._parse_dsstore(fx_build([fx_iloc("Q3/Q4 report.pdf")]))
        assert names == {"Q3:Q4 report.pdf"}

    def test_forged_names_cannot_become_paths_or_urls(self):
        s = Scanner("http://x.com", quiet=True)
        data = fx_build([fx_iloc("ok.txt"), fx_iloc("http://evil.example/x"), fx_iloc("../../etc/passwd"), fx_iloc("..")])
        names, _, _, disc = s._parse_dsstore(data)
        assert names == {"ok.txt", "http:::evil.example:x", "..:..:etc:passwd"}      # each is one harmless segment
        assert all(_join("http://x.com", n).startswith("http://x.com/") and _join("http://x.com", n).count("/") == 3 for n in names)
        assert disc.rejected_names == [".."]

    def test_not_a_ds_store(self):
        s = Scanner("http://x.com", quiet=True)
        names, sizes, browsed, disc = s._parse_dsstore(b"bad")
        assert names == set() and sizes == {} and browsed == set() and disc is None

    def test_damaged_file_is_salvaged(self):
        s = Scanner("http://x.com", quiet=True)
        names, _, _, disc = s._parse_dsstore(fx_build([fx_iloc("a.txt"), fx_iloc("b.txt")])[:-2048])
        assert names == {"a.txt", "b.txt"} and disc.parse_info["mode"] == "salvaged"


# ---------------------------------------------------------------------------
# _fetch_dsstore
# ---------------------------------------------------------------------------

class TestFetchDsstore:
    def _scanner(self, *responses, **kw):
        s = Scanner("http://x.com", quiet=True, **kw)
        s.session.get = Mock(side_effect=list(responses))
        return s

    def test_returns_content_on_bud1_200(self):
        assert self._scanner(_resp(200, BUD1))._fetch_dsstore("http://x.com") == BUD1

    def test_rejects_non_bud1_200(self):
        # a WAF/soft-404 HTML page returned as 200 must NOT be treated as a hit
        assert self._scanner(_resp(200, b"<html>blocked</html>"))._fetch_dsstore("http://x.com") is None

    def test_returns_none_on_404(self):
        assert self._scanner(_resp(404, BUD1))._fetch_dsstore("http://x.com") is None

    def test_returns_none_on_exception(self):
        s = Scanner("http://x.com", quiet=True)
        s.session.get = Mock(side_effect=Exception("boom"))
        assert s._fetch_dsstore("http://x.com") is None

    def test_never_auto_follows_redirects(self):
        s = self._scanner(_resp(200, BUD1))
        s._fetch_dsstore("http://x.com")
        assert s.session.get.call_args.kwargs["allow_redirects"] is False

    def test_same_site_redirect_is_followed_by_hand(self):
        s = self._scanner(_resp(301, headers={"Location": "https://www.x.com/.DS_Store"}), _resp(200, BUD1))
        assert s._fetch_dsstore("http://x.com") == BUD1
        assert s.session.get.call_args_list[1].args[0] == "https://www.x.com/.DS_Store"

    def test_redirect_to_another_host_is_not_followed(self):
        s = self._scanner(_resp(302, headers={"Location": "http://169.254.169.254/latest/meta-data/"}), _resp(200, BUD1))
        assert s._fetch_dsstore("http://x.com") is None
        assert s.session.get.call_count == 1 and s.result.out_of_scope_blocked == 1

    def test_oversized_body_is_abandoned(self):
        big = _resp(200, BUD1 + b"\x00" * 4096)
        assert self._scanner(big, max_ds_size=1024)._fetch_dsstore("http://x.com") is None
        declared = _resp(200, BUD1, headers={"Content-Length": str(10 ** 12)})
        s = self._scanner(declared, max_ds_size=1024)
        assert s._fetch_dsstore("http://x.com") is None
        declared.iter_content.assert_not_called()           # refused on the header alone


# ---------------------------------------------------------------------------
# _probe
# ---------------------------------------------------------------------------

class TestProbe:
    def _scanner_with_response(self, status, location="", headers=None):
        s = Scanner("http://x.com", quiet=True)
        h = dict(headers or {})
        if location:
            h["Location"] = location
        s.session.get = Mock(return_value=_resp(status, headers=h))
        return s

    def test_trailing_slash_redirect_is_dir(self):
        assert self._scanner_with_response(301, "http://x.com/dir/")._probe("http://x.com/dir")[:2] == ("dir", 301)

    def test_308_trailing_slash_is_dir(self):
        assert self._scanner_with_response(308, "http://x.com/dir/")._probe("http://x.com/dir")[:2] == ("dir", 308)

    def test_other_redirect_is_unknown(self):
        assert self._scanner_with_response(302, "http://x.com/home")._probe("http://x.com/dir")[:2] == ("unknown", 302)

    @pytest.mark.parametrize("loc", ["http://x.com/oops/403", "http://x.com/login", "http://x.com/signin", "http://x.com/error"])
    def test_error_route_redirect_is_blocked(self, loc):
        assert self._scanner_with_response(302, loc)._probe("http://x.com/dir")[:2] == ("blocked", 302)

    def test_size_from_content_range(self):
        s = self._scanner_with_response(206, headers={"Content-Range": "bytes 0-0/4321", "Content-Length": "1"})
        assert s._probe("http://x.com/a.txt") == ("file", 206, 4321)

    def test_size_from_content_length_when_range_is_ignored(self):
        s = self._scanner_with_response(200, headers={"Content-Length": "77"})
        assert s._probe("http://x.com/a.txt") == ("file", 200, 77)

    @pytest.mark.parametrize("code", [401, 403, 405, 429, 451])
    def test_gated_codes_are_blocked_not_dropped(self, code):
        assert self._scanner_with_response(code)._probe("http://x.com/x")[:2] == ("blocked", code)

    def test_404_is_absent(self):
        assert self._scanner_with_response(404)._probe("http://x.com/missing")[:2] == ("absent", 404)

    def test_exception_is_unknown(self):
        s = Scanner("http://x.com", quiet=True)
        s.session.get = Mock(side_effect=Exception("x"))
        assert s._probe("http://x.com/x") == ("unknown", None, None)

    def test_out_of_scope_url_is_never_requested(self):
        s = Scanner("http://x.com", quiet=True)
        s.session.get = Mock()
        assert s._probe("http://evil.example/x") == ("unknown", None, None)
        s.session.get.assert_not_called()

    def test_catch_all_page_is_absent_and_a_real_file_is_still_a_file(self):
        # SPA fallback: every path returns index.html; only the body can tell
        s = self._scanner_with_response(200, headers={"Content-Length": "5120"})
        base = {"sigs": set(), "pages": [{"body": b"x", "token": b"t", "shapes": None, "sizes": (1, 1)}]}
        s._same_page = Mock(return_value=True)
        assert s._probe("http://x.com/ghost.txt", baseline=base)[0] == "absent"
        s._same_page = Mock(return_value=False)
        assert s._probe("http://x.com/real.bin", baseline=base) == ("file", 200, 5120)

    def test_answer_of_another_length_than_a_fixed_fallback_page_needs_no_body(self):
        s = self._scanner_with_response(200, headers={"Content-Length": "77"})
        s._same_page = Mock()
        page = {"body": b"<html>shell</html>", "token": b"0123456789abcdef", "shapes": None, "sizes": (18, 18), "total": 18}
        assert s._probe("http://x.com/real.js", baseline={"sigs": set(), "pages": [page]}) == ("file", 200, 77)
        s._same_page.assert_not_called()

    @pytest.mark.parametrize("page,size,expected", [
        # fixed page, length known: only the same length can be the page
        ({"body": b"<html>shell</html>", "shapes": None, "total": 18}, 18, True),
        ({"body": b"<html>shell</html>", "shapes": None, "total": 18}, 19, False),
        # the page echoes the name twice: "/0123456789abcdef" -> "/ab.txt" is 2 x 10 bytes shorter
        ({"body": b"<p>0123456789abcdef</p><i>0123456789abcdef</i>", "shapes": None, "total": 46}, 26, True),
        ({"body": b"<p>0123456789abcdef</p><i>0123456789abcdef</i>", "shapes": None, "total": 46}, 46, False),
        # nothing can be ruled out for a changing page, an unknown length or a page longer than what was read
        ({"body": b"x", "shapes": {(0, 1)}, "total": 1}, 500, True),
        ({"body": b"x", "shapes": None, "total": None}, 500, True),
        ({"body": b"A" * 65536, "shapes": None, "total": 70000}, 500, True),
    ])
    def test_could_be(self, page, size, expected):
        s = Scanner("http://x.com", quiet=True)
        page = dict(page, token=b"0123456789abcdef", sizes=(0, 0))
        assert s._could_be(page, "http://x.com/ab.txt", size) is expected
        assert s._could_be(page, "http://x.com/ab.txt", None) is True

    def test_no_fallback_page_means_no_second_request(self):
        s = self._scanner_with_response(200, headers={"Content-Length": "9"})
        s._same_page = Mock()
        assert s._probe("http://x.com/a.txt", baseline={"sigs": set(), "pages": []})[0] == "file"
        s._same_page.assert_not_called()

    def test_redirect_given_to_any_name_is_wildcard(self):
        s = self._scanner_with_response(302, "/login?next=/admin")
        assert s._probe("http://x.com/admin", baseline={"sigs": {(302, "/login?next=/{}")}, "pages": []})[0] == "wildcard"

    def test_refusal_given_to_any_name_is_wildcard_not_blocked(self):
        s = self._scanner_with_response(403)
        assert s._probe("http://x.com/.env", baseline={"sigs": {(403, None)}, "pages": []})[0] == "wildcard"
        assert s._probe("http://x.com/.env", baseline={"sigs": set(), "pages": []})[0] == "blocked"

    def test_calibration_is_not_asked_for_on_a_404(self):
        s = self._scanner_with_response(404)
        lazy = Mock()
        assert s._probe("http://x.com/missing", baseline=lazy)[0] == "absent"
        lazy.assert_not_called()

    def test_calibration_is_asked_for_on_any_other_answer(self):
        s = self._scanner_with_response(403)
        lazy = Mock(return_value={"sigs": {(403, None)}, "pages": []})
        assert s._probe("http://x.com/x", baseline=lazy)[0] == "wildcard"
        lazy.assert_called_once()


# ---------------------------------------------------------------------------
# soft-404 calibration
# ---------------------------------------------------------------------------

class TestShape:
    @pytest.mark.parametrize("name,shape", [
        ("admin", ("", "")), ("report.PDF", ("", ".pdf")), (".env", (".", "")), (".env.bak", (".", ".bak")),
        ("backup.tar.gz", ("", ".gz")), ("v1.2 final", ("", "")), ("a.b-c", ("", "")), ("x.", ("", "")),
        ("caf\u00e9.txt", ("", ".txt")), ("f.\u00e9", ("", "")), ("f.averylongext", ("", "")),
    ])
    def test_shape(self, name, shape):
        assert _shape(name) == shape


class TestBaseline:
    def _scanner(self, answers):
        """answers: list of (status, headers, body) served in order."""
        s = Scanner("http://x.com", quiet=True)
        queue = list(answers)

        def get(url, **kw):
            status, headers, body = queue.pop(0)
            r = _resp(status, body, headers=headers)
            r.iter_content = lambda *a, **k: iter([body])
            return r
        s.session.get = Mock(side_effect=get)
        return s

    def test_plain_404_costs_one_request_and_records_nothing(self):
        s = self._scanner([(404, {}, b"")])
        assert s._baseline("http://x.com/d", "a.txt") == {"sigs": set(), "pages": []}
        assert s.session.get.call_count == 1

    def test_the_impossible_name_has_the_shape_of_the_real_one(self):
        s = self._scanner([(404, {}, b""), (404, {}, b"")])
        s._baseline("http://x.com/d", ".env.bak")
        s._baseline("http://x.com/d", "Index.PHP")
        asked = [c.args[0].rsplit("/", 1)[1] for c in s.session.get.call_args_list]
        assert asked[0].startswith(".") and asked[0].endswith(".bak")
        assert not asked[1].startswith(".") and asked[1].endswith(".php")

    def test_one_calibration_per_directory_and_shape(self):
        s = self._scanner([(404, {}, b""), (404, {}, b""), (404, {}, b"")])
        for name in ("a.txt", "b.txt", "c.TXT"):
            s._baseline("http://x.com/d", name)
        s._baseline("http://x.com/d/", "d.txt")
        assert s.session.get.call_count == 1
        s._baseline("http://x.com/d", "e.json")
        s._baseline("http://x.com/other", "a.txt")
        assert s.session.get.call_count == 3

    def test_redirect_and_refusal_are_recorded(self):
        s = self._scanner([(302, {"Location": "/login?next=/TOKEN"}, b"")])
        s.session.get.side_effect = lambda url, **kw: _resp(302, headers={"Location": "/login?next=/" + url.rsplit("/", 1)[1]})
        assert s._baseline("http://x.com", "admin")["sigs"] == {(302, "/login?next=/{}")}
        s2 = self._scanner([(403, {}, b"")])
        assert s2._baseline("http://x.com", ".git")["sigs"] == {(403, None)}

    def test_static_fallback_page_is_kept_for_exact_comparison(self):
        page = b"<html>app shell</html>"
        s = self._scanner([(200, {"Content-Length": str(len(page))}, page)] * 3)
        base = s._baseline("http://x.com", "ghost")
        assert s.session.get.call_count == 3                 # ranged probe + two bodies
        assert len(base["pages"]) == 1 and base["pages"][0]["shapes"] is None and base["pages"][0]["body"] == page
        assert base["pages"][0]["total"] == len(page)

    def test_second_shape_with_the_same_fixed_page_costs_one_body_less(self):
        page = b"<html>app shell</html>"
        s = self._scanner([(200, {"Content-Length": str(len(page))}, page)] * 5)
        s._baseline("http://x.com", "ghost.js")              # ranged probe + two bodies
        s._baseline("http://x.com", "ghost.css")             # ranged probe + one body
        assert s.session.get.call_count == 5
        assert s._baseline("http://x.com", "ghost.css")["pages"][0]["shapes"] is None

    def test_fixed_page_that_echoes_the_name_is_recognised_for_another_shape(self):
        s = Scanner("http://x.com", quiet=True)

        def get(url, **kw):
            body = ("<p>/%s not found</p>" % url.rsplit("/", 1)[1]).encode()
            r = _resp(200, body, headers={"Content-Length": str(len(body))})
            r.iter_content = lambda *a, **k: iter([body])
            return r
        s.session.get = Mock(side_effect=get)
        s._baseline("http://x.com", "a.js")
        s._baseline("http://x.com", "b.css")
        assert s.session.get.call_count == 3 + 2

    def test_changing_fallback_page_is_compared_by_shape(self):
        s = self._scanner([(200, {}, b"x"), (200, {}, b"<p>nonce 111</p>\n"), (200, {}, b"<p>nonce 222</p>\n")])
        base = s._baseline("http://x.com", "ghost")
        assert base["pages"][0]["shapes"] == {(1, 2)} and base["pages"][0]["sizes"] == (17, 17)

    def test_no_answer_means_no_calibration(self):
        s = Scanner("http://x.com", quiet=True)
        s.session.get = Mock(side_effect=Exception("down"))
        assert s._baseline("http://x.com", "a") == {"sigs": set(), "pages": []}


class TestSamePage:
    def _scanner(self, body):
        s = Scanner("http://x.com", quiet=True)
        s._body = Mock(return_value=body)
        return s

    def _page(self, template, token=b"0123456789abcdef", shapes=None, sizes=(0, 0)):
        return {"body": template.replace(b"{}", token), "token": token, "shapes": shapes, "sizes": sizes}

    def test_identical_page(self):
        page = self._page(b"<html>shell</html>")
        assert self._scanner(b"<html>shell</html>")._same_page("http://x.com/ghost", [page])
        assert not self._scanner(b"real content")._same_page("http://x.com/real", [page])

    def test_page_that_echoes_the_path(self):
        page = self._page(b"<h1>Not found</h1><p>/{} does not exist</p>")
        assert self._scanner(b"<h1>Not found</h1><p>/old.zip does not exist</p>")._same_page("http://x.com/old.zip", [page])

    def test_echo_of_a_one_letter_name(self):
        # blanking "a" out of the answer would also eat the template's own letters
        page = self._page(b"<a href='/'>home</a> <p>{} was not found</p>")
        assert self._scanner(b"<a href='/'>home</a> <p>a was not found</p>")._same_page("http://x.com/a", [page])

    def test_echo_in_decoded_and_html_escaped_form(self):
        page = self._page(b"<p>{} missing</p>")
        s = self._scanner("<p>R&amp;D report.pdf missing</p>".encode())
        assert s._same_page("http://x.com/R%26D%20report.pdf", [page])
        s = self._scanner(b"<p>R%26D%20report.pdf missing</p>")
        assert s._same_page("http://x.com/R%26D%20report.pdf", [page])

    def test_changing_page_matches_by_lines_and_words(self):
        page = self._page(b"", shapes={(2, 5)}, sizes=(36, 37))
        assert self._scanner(b"<p>nonce 999 not found</p>\n<i>x</i>\n")._same_page("http://x.com/ghost", [page])
        assert not self._scanner(b"just a real file\n")._same_page("http://x.com/real", [page])

    def test_changing_page_needs_a_similar_length_too(self):
        # same number of lines and words as the fallback page, but ten times as long: a real file
        page = self._page(b"", shapes={(1, 3)}, sizes=(30, 31))
        assert not self._scanner(b"alpha " + b"b" * 400 + b" gamma\n")._same_page("http://x.com/real", [page])

    def test_changing_page_that_echoes_a_name_with_spaces(self):
        page = self._page(b"", shapes={(1, 4)}, sizes=(30, 30))
        s = self._scanner(b"<p>my old notes.txt not found 42</p>\n")
        assert s._same_page("http://x.com/my%20old%20notes.txt", [page])

    def test_long_pages_are_compared_on_their_first_half(self):
        s = Scanner("http://x.com", quiet=True)
        template = b"<p>/{} not found</p>" + b"A" * 70000
        token = b"0123456789abcdef"
        page = {"body": template.replace(b"{}", token)[:s.BODY_CAP], "token": token, "shapes": None, "sizes": (0, 0)}
        s._body = Mock(return_value=template.replace(b"{}", b"x.txt")[:s.BODY_CAP])
        assert s._same_page("http://x.com/x.txt", [page])

    def test_no_body_is_not_a_match(self):
        s = Scanner("http://x.com", quiet=True)
        s._body = Mock(return_value=None)
        assert not s._same_page("http://x.com/x", [self._page(b"p")])


# ---------------------------------------------------------------------------
# _classify_entries: nothing is dropped, and requests follow the evidence
# ---------------------------------------------------------------------------

class TestClassifyEntries:
    def _scanner(self):
        s = Scanner("http://x.com", quiet=True, threads=1)
        s._baseline = Mock(return_value={})
        return s

    def test_dir_with_dsstore(self):
        s = self._scanner()
        s._fetch_dsstore = Mock(side_effect=lambda u: BUD1 if u.endswith("/css") else None)
        s._probe = Mock(return_value=("absent", 404, None))
        dirs_with_ds, other = s._classify_entries("http://x.com", {"css"}, set())
        assert [n for n, _, _ in dirs_with_ds] == ["css"] and other == []

    def test_file_and_blocked_both_kept(self):
        s = self._scanner()
        s._fetch_dsstore = Mock(return_value=None)
        s._probe = Mock(side_effect=lambda u, b=None: ("file", 200, 5) if u.endswith("a.txt") else ("blocked", 403, None))
        dirs_with_ds, other = s._classify_entries("http://x.com", {"a.txt", "secret"}, set())
        assert dirs_with_ds == []
        assert {n: k for n, k, _, _, _ in other} == {"a.txt": "file", "secret": "blocked"}

    def test_a_confirmed_file_costs_one_request(self):
        s = self._scanner()
        s._fetch_dsstore = Mock(return_value=None)
        s._probe = Mock(return_value=("file", 200, 5))
        s._classify_entries("http://x.com", {"a.txt"}, set())
        s._fetch_dsstore.assert_not_called()

    def test_directory_evidence_asks_for_the_dsstore_first(self):
        s = self._scanner()
        s._fetch_dsstore = Mock(return_value=BUD1)
        s._probe = Mock()
        dirs_with_ds, _ = s._classify_entries("http://x.com", {"admin"}, set(), {"admin": "listed"})
        assert [n for n, _, _ in dirs_with_ds] == ["admin"]
        s._probe.assert_not_called()

    def test_absent_name_still_gets_a_dsstore_request(self):
        # object stores answer 404 for "dir" while "dir/.DS_Store" exists
        s = self._scanner()
        s._fetch_dsstore = Mock(return_value=BUD1)
        s._probe = Mock(return_value=("absent", 404, None))
        dirs_with_ds, _ = s._classify_entries("http://x.com", {"static"}, set())
        assert [n for n, _, _ in dirs_with_ds] == ["static"]

    def test_other_normalisation_form_is_tried_on_404(self):
        s = self._scanner()
        s._fetch_dsstore = Mock(return_value=None)
        nfd_url = _join("http://x.com", "cafe\u0301.txt")
        s._probe = Mock(side_effect=lambda u, b=None: ("file", 200, 3) if u == nfd_url else ("absent", 404, None))
        _, other = s._classify_entries("http://x.com", {"caf\u00e9.txt"}, set())
        assert other[0][1] == "file" and other[0][4] == nfd_url


# ---------------------------------------------------------------------------
# _download_file
# ---------------------------------------------------------------------------

class TestDownloadFile:
    def test_saves_on_200(self, tmp_path):
        s = Scanner("http://x.com", quiet=True)
        s.session.get = Mock(return_value=_resp(200, b"abc"))
        dest = str(tmp_path / "sub" / "f.txt")
        assert s._download_file("http://x.com/f.txt", dest) is True
        assert open(dest, "rb").read() == b"abc"

    def test_no_save_on_404(self, tmp_path):
        s = Scanner("http://x.com", quiet=True)
        s.session.get = Mock(return_value=_resp(404))
        dest = str(tmp_path / "f.txt")
        assert s._download_file("http://x.com/f.txt", dest) is False and not os.path.exists(dest)

    def test_refused_path_is_not_written(self):
        s = Scanner("http://x.com", quiet=True)
        s.session.get = Mock()
        assert s._download_file("http://x.com/f.txt", None) is False
        s.session.get.assert_not_called()


# ---------------------------------------------------------------------------
# main()
# ---------------------------------------------------------------------------

class TestMain:
    def test_main_invokes_scanner(self):
        with patch("sys.argv", ["dsstore-tree", "-u", "http://x.com", "-q"]):
            with patch("dsstore_tree.Scanner") as MockScanner:
                MockScanner.return_value.scan.return_value = ScanResult(base_url="http://x.com")
                main()
                MockScanner.assert_called_once()
                assert MockScanner.call_args.args[0] == "http://x.com"

    def test_main_passes_user_agent(self):
        with patch("sys.argv", ["dsstore-tree", "-u", "http://x.com", "-q", "-A", "UA/2"]):
            with patch("dsstore_tree.Scanner") as MockScanner:
                MockScanner.return_value.scan.return_value = ScanResult(base_url="http://x.com")
                main()
                assert MockScanner.call_args.kwargs["user_agent"] == "UA/2"

    def test_url_and_file_are_mutually_exclusive(self):
        for argv in (["dsstore-tree"], ["dsstore-tree", "-u", "http://x.com", "-f", "x"]):
            with patch("sys.argv", argv), pytest.raises(SystemExit):
                main()

    def test_offline_mode(self, tmp_path, capsys):
        p = tmp_path / "sample.DS_Store"
        p.write_bytes(fx_build(fx_folder("admin") + [fx_iloc("index.html")]
                               + fx_putback("b.txt", "Users/alice/Sites/", "a.txt")))
        with patch("sys.argv", ["dsstore-tree", "-f", str(p), "-j"]):
            main()
        import json
        rep = json.loads(capsys.readouterr().out)
        assert {n["name"]: n["type"] for n in rep["names"]} == {"admin": "directory", "b.txt": "unknown", "index.html": "unknown"}
        assert rep["putbacks"][0]["username"] == "alice" and rep["extra_names"] == ["a.txt"]


# =============================================================================
# 5. End to end: the scanner against HTTP servers on 127.0.0.1
# =============================================================================
# Each test builds a small web root whose .DS_Store files come from the builder,
# serves it from a thread, and checks what the scanner finds and, just as
# important, what it does not request.

class _Server:
    """A static file server that logs every request path. `routes` maps a path
    to (status, headers, body) to override; `fallback` is served with 200 for
    any path that does not exist (SPA-style catch-all); `hook(path, exists)`
    may return (status, headers, body) to answer any request itself."""

    def __init__(self, root, routes=None, fallback=None, hook=None):
        self.log = []
        outer = self

        class Handler(http.server.SimpleHTTPRequestHandler):
            def __init__(self, *a, **k):
                super().__init__(*a, directory=str(root), **k)

            def log_message(self, *a):
                pass

            def do_GET(self):
                outer.log.append((self.path, dict(self.headers)))
                route = (routes or {}).get(self.path)
                if route is None and hook is not None:
                    route = hook(self.path, os.path.exists(self.translate_path(self.path)))
                if route:
                    status, headers, body = route
                    self.send_response(status)
                    for k, v in headers.items():
                        self.send_header(k, v)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if fallback is not None and not os.path.exists(self.translate_path(self.path)):
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(fallback)))
                    self.end_headers()
                    self.wfile.write(fallback)
                    return
                super().do_GET()

        class Quiet(http.server.ThreadingHTTPServer):
            def handle_error(self, request, client_address):
                pass                    # the scanner hangs up early on purpose (ranged probes)

        self.httpd = Quiet(("127.0.0.1", 0), Handler)
        self.url = "http://127.0.0.1:%d" % self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    @property
    def paths(self):
        return [p for p, _ in self.log]

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture
def serve():
    servers = []

    def start(root, **kw):
        s = _Server(root, **kw)
        servers.append(s)
        return s
    yield start
    for s in servers:
        s.close()


def put(root, rel, data=b"x"):
    path = os.path.join(str(root), *rel.split("/"))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data if isinstance(data, bytes) else data.encode())


def scan(url, **kw):
    kw.setdefault("quiet", True)
    kw.setdefault("threads", 4)
    s = Scanner(url, **kw)
    return s, s.scan()


def files(result):
    return {e.path for e in result.files}


# ---------------------------------------------------------------------------

AWKWARD = ["report #1.pdf", "what?.txt", "50%25off.txt", "a b.txt", "100%.txt", "a&b=c.txt", "semi;colon.txt", "plus+sign.txt"]


def test_recursion_and_awkward_names(tmp_path, serve):
    for n in ["index.html"] + AWKWARD:
        put(tmp_path, n)
    put(tmp_path, "admin/config.php")
    put(tmp_path, "admin/deep/secret.key")
    put(tmp_path, "assets/logo.png")
    put(tmp_path, "admin/deep/.DS_Store", fx_build([fx_iloc("secret.key")]))
    put(tmp_path, "admin/.DS_Store", fx_build([fx_iloc("config.php")] + fx_size("deep", 99)))
    put(tmp_path, "assets/.DS_Store", fx_build([fx_iloc("logo.png")]))
    put(tmp_path, ".DS_Store", fx_build([fx_iloc(n) for n in ["index.html", "ghost.txt", "assets"] + AWKWARD] + fx_folder("admin")))
    srv = serve(tmp_path)

    s, res = scan(srv.url)
    assert files(res) == set(["index.html", "admin/config.php", "admin/deep/secret.key", "assets/logo.png"] + AWKWARD)
    assert {e.path for e in res.dirs} == {"/", "admin/", "admin/deep/", "assets/"}
    assert [(e.path, e.kind) for e in res.unreached] == [("ghost.txt", "absent")]
    assert res.out_of_scope_blocked == 0


def test_request_budget(tmp_path, serve):
    """One request per file that exists; a .DS_Store request only where it can pay off."""
    names = ["f%02d.txt" % i for i in range(20)]
    for n in names:
        put(tmp_path, n)
    put(tmp_path, ".DS_Store", fx_build([fx_iloc(n) for n in names]))
    srv = serve(tmp_path)
    s, res = scan(srv.url)
    assert len(res.files) == 20
    # root .DS_Store + one per file + one calibration request for the ".txt" shape
    assert s.requests_sent == len(srv.log) == 1 + 20 + 1
    assert not [p for p in srv.paths if p.endswith("/.DS_Store") and p != "/.DS_Store"]


def test_output_file_is_written(tmp_path, serve, monkeypatch, capsys):
    """Regression: -o used to crash with AttributeError and leave an empty file."""
    put(tmp_path, "index.html")
    put(tmp_path, ".DS_Store", fx_build([fx_iloc("index.html")]))
    srv = serve(tmp_path)
    out = tmp_path / "report.json"
    monkeypatch.chdir(tmp_path)
    with patch("sys.argv", ["dsstore-tree", "-u", srv.url, "-q", "-o", str(out)]):
        main()
    assert [f["path"] for f in json.loads(out.read_text())["files"]] == ["index.html"]
    with patch("sys.argv", ["dsstore-tree", "-u", srv.url, "-j"]):
        main()
    assert json.loads(capsys.readouterr().out)["summary"]["files"] == 1


def test_former_name_from_put_back_record_is_found(tmp_path, serve):
    put(tmp_path, "index.html")
    put(tmp_path, "db-export.sql", b"-- dump")       # on the server, but no record carries this name
    recs = [fx_iloc("index.html")] + fx_putback("db-export 2.sql", "System/Volumes/Data/Users/alice/Sites/shop/", "db-export.sql")
    put(tmp_path, ".DS_Store", fx_build(recs))
    srv = serve(tmp_path)
    s, res = scan(srv.url)
    cand = [e for e in res.entries if e.candidate]
    assert [(e.path, e.kind, e.source_code) for e in cand] == [("db-export.sql", "file", "ptbN")]
    assert res.putbacks[0]["original_dir"] == "/Users/alice/Sites/shop/" and res.putbacks[0]["username"] == "alice"
    assert res.to_dict()["summary"]["usernames"] == ["alice"]


def test_hostile_names_never_leave_the_target(tmp_path, serve, capsys):
    canary_root = tmp_path / "canary"
    put(canary_root, "x", b"canary")
    canary = serve(canary_root)
    web = tmp_path / "web"
    put(web, "ok.txt")
    evil = [canary.url + "/x", "//127.0.0.1:%s/x" % canary.url.rsplit(":", 1)[1], "../../../etc/passwd",
            "\x1b[2J\x1b[1;31mPWNED\x1b[0m.txt", "C:\\Users\\Public\\evil.bat"]
    put(web, ".DS_Store", fx_build([fx_iloc(n) for n in ["ok.txt"] + evil]))
    srv = serve(web)

    s = Scanner(srv.url, threads=4, color=False, headers={"Cookie": "session=secret", "Authorization": "Bearer t0ken"})
    res = s.scan()
    printed = capsys.readouterr().out

    assert canary.log == []                                  # no request, so no cookie or token either
    assert files(res) == {"ok.txt"}
    assert all(p.startswith("/") and "://" not in p and p.count("/") == 1 for p in srv.paths if not p.endswith("/.DS_Store"))
    assert all(p.count("/") == 2 for p in srv.paths if p.endswith("/.DS_Store") and p != "/.DS_Store")
    assert "\x1b" not in printed and "\\x1b[2J" in printed   # shown, not executed
    # the backslash name is a legal macOS filename: requested as one encoded segment, reported absent
    assert "/C%3A%5CUsers%5CPublic%5Cevil.bat" in srv.paths


def test_dsstore_redirect_to_another_host_is_not_followed(tmp_path, serve):
    canary = serve(tmp_path / "nowhere")
    web = tmp_path / "web"
    put(web, "index.html")
    os.makedirs(web / "admin")
    put(web, ".DS_Store", fx_build([fx_iloc("index.html")] + fx_folder("admin")))
    srv = serve(web, routes={"/admin/.DS_Store": (302, {"Location": canary.url + "/latest/meta-data/"}, b"")})
    s, res = scan(srv.url, headers={"Cookie": "session=secret"})
    assert canary.log == []
    assert res.out_of_scope_blocked >= 1
    assert [e.path for e in res.high_value] == ["admin"]      # still reported, as a lead


def test_catch_all_server_does_not_turn_every_name_into_a_file(tmp_path, serve):
    index = b"<html><body>single page app</body></html>" * 20
    put(tmp_path, "index.html", index)
    put(tmp_path, "real.js", b"console.log(1)")
    put(tmp_path, "same-length.bin", bytes(len(index)))      # as long as the fallback page, different content
    os.makedirs(tmp_path / "static")
    put(tmp_path, "static/app.css", b"body{}")
    put(tmp_path, "static/.DS_Store", fx_build([fx_iloc("app.css"), fx_iloc("removed.css")]))
    put(tmp_path, ".DS_Store", fx_build([fx_iloc(n) for n in ["index.html", "real.js", "same-length.bin", "old-backup.zip", ".env", "static"]]))
    srv = serve(tmp_path, fallback=index)
    s, res = scan(srv.url)
    assert files(res) == {"real.js", "same-length.bin", "static/app.css"}
    absent = {e.path for e in res.unreached if e.kind == "absent"}
    assert absent >= {"old-backup.zip", ".env", "static/removed.css"}
    # known limit: the fallback page itself cannot be told apart from the fallback
    assert "index.html" in absent


def test_truncated_dsstore_is_salvaged(tmp_path, serve):
    names = ["index.html", "backup.tar.gz", "notes.txt"]
    for n in names:
        put(tmp_path, n)
    put(tmp_path, ".DS_Store", fx_build([fx_iloc(n) for n in names])[:-2048])
    srv = serve(tmp_path)
    s, res = scan(srv.url)
    assert files(res) == set(names)
    assert res.salvaged and "node addresses in header" in res.salvaged[0]["how"]


def test_oversized_dsstore_is_skipped(tmp_path, serve):
    put(tmp_path, ".DS_Store", fx_build([fx_iloc("a.txt")]) + b"\x00" * (3 * 1024 * 1024))
    srv = serve(tmp_path)
    s = Scanner(srv.url, quiet=True, max_ds_size=1024 * 1024)
    with pytest.raises(SystemExit):
        s.scan()


def test_other_unicode_normalisation_is_tried(tmp_path, serve):
    nfc, nfd = "caf\u00e9.txt", unicodedata.normalize("NFD", "caf\u00e9.txt")
    put(tmp_path, nfc, b"on disk composed")                  # the server has the composed spelling
    put(tmp_path, ".DS_Store", fx_build([fx_iloc(nfd)]))     # the .DS_Store has the decomposed one
    srv = serve(tmp_path)
    s, res = scan(srv.url)
    assert [e.kind for e in res.entries if e.path == nfd] == ["file"]


def test_mirror_stays_inside_the_download_directory(tmp_path, serve, monkeypatch):
    web = tmp_path / "web"
    put(web, "a:b.txt", b"colon")
    put(web, "sub/inner.txt", b"inner")
    put(web, "sub/.DS_Store", fx_build([fx_iloc("inner.txt")]))
    put(web, ".DS_Store", fx_build([fx_iloc("a:b.txt")] + fx_folder("sub")))
    srv = serve(web)
    work = tmp_path / "work"
    os.makedirs(work)
    monkeypatch.chdir(work)
    s, res = scan(srv.url, download=True)
    assert all(e.downloaded for e in res.files)
    got = sorted(os.path.relpath(os.path.join(d, f), s.download_dir) for d, _, fs in os.walk(s.download_dir) for f in fs)
    assert got == ["a_b.txt", os.path.join("sub", "inner.txt")]
    assert os.listdir(work) == [s.download_dir]


def test_size_check_separates_complete_from_incomplete(tmp_path, serve):
    put(tmp_path, "docs/a.txt", b"A" * 1000)
    put(tmp_path, "docs/b.txt", b"B" * 2345)
    docs_ds = fx_build([fx_iloc("a.txt"), fx_iloc("b.txt")])
    put(tmp_path, "docs/.DS_Store", docs_ds)
    put(tmp_path, "vault/known.txt", b"K" * 500)
    vault_ds = fx_build([fx_iloc("known.txt")])               # Finder never recorded the big file
    put(tmp_path, "vault/.DS_Store", vault_ds)
    put(tmp_path, "vault/customers-2024.sqlite", b"S" * 50_000)
    root = (fx_folder("docs") + fx_size("docs", 1000 + 2345 + len(docs_ds))
            + fx_folder("vault") + fx_size("vault", 500 + 50_000 + len(vault_ds)))
    put(tmp_path, ".DS_Store", fx_build(root))
    srv = serve(tmp_path)
    s, res = scan(srv.url)
    cov = {c["path"]: c for c in res.coverage}
    assert cov["docs/"]["ratio"] == 1.0                      # byte-exact: nothing left to find here
    assert cov["vault/"]["finder_bytes"] - cov["vault/"]["discovered_bytes"] == 50_000


def test_depth_limit(tmp_path, serve):
    put(tmp_path, "a/b/c.txt")
    put(tmp_path, "a/b/.DS_Store", fx_build([fx_iloc("c.txt")]))
    put(tmp_path, "a/.DS_Store", fx_build(fx_folder("b")))
    put(tmp_path, ".DS_Store", fx_build(fx_folder("a")))
    srv = serve(tmp_path)
    s, res = scan(srv.url, max_depth=1)
    assert {e.path: e.note for e in res.dirs} == {"/": None, "a/": None, "a/b/": "not scanned: depth limit"}
    assert not res.files


def test_directory_served_with_200_instead_of_a_redirect(tmp_path, serve):
    """Front controllers and some static hosts answer "/dir" with the index page."""
    put(tmp_path, "docs/guide.pdf")
    put(tmp_path, "docs/.DS_Store", fx_build([fx_iloc("guide.pdf")]))
    put(tmp_path, "panel/x.txt")                              # opened in Finder, but its own .DS_Store was not uploaded
    put(tmp_path, "LICENSE", b"MIT")
    put(tmp_path, ".DS_Store", fx_build([fx_iloc("docs"), fx_iloc("LICENSE")] + fx_folder("panel")))
    page = (200, {"Content-Type": "text/html; charset=utf-8"}, b"<html>index of this section</html>")
    srv = serve(tmp_path, routes={"/docs": page, "/panel": page})
    s, res = scan(srv.url)
    assert files(res) == {"docs/guide.pdf", "LICENSE"}
    kinds = {e.path: e.kind for e in res.entries}
    assert kinds["docs/"] == "dir" and kinds["panel"] == "dir_nods"
    assert "/LICENSE/.DS_Store" not in srv.paths            # a plain file still costs one request


# ---------------------------------------------------------------------------
# What a Finder-written tree looks like in list view: folders only
# ---------------------------------------------------------------------------

def test_store_that_names_only_folders(tmp_path, serve):
    """Modelled on a tree browsed in Finder's list view (macOS 14+): every
    .DS_Store names the folders that were expanded and not one file, and a
    folder without subfolders has no .DS_Store of its own."""
    put(tmp_path, "index.html")
    put(tmp_path, "admin/dashboard.html")
    put(tmp_path, "admin/logs/server.log")
    put(tmp_path, "config/app.json")
    put(tmp_path, "admin/.DS_Store", fx_build(fx_folder("logs")))
    put(tmp_path, ".DS_Store", fx_build(fx_folder("admin") + fx_folder("config")))
    srv = serve(tmp_path)
    s, res = scan(srv.url)
    assert {e.path for e in res.dirs} == {"/", "admin/", "admin/logs", "config"}
    assert not res.files                                    # no file name is in any of the stores
    assert {e.path for e in res.blind_dirs} == {"admin/logs", "config"}
    assert res.high_value == []                             # a 404 for a child .DS_Store is not a lead
    report = res.to_dict()
    assert sorted(d["url"] for d in report["directories_without_dsstore"]) == [srv.url + "/admin/logs/", srv.url + "/config/"]
    # a .DS_Store request for the root and for each of the three folders = 4,
    # one probe per folder without a store = 2, one calibration per directory with such a probe = 2
    assert s.requests_sent == len(srv.log) == 4 + 2 + 2


def test_refused_dsstore_of_an_opened_folder_is_a_lead(tmp_path, serve, capsys):
    put(tmp_path, "vault/secret.txt")
    put(tmp_path, ".DS_Store", fx_build(fx_folder("vault")))
    srv = serve(tmp_path, routes={"/vault/.DS_Store": (403, {}, b"denied")})
    s = Scanner(srv.url, threads=2, color=False)
    res = s.scan()
    assert [(e.path, e.kind, e.ds_status) for e in res.high_value] == [("vault", "dir_nods", 403)]
    assert "request for its .DS_Store: 403" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# Servers that answer for names that do not exist
# ---------------------------------------------------------------------------

def test_catch_all_limited_to_one_extension(tmp_path, serve):
    """A front controller that takes every *.php request and static files for the rest."""
    put(tmp_path, "index.php", b"<?php real ?>")
    put(tmp_path, "notes.txt", b"notes")
    put(tmp_path, ".DS_Store", fx_build([fx_iloc(n) for n in ["index.php", "old.php", "notes.txt", "gone.txt"]]))
    page = (200, {"Content-Type": "text/html"}, b"<html>front controller: no such route</html>")
    srv = serve(tmp_path, hook=lambda path, exists: page if path.endswith(".php") and not exists else None)
    s, res = scan(srv.url)
    assert files(res) == {"index.php", "notes.txt"}
    assert {e.path: e.kind for e in res.unreached} == {"old.php": "absent", "gone.txt": "absent"}


def test_catch_all_page_that_echoes_the_path(tmp_path, serve):
    put(tmp_path, "real.txt", b"a real file")
    put(tmp_path, ".DS_Store", fx_build([fx_iloc(n) for n in ["real.txt", "a", "old backup.zip", "R&D.txt"]]))

    def hook(path, exists):
        if exists:
            return None
        return 200, {"Content-Type": "text/html"}, ("<html><a href='/'>home</a><p>%s was not found</p></html>" % path).encode()
    srv = serve(tmp_path, hook=hook)
    s, res = scan(srv.url)
    assert files(res) == {"real.txt"}
    assert {e.path for e in res.unreached if e.kind == "absent"} == {"a", "old backup.zip", "R&D.txt"}


def test_catch_all_page_that_changes_on_every_request(tmp_path, serve):
    put(tmp_path, "real.txt", b"a real file with several words in it\n" * 3)
    put(tmp_path, ".DS_Store", fx_build([fx_iloc(n) for n in ["real.txt", "ghost.txt", "ghost two.txt"]]))
    count = iter(range(1, 10_000))

    def hook(path, exists):
        if exists:
            return None
        body = "<html><p>nothing at %s</p>\n<!-- request %d, token %x -->\n</html>" % (path, next(count), id(object()))
        return 200, {"Content-Type": "text/html"}, body.encode()
    srv = serve(tmp_path, hook=hook)
    s, res = scan(srv.url)
    assert files(res) == {"real.txt"}
    assert {e.path for e in res.unreached if e.kind == "absent"} == {"ghost.txt", "ghost two.txt"}


def test_login_wall_gives_wildcard_not_directory(tmp_path, serve):
    put(tmp_path, "x.txt", b"public")
    put(tmp_path, ".DS_Store", fx_build([fx_iloc("x.txt")] + fx_folder("admin")))

    def hook(path, exists):
        if path.startswith("/login"):
            return 200, {"Content-Type": "text/html"}, b"<form>sign in</form>"
        if not exists:
            return 302, {"Location": "/login?next=" + path}, b""
        return None
    srv = serve(tmp_path, hook=hook)
    s, res = scan(srv.url)
    assert files(res) == {"x.txt"}
    assert {e.path: e.kind for e in res.unreached} == {"admin": "wildcard"}
    assert [e.path for e in res.high_value] == ["admin"]    # opened in Finder, hidden behind the wall


def test_zero_size_record_is_not_a_size(tmp_path, serve):
    """Finder writes lg1S = 0 before it has calculated anything."""
    put(tmp_path, "media/film.bin", b"M" * 4096)
    put(tmp_path, "media/.DS_Store", fx_build([fx_iloc("film.bin")]))
    put(tmp_path, ".DS_Store", fx_build(fx_folder("media") + fx_size("media", 0)))
    srv = serve(tmp_path)
    s, res = scan(srv.url)
    assert res.coverage == []
    assert [e.size for e in res.dirs if e.path == "media/"] == [None]


# =============================================================================
# 6. One file, and what it needs
# =============================================================================
# -f has to work on a bare Python: no requests, no mac_alias, nothing installed.
# "python -S" starts without site-packages, which is exactly that.

def _bare_python(*args):
    return subprocess.run([sys.executable, "-S", "-E", dst.__file__, *args], capture_output=True, text=True, timeout=60)


def test_offline_mode_needs_only_the_standard_library(tmp_path):
    store = tmp_path / "sample.DS_Store"
    store.write_bytes(fx_build([fx_iloc("index.html")] + fx_folder("admin") + fx_putback("notes.txt", "Users/alice/site/", "old.txt")))
    done = _bare_python("-f", str(store), "-j")
    assert done.returncode == 0, done.stderr
    report = json.loads(done.stdout)
    assert [n["name"] for n in report["names"]] == ["admin", "index.html", "notes.txt"]
    assert report["putbacks"][0]["username"] == "alice"


def test_offline_report_is_the_same_on_every_run(tmp_path):
    """Names that differ only in case used to come out in an order that changed with the hash seed."""
    store = tmp_path / "case.DS_Store"
    store.write_bytes(fx_build([fx_iloc(n) for n in ["svg", "SVG", "Svg", "about.html"]]))
    assert [n["name"] for n in dst.inspect_file(str(store))["names"]] == ["about.html", "SVG", "Svg", "svg"]
    runs = {subprocess.run([sys.executable, "-S", dst.__file__, "-f", str(store), "-j"], capture_output=True, text=True,
                           timeout=60, env=dict(os.environ, PYTHONHASHSEED=seed)).stdout for seed in ("1", "2", "3", "4")}
    assert len(runs) == 1 and json.loads(runs.pop())["names"][1]["name"] == "SVG"


def test_scanning_without_requests_says_what_is_missing():
    done = _bare_python("-u", "http://127.0.0.1:9")
    assert done.returncode == 2
    assert "requests" in done.stderr and "Traceback" not in done.stderr


def test_unreachable_target_is_not_reported_as_a_missing_file(capsys):
    """A refused connection, a TLS failure or a proxy without SOCKS support is not "no .DS_Store"."""
    with socket.socket() as sock:               # a port nothing listens on
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    with pytest.raises(SystemExit) as stop:
        Scanner("http://127.0.0.1:%d" % port, quiet=True, timeout=3).scan()
    out = capsys.readouterr().out
    assert stop.value.code == 1
    assert "No answer from http://127.0.0.1:%d" % port in out and "No .DS_Store found" not in out


def test_missing_root_store_is_still_reported_as_such(tmp_path, serve, capsys):
    (tmp_path / "index.html").write_bytes(b"x")
    srv = serve(tmp_path)
    with pytest.raises(SystemExit):
        Scanner(srv.url, quiet=True).scan()
    assert "No .DS_Store found at " + srv.url in capsys.readouterr().out


def test_scanner_refuses_to_start_without_requests(monkeypatch):
    monkeypatch.setattr(dst, "requests", None)
    with pytest.raises(RuntimeError, match="requests"):
        Scanner("http://x.com", quiet=True)
