"""Tests for the Bud1 container parser and its salvage paths (no network)."""

import struct
import time

import pytest

import dsfixture as fx
import dsstore_bud1 as bud1


def sample(n=40):
    recs = [fx.iloc("index.html"), fx.iloc("backup.sql")] + fx.folder("admin") + fx.size("admin", 5000)
    recs += [fx.iloc("img%03d.png" % i) for i in range(n)]
    return recs


def names(records):
    return {r.name for r in records}


class TestParse:
    def test_single_leaf(self):
        data = fx.build(sample())
        st = bud1.parse(data)
        assert not st.errors
        assert st.master["height"] == 0 and len(st.nodes) == 1
        assert {"index.html", "backup.sql", "admin", "img000.png"} <= names(st.records)
        assert st.master["records"] == len(st.records)

    def test_two_level_tree_keeps_internal_node_records(self):
        # Records in internal nodes are real records. A name whose only record
        # sits there is lost by a leaf-only walk (128 names in 98 of 635
        # multi-level files in the survey).
        data = fx.build(sample(), leaf_records=5)
        st = bud1.parse(data)
        assert not st.errors and st.master["height"] == 1
        internal_only = {r.name for r in st.records if r.internal} - {r.name for r in st.records if not r.internal}
        assert internal_only, "fixture should place at least one name only in the root node"
        assert names(st.records) == {r[0] for r in sample()}

    def test_records_come_back_in_file_order(self):
        st = bud1.parse(fx.build(sample(), leaf_records=5))
        keys = [(r.name.lower(), r.code) for r in st.records]
        assert keys == sorted(keys)

    def test_header_carries_node_addresses(self):
        st = bud1.parse(fx.build(sample(), leaf_records=5))
        assert list(st.header_nodes) == (st.block_addrs[2:6] + [0, 0, 0, 0])[:4]

    def test_matches_ds_store_library_when_available(self):
        ds_store = pytest.importorskip("ds_store")
        import io
        data = fx.build(sample(), leaf_records=5)
        with ds_store.DSStore.open(io.BytesIO(data), "r") as d:
            lib = sorted((e.filename, e.code) for e in d)
        assert sorted((r.name, r.code) for r in bud1.parse(data).records) == lib

    @pytest.mark.parametrize("junk", [b"", b"<html>404</html>", b"\x00\x00\x00\x01Bud", b"\x00\x00\x00\x01Bud1" + b"\x00" * 8])
    def test_rejects_non_bud1_and_stubs(self, junk):
        with pytest.raises(bud1.ParseError):
            bud1.parse(junk)


class TestHostileInput:
    def _timed(self, data):
        t = time.time()
        recs, info = bud1.load(data)
        assert time.time() - t < 2.0, "a hostile file must not buy CPU time"
        return recs, info

    def test_cycle_child_points_to_itself(self):
        data = bytearray(fx.build(sample(), leaf_records=5))
        st = bud1.parse(bytes(data))
        root = st.nodes[0]
        struct.pack_into(">I", data, root.offset + 8, st.master["root"])      # first child -> the root itself
        recs, info = self._timed(bytes(data))
        assert info["mode"] == "salvaged" and any("cycle" in e for e in info["errors"])
        assert {"index.html", "backup.sql", "admin"} <= names(recs)             # still recovered by carving

    def test_cycle_rightmost_child(self):
        data = bytearray(fx.build(sample(), leaf_records=5))
        st = bud1.parse(bytes(data))
        struct.pack_into(">I", data, st.nodes[0].offset, st.master["root"])
        recs, info = self._timed(bytes(data))
        assert info["mode"] == "salvaged"

    @pytest.mark.parametrize("field,value", [("count", 0xFFFFFFFF), ("namelen", 0x7FFFFFFF), ("nblocks", 0x40000000), ("ntoc", 0xFFFFFFFF)])
    def test_absurd_counts(self, field, value):
        data = bytearray(fx.build(sample()))
        st = bud1.parse(bytes(data))
        leaf = st.nodes[0]
        off = {"count": leaf.offset + 4, "namelen": leaf.offset + 8,
               "nblocks": st.root_addr + 4, "ntoc": st.root_addr + 4 + 8 + 1024}[field]
        struct.pack_into(">I", data, off, value)
        recs, info = self._timed(bytes(data))
        assert info["mode"] == "salvaged"

    def test_blob_length_past_end(self):
        data = bytearray(fx.build(sample()))
        st = bud1.parse(bytes(data))
        r = next(r for r in st.records if r.type == b"blob")
        struct.pack_into(">I", data, r.end - len(r.raw) - 4, 0xFFFFFFF0)
        recs, info = self._timed(bytes(data))
        assert info["mode"] == "salvaged" and len(recs) >= len(st.records) - 1

    def test_carve_work_is_bounded(self):
        blob = b"\x00\x00\x00\x01Bud1" + b"Ilocblob" * 400_000
        t = time.time()
        list(bud1.carve(blob, max_anchors=50_000))
        assert time.time() - t < 5.0


class TestSalvage:
    def test_truncated_download_uses_header_node_addresses(self):
        data = fx.build(sample())
        cut = data[:-2048]                      # the bookkeeping block is the last block
        with pytest.raises(bud1.ParseError):
            bud1.parse(cut)
        recs, info = bud1.load(cut)
        assert info["mode"] == "salvaged" and "node addresses in header" in info["how"]
        assert names(recs) == {r[0] for r in sample()}

    def test_half_a_file_still_yields_names(self):
        data = fx.build(sample(), leaf_records=5)
        recs, info = bud1.load(data[:len(data) // 2])
        assert info["mode"] == "salvaged" and len(names(recs)) >= 5

    def test_ftp_ascii_upload_is_undone(self):
        # U+0A0A puts two 0x0A bytes into the file, the byte ASCII mode rewrites
        data = fx.build(sample() + [("notes.txt", "cmmt", "ustr", "ਊ")])
        assert b"\n" in data
        damaged = data.replace(b"\n", b"\r\n")
        recs, info = bud1.load(damaged)
        assert info["how"] == ["CRLF translation undone"]
        assert sorted((r.name, r.code) for r in recs) == sorted((r.name, r.code) for r in bud1.parse(data).records)

    def test_zeroed_node_header_is_carved(self):
        data = bytearray(fx.build(sample()))
        st = bud1.parse(bytes(data))
        data[st.nodes[0].offset:st.nodes[0].offset + 8] = b"\x00" * 8    # leaf now claims zero records
        recs = list(bud1.carve(bytes(data)))
        assert names(recs) == {r[0] for r in sample()}

    def test_carving_an_intact_file_invents_no_names(self):
        data = fx.build(sample(), leaf_records=5)
        assert names(bud1.carve(data)) == names(bud1.parse(data).records)

    def test_clean_file_is_not_salvaged(self):
        recs, info = bud1.load(fx.build(sample()))
        assert info == {"mode": "btree", "how": [], "errors": []}
