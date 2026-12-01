"""Unit tests for value-level .DS_Store extraction (dsstore_offensive).

Ported from the module's own test_extract.py. These exercise the vendored
decoder directly against the three binary fixtures in fixtures/ (no network).

The decoder is dependency-light: mac_alias gives the authoritative, exact path
decode when installed; otherwise a dependency-free byte-scan fallback still
recovers the username and the file basename (enough to auto-queue a fetch
target). The two assertions that need the exact joined POSIX path / volume name
are therefore skipped when mac_alias is absent.
"""

import importlib.util
import os

import pytest

import dsstore_offensive as off

HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.join(HERE, "fixtures")
HAS_MAC_ALIAS = importlib.util.find_spec("mac_alias") is not None


def load(name, known=None):
    with open(os.path.join(FIX, name), "rb") as f:
        return off.analyse_bytes(f.read(), known_names=known)


# ---------------------------------------------------------------------------
# fx_cmmt.DS_Store — Spotlight comments (cmmt), comment-sourced fetch targets
# ---------------------------------------------------------------------------

class TestComments:
    def _disc(self):
        return load("fx_cmmt.DS_Store", known={"report-final.pdf", "notes.txt"})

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
        return load("fx_bkgd_bookmark.DS_Store", known={"index.html"})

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
        d = load("fx_bkgd_alias.DS_Store", known={"gallery"})
        allp = [ap for p in d.paths for ap in (p.get("all_paths") or [])]
        assert any("wp-backup" in ap for ap in allp)


# ---------------------------------------------------------------------------
# Records built in memory (dsfixture): dates, put-back, directory evidence, era
# ---------------------------------------------------------------------------

import struct

import dsfixture as fx


def disc(records, known=None, **kw):
    return off.analyse_bytes(fx.build(records, **kw), known_names=known)


class TestDates:
    def test_blob_date_is_little_endian_seconds_since_2001(self):
        d = disc([fx.date_blob("assets", 1700000000)])
        assert d.dates["assets"] == "2023-11-14 22:13:20 UTC"

    def test_dutc_date_from_older_macos_is_decoded(self):
        # moDD/modD are typed 'dutc' in files written up to macOS 10.13 (1,020 of
        # the 2,589 dated files in the survey). They used to be dropped.
        d = disc([fx.date_dutc("assets", 1400000000)])
        assert d.dates["assets"] == "2014-05-13 16:53:20 UTC"

    def test_later_of_moDD_and_modD_wins(self):
        later = ("a", "modD", "blob", struct.pack("<d", 1700000500 - fx.MAC_2001))
        d = disc([fx.date_blob("a", 1700000000), later])
        assert d.dates["a"] == "2023-11-14 22:21:40 UTC"


class TestPutBack:
    RECS = (fx.putback("report copy.pdf", "System/Volumes/Data/Users/alice/Sites/shop/private/", "report.pdf")
            + fx.putback("old.txt", "Users/bob/Desktop/", "old.txt") + [fx.iloc("index.html")])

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
        d = disc(fx.putback("old.txt", "Users/bob/Desktop/", "old.txt"), known={"old.txt"})
        assert not d.new_fetch_targets


class TestDirectoryEvidence:
    def test_window_listed_and_file_codes(self):
        recs = (fx.folder("admin") + fx.size("uploads", 4096)
                + [("docs", "dscl", "bool", True), fx.iloc("readme.txt"), ("Makefile", "info", "blob", b"\x00" * 48)])
        d = disc(recs)
        assert d.dir_evidence == {"admin": "window", "uploads": "listed", "docs": "listed"}
        assert d.browsed == ["admin"]                  # only window state predicts a child .DS_Store
        assert d.file_evidence == ["Makefile"]
        assert "readme.txt" not in d.dir_evidence      # Iloc says nothing either way

    def test_window_beats_listed(self):
        d = disc(fx.size("a", 1) + fx.folder("a"))
        assert d.dir_evidence["a"] == "window"

    def test_group_by_setting_is_not_a_comment(self):
        d = disc([("img", "GRP0", "ustr", "Name"), ("x.txt", "cmmt", "ustr", "call ops before deploying")])
        assert [c["text"] for c in d.comments] == ["call ops before deploying"]


class TestEra:
    def test_newest_marker_wins(self):
        recs = fx.folder("a") + fx.size("a", 10) + [fx.date_blob("a", 1700000000)]
        nb = disc(recs).era["not_before"]
        assert nb["macos"] == "10.14" and nb["year"] == 2018

    def test_firmlink_putback_means_catalina_or_later(self):
        nb = disc(fx.putback("x", "System/Volumes/Data/Users/u/x/", "x")).era["not_before"]
        assert nb["macos"] == "10.15"

    def test_legacy_only_file_has_no_lower_bound_but_lists_legacy_records(self):
        era = disc([("src", "fwi0", "blob", b"\x00" * 8 + b"icnv" + b"\x00" * 4), fx.date_dutc("src", 1300000000)]).era
        assert "not_before" not in era and era["legacy_records"] == ["dutc dates", "fwi0"]


class TestCommentTargets:
    def test_url_in_comment_is_kept_whole_and_its_path_is_not_split_off(self):
        d = disc([("n.txt", "cmmt", "ustr", "see https://admin.example.com/console and /srv/backup/db.sql.gz")])
        paths = [t["path"] for t in d.new_fetch_targets]
        assert "https://admin.example.com/console" in paths and "/srv/backup/db.sql.gz" in paths
        assert not any(p.startswith("//") for p in paths)


class TestDamagedInput:
    def test_truncated_file_is_salvaged_and_flagged(self):
        data = fx.build(fx.folder("admin") + [fx.iloc("index.html")])
        d = off.analyse_bytes(data[:-2048])
        assert d.parse_info["mode"] == "salvaged" and d.dir_evidence == {"admin": "window"}

    def test_not_a_ds_store(self):
        with pytest.raises(ValueError):
            off.analyse_bytes(b"<html>not found</html>")


class TestNames:
    def test_finder_display_slash_maps_to_on_disk_colon(self):
        recs = off.parse_records(fx.build([fx.iloc("16/13/15"), fx.iloc("a:b")] + fx.putback("x", "Users/u/", "old/name")))
        assert {r.filename for r in recs} == {"16:13:15", "a:b", "x"}
        d = off.analyse(recs)
        assert d.putbacks[0]["original_name"] == "old:name"


class TestHostilePlist:
    def test_self_referential_plist_does_not_recurse_forever(self):
        loop = {"columns": []}
        loop["columns"].append(loop)            # what plistlib can hand back for a corrupted binary plist
        out = []
        off.mine_plist("x", "lsvp", loop, out)
        assert out == []

    def test_deeply_nested_plist_is_cut_off(self):
        node = "/tmp/secret"
        for _ in range(5000):
            node = [node]
        out = []
        off.mine_plist("x", "icvp", node, out)   # must return, with or without the string
        assert out == [] or out[0]["value"] == "/tmp/secret"
