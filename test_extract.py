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
