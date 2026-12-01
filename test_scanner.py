"""Unit tests for dsstore_tree.py"""

import os
import tempfile
from unittest.mock import MagicMock, Mock, patch

import pytest

from dsstore_tree import (DEFAULT_UA, Entry, ScanResult, Scanner, _c, main)

# A minimal valid Bud1 header so _fetch_dsstore's magic guard accepts a mocked body.
BUD1 = b"\x00\x00\x00\x01Bud1" + b"\x00" * 24


def _mock_ds(entries):
    """A context-manager mock that iterates `entries` like DSStore.open(...)."""
    m = MagicMock()
    m.__enter__ = Mock(return_value=iter(entries))
    m.__exit__ = Mock(return_value=False)
    return m


def _entry(filename, code=None, value=None):
    e = Mock()
    e.filename = filename
    e.code = code
    e.value = value
    return e


# ---------------------------------------------------------------------------
# _c (color formatting)
# ---------------------------------------------------------------------------

class TestColorHelper:
    def test_color_enabled(self):
        assert _c("\033[1;34m", "hello", True) == "\033[1;34mhello\033[0m"

    def test_color_disabled(self):
        assert _c("\033[1;34m", "hello", False) == "hello"


# ---------------------------------------------------------------------------
# Entry dataclass
# ---------------------------------------------------------------------------

class TestEntry:
    def test_defaults(self):
        e = Entry(path="a", is_dir=False, url="http://x/a")
        assert e.downloaded is False
        assert e.kind == "unknown"
        assert e.status is None
        assert e.browsed is False
        assert e.size is None

    def test_dir_entry(self):
        e = Entry(path="d/", is_dir=True, url="http://x/d/", kind="dir")
        assert e.is_dir and e.kind == "dir"


# ---------------------------------------------------------------------------
# ScanResult
# ---------------------------------------------------------------------------

class TestScanResult:
    def _result(self):
        r = ScanResult(base_url="http://x")
        r.entries = [
            Entry("d/", True, "http://x/d/", kind="dir"),
            Entry("d/f.txt", False, "http://x/d/f.txt", kind="file", status=200),
            Entry("d/blocked", False, "http://x/d/blocked", kind="blocked", status=403, browsed=True),
            Entry("d/gone", False, "http://x/d/gone", kind="absent", status=404),
        ]
        return r

    def test_dirs_property(self):
        assert [e.path for e in self._result().dirs] == ["d/"]

    def test_files_property(self):
        assert [e.path for e in self._result().files] == ["d/f.txt"]

    def test_unreached_property(self):
        paths = {e.path for e in self._result().unreached}
        assert paths == {"d/blocked", "d/gone"}

    def test_high_value_property(self):
        # browsed-in-Finder child whose own .DS_Store was not recovered
        assert [e.path for e in self._result().high_value] == ["d/blocked"]

    def test_to_dict_structure(self):
        d = self._result().to_dict()
        for key in ("base_url", "directories", "files",
                    "disclosed_but_unreached", "high_value_targets", "summary"):
            assert key in d
        assert d["summary"]["directories"] == 1
        assert d["summary"]["files"] == 1
        assert d["summary"]["disclosed_but_unreached"] == 2
        assert d["summary"]["high_value_targets"] == 1

    def test_empty_result(self):
        d = ScanResult(base_url="http://x").to_dict()
        assert d["directories"] == [] and d["files"] == []


# ---------------------------------------------------------------------------
# Scanner.__init__
# ---------------------------------------------------------------------------

class TestScannerInit:
    def test_defaults(self):
        s = Scanner("http://x.com/")
        assert s.url == "http://x.com"
        assert s.threads == 10 and s.timeout == 10 and s.max_depth == 0

    def test_default_user_agent_is_a_browser(self):
        # the whole point of the UA change: never ship python-requests' UA
        s = Scanner("http://x.com", quiet=True)
        assert s.session.headers["User-Agent"] == DEFAULT_UA
        assert "requests" not in s.session.headers["User-Agent"].lower()

    def test_custom_user_agent(self):
        s = Scanner("http://x.com", quiet=True, user_agent="MyUA/1.0")
        assert s.session.headers["User-Agent"] == "MyUA/1.0"

    def test_header_overrides_user_agent(self):
        s = Scanner("http://x.com", quiet=True, headers={"User-Agent": "Override/9"})
        assert s.session.headers["User-Agent"] == "Override/9"

    def test_proxy_set(self):
        s = Scanner("http://x.com", quiet=True, proxy="http://127.0.0.1:8080")
        assert s.session.proxies["http"] == "http://127.0.0.1:8080"

    def test_custom_headers(self):
        s = Scanner("http://x.com", quiet=True, headers={"X-Custom": "val"})
        assert s.session.headers["X-Custom"] == "val"

    def test_json_output_disables_color(self):
        s = Scanner("http://x.com", quiet=True, color=True, json_output=True)
        assert s.color is False

    def test_download_dir_based_on_netloc(self):
        s = Scanner("http://host.example:8443/path", quiet=True)
        assert s.download_dir == "dsstore-tree_host.example:8443"


# ---------------------------------------------------------------------------
# _is_valid_name
# ---------------------------------------------------------------------------

class TestIsValidName:
    @pytest.mark.parametrize("name", ["index.html", "css", ".env", "a b", "файл"])
    def test_valid_names(self, name):
        assert Scanner._is_valid_name(name) is True

    @pytest.mark.parametrize("name", ["", ".", "..", "../x", "/etc/passwd", "\\x"])
    def test_invalid_names(self, name):
        assert Scanner._is_valid_name(name) is False

    def test_none_is_falsy(self):
        assert Scanner._is_valid_name(None) is False


# ---------------------------------------------------------------------------
# _parse_dsstore  (now returns (names, sizes, browsed, disclosure))
# ---------------------------------------------------------------------------

class TestParseDsstore:
    def test_parses_names(self):
        s = Scanner("http://x.com", quiet=True)
        ents = [_entry("index.html"), _entry("css"), _entry("..")]
        with patch("dsstore_tree.DSStore.open", return_value=_mock_ds(ents)):
            names, sizes, browsed, _ = s._parse_dsstore(BUD1)
        assert names == {"index.html", "css"}

    def test_browsed_flag_from_record_code(self):
        s = Scanner("http://x.com", quiet=True)
        # bwsp => the child was opened as a Finder window
        ents = [_entry("engine", code=b"bwsp"), _entry("engine", code=b"vSrn"),
                _entry("model", code=b"modD")]
        with patch("dsstore_tree.DSStore.open", return_value=_mock_ds(ents)):
            names, sizes, browsed, _ = s._parse_dsstore(BUD1)
        assert names == {"engine", "model"}
        assert browsed == {"engine"}        # model has only a date record

    def test_size_from_lg1S(self):
        s = Scanner("http://x.com", quiet=True)
        ents = [_entry("big", code=b"lg1S", value=12345),
                _entry("big", code=b"moDD", value=999)]
        with patch("dsstore_tree.DSStore.open", return_value=_mock_ds(ents)):
            names, sizes, browsed, _ = s._parse_dsstore(BUD1)
        assert sizes == {"big": 12345}

    def test_handles_parse_error(self):
        s = Scanner("http://x.com", quiet=True)
        with patch("dsstore_tree.DSStore.open", side_effect=Exception("corrupt")):
            names, sizes, browsed, _ = s._parse_dsstore(b"bad")
        assert names == set() and sizes == {} and browsed == set()

    def test_filters_invalid_names(self):
        s = Scanner("http://x.com", quiet=True)
        with patch("dsstore_tree.DSStore.open", return_value=_mock_ds([_entry("/etc/passwd")])):
            names, _, _, _ = s._parse_dsstore(BUD1)
        assert names == set()

    @pytest.mark.parametrize("bad", ["", None])
    def test_empty_or_none_filename_skipped(self, bad):
        s = Scanner("http://x.com", quiet=True)
        with patch("dsstore_tree.DSStore.open", return_value=_mock_ds([_entry(bad)])):
            names, _, _, _ = s._parse_dsstore(BUD1)
        assert names == set()

    def test_temp_file_cleanup(self):
        s = Scanner("http://x.com", quiet=True)
        created = []
        orig = tempfile.mkstemp

        def tracking(*a, **k):
            fd, path = orig(*a, **k)
            created.append(path)
            return fd, path

        with patch("dsstore_tree.tempfile.mkstemp", side_effect=tracking):
            with patch("dsstore_tree.DSStore.open", return_value=_mock_ds([])):
                s._parse_dsstore(b"data")
        for f in created:
            assert not os.path.exists(f)


# ---------------------------------------------------------------------------
# _fetch_dsstore  (now guards on the Bud1 magic)
# ---------------------------------------------------------------------------

class TestFetchDsstore:
    def _scanner_with_get(self, status, content):
        s = Scanner("http://x.com", quiet=True)
        r = Mock(status_code=status, content=content)
        s.session.get = Mock(return_value=r)
        return s

    def test_returns_content_on_bud1_200(self):
        s = self._scanner_with_get(200, BUD1)
        assert s._fetch_dsstore("http://x.com") == BUD1

    def test_rejects_non_bud1_200(self):
        # a WAF/soft-404 HTML page returned as 200 must NOT be treated as a hit
        s = self._scanner_with_get(200, b"<html>blocked</html>")
        assert s._fetch_dsstore("http://x.com") is None

    def test_returns_none_on_404(self):
        s = self._scanner_with_get(404, BUD1)
        assert s._fetch_dsstore("http://x.com") is None

    def test_returns_none_on_exception(self):
        s = Scanner("http://x.com", quiet=True)
        s.session.get = Mock(side_effect=Exception("boom"))
        assert s._fetch_dsstore("http://x.com") is None


# ---------------------------------------------------------------------------
# _probe  (single GET Range, replaces HEAD-only _is_accessible_file)
# ---------------------------------------------------------------------------

class TestProbe:
    def _scanner_with_response(self, status, location=""):
        s = Scanner("http://x.com", quiet=True)
        r = Mock(status_code=status, headers={"Location": location} if location else {})
        r.close = Mock()
        s.session.get = Mock(return_value=r)
        return s

    def test_trailing_slash_redirect_is_dir(self):
        s = self._scanner_with_response(301, "http://x.com/dir/")
        assert s._probe("http://x.com/dir") == ("dir", 301)

    def test_308_trailing_slash_is_dir(self):
        s = self._scanner_with_response(308, "http://x.com/dir/")
        assert s._probe("http://x.com/dir") == ("dir", 308)

    def test_other_redirect_is_unknown(self):
        # a redirect that neither adds a trailing slash nor lands on a known
        # error/login route (e.g. a homepage / canonical-host redirect) is unknown
        s = self._scanner_with_response(302, "http://x.com/home")
        assert s._probe("http://x.com/dir") == ("unknown", 302)

    @pytest.mark.parametrize("loc", ["http://x.com/oops/403", "http://x.com/login",
                                     "http://x.com/signin", "http://x.com/error"])
    def test_error_route_redirect_is_blocked(self, loc):
        # a redirect to a front-controller error/login route is NOT a directory
        s = self._scanner_with_response(302, loc)
        assert s._probe("http://x.com/dir") == ("blocked", 302)

    def test_200_is_file(self):
        s = self._scanner_with_response(200)
        assert s._probe("http://x.com/a.txt") == ("file", 200)

    def test_206_is_file(self):
        s = self._scanner_with_response(206)
        assert s._probe("http://x.com/a.txt") == ("file", 206)

    @pytest.mark.parametrize("code", [401, 403, 405, 429, 451])
    def test_gated_codes_are_blocked_not_dropped(self, code):
        s = self._scanner_with_response(code)
        assert s._probe("http://x.com/x") == ("blocked", code)

    def test_404_is_absent(self):
        s = self._scanner_with_response(404)
        assert s._probe("http://x.com/missing") == ("absent", 404)

    def test_exception_is_unknown(self):
        s = Scanner("http://x.com", quiet=True)
        s.session.get = Mock(side_effect=Exception("x"))
        assert s._probe("http://x.com/x") == ("unknown", None)


# ---------------------------------------------------------------------------
# _classify_entries  (nothing is dropped)
# ---------------------------------------------------------------------------

class TestClassifyEntries:
    def test_dir_with_dsstore(self):
        s = Scanner("http://x.com", quiet=True)
        s._fetch_dsstore = Mock(side_effect=lambda u: BUD1 if u.endswith("/css") else None)
        s._probe = Mock(return_value=("absent", 404))
        dirs_with_ds, other = s._classify_entries("http://x.com", {"css"}, set())
        assert [n for n, _ in dirs_with_ds] == ["css"]
        assert other == []

    def test_file_and_blocked_both_kept(self):
        s = Scanner("http://x.com", quiet=True)
        s._fetch_dsstore = Mock(return_value=None)
        s._probe = Mock(side_effect=lambda u: ("file", 200) if u.endswith("a.txt") else ("blocked", 403))
        dirs_with_ds, other = s._classify_entries("http://x.com", {"a.txt", "secret"}, set())
        assert dirs_with_ds == []
        kinds = {n: k for n, k, _ in other}
        assert kinds == {"a.txt": "file", "secret": "blocked"}  # neither dropped


# ---------------------------------------------------------------------------
# _download_file
# ---------------------------------------------------------------------------

class TestDownloadFile:
    def test_saves_on_200(self, tmp_path):
        s = Scanner("http://x.com", quiet=True)
        r = Mock(status_code=200)
        r.iter_content = Mock(return_value=[b"abc"])
        s.session.get = Mock(return_value=r)
        dest = str(tmp_path / "sub" / "f.txt")
        assert s._download_file("http://x.com/f.txt", dest) is True
        assert open(dest, "rb").read() == b"abc"

    def test_no_save_on_404(self, tmp_path):
        s = Scanner("http://x.com", quiet=True)
        s.session.get = Mock(return_value=Mock(status_code=404))
        dest = str(tmp_path / "f.txt")
        assert s._download_file("http://x.com/f.txt", dest) is False
        assert not os.path.exists(dest)


# ---------------------------------------------------------------------------
# main() smoke test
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
