"""Unit tests for dsstore_tree.py (no network; end-to-end tests live in test_e2e.py)."""

import ntpath
import os
from unittest.mock import Mock, patch

import pytest

import dsfixture as fx
from dsstore_tree import (DEFAULT_UA, Entry, OutOfScope, ScanResult, Scanner, _c, _clean, _join,
                          _name_variants, _safe_component, _seg, _shape, main)

BUD1 = fx.build([fx.iloc("index.html")])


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
        data = fx.build([fx.iloc("index.html")] + fx.folder("engine") + fx.size("big", 12345) + [fx.date_dutc("model", 1400000000)])
        names, sizes, browsed, disc = s._parse_dsstore(data)
        assert names == {"index.html", "engine", "big", "model"}
        assert sizes == {"big": 12345}
        assert browsed == {"engine"}                    # big/model are directories, but were never opened
        assert disc.dir_evidence == {"engine": "window", "big": "listed", "model": "listed"}

    def test_slash_in_a_record_name_is_the_finder_spelling_of_a_colon(self):
        # as in the survey: the record says "Q3/Q4 report.pdf", the file on disk is "Q3:Q4 report.pdf"
        s = Scanner("http://x.com", quiet=True)
        names, _, _, _ = s._parse_dsstore(fx.build([fx.iloc("Q3/Q4 report.pdf")]))
        assert names == {"Q3:Q4 report.pdf"}

    def test_forged_names_cannot_become_paths_or_urls(self):
        s = Scanner("http://x.com", quiet=True)
        data = fx.build([fx.iloc("ok.txt"), fx.iloc("http://evil.example/x"), fx.iloc("../../etc/passwd"), fx.iloc("..")])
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
        names, _, _, disc = s._parse_dsstore(fx.build([fx.iloc("a.txt"), fx.iloc("b.txt")])[:-2048])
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
        s._body = Mock(return_value=(200, body))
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
        s._body = Mock(return_value=(200, template.replace(b"{}", b"x.txt")[:s.BODY_CAP]))
        assert s._same_page("http://x.com/x.txt", [page])

    def test_no_body_is_not_a_match(self):
        s = Scanner("http://x.com", quiet=True)
        s._body = Mock(return_value=(None, None))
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
        p.write_bytes(fx.build(fx.folder("admin") + [fx.iloc("index.html")]
                               + fx.putback("b.txt", "Users/alice/Sites/", "a.txt")))
        with patch("sys.argv", ["dsstore-tree", "-f", str(p), "-j"]):
            main()
        import json
        rep = json.loads(capsys.readouterr().out)
        assert {n["name"]: n["type"] for n in rep["names"]} == {"admin": "directory", "b.txt": "unknown", "index.html": "unknown"}
        assert rep["putbacks"][0]["username"] == "alice" and rep["extra_names"] == ["a.txt"]
