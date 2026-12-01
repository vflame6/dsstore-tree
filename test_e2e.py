"""End-to-end tests: the scanner against real HTTP servers on 127.0.0.1.

Each test builds a small web root whose .DS_Store files are produced by
dsfixture, serves it from a thread, and checks what the scanner finds and,
just as important, what it does not request.
"""

import http.server
import json
import os
import threading
import unicodedata
from unittest.mock import patch

import pytest

import dsfixture as fx
from dsstore_tree import Scanner, main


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
    put(tmp_path, "admin/deep/.DS_Store", fx.build([fx.iloc("secret.key")]))
    put(tmp_path, "admin/.DS_Store", fx.build([fx.iloc("config.php")] + fx.size("deep", 99)))
    put(tmp_path, "assets/.DS_Store", fx.build([fx.iloc("logo.png")]))
    put(tmp_path, ".DS_Store", fx.build([fx.iloc(n) for n in ["index.html", "ghost.txt", "assets"] + AWKWARD] + fx.folder("admin")))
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
    put(tmp_path, ".DS_Store", fx.build([fx.iloc(n) for n in names]))
    srv = serve(tmp_path)
    s, res = scan(srv.url)
    assert len(res.files) == 20
    # root .DS_Store + one per file + one calibration request for the ".txt" shape
    assert s.requests_sent == len(srv.log) == 1 + 20 + 1
    assert not [p for p in srv.paths if p.endswith("/.DS_Store") and p != "/.DS_Store"]


def test_output_file_is_written(tmp_path, serve, monkeypatch, capsys):
    """Regression: -o used to crash with AttributeError and leave an empty file."""
    put(tmp_path, "index.html")
    put(tmp_path, ".DS_Store", fx.build([fx.iloc("index.html")]))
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
    recs = [fx.iloc("index.html")] + fx.putback("db-export 2.sql", "System/Volumes/Data/Users/alice/Sites/shop/", "db-export.sql")
    put(tmp_path, ".DS_Store", fx.build(recs))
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
    put(web, ".DS_Store", fx.build([fx.iloc(n) for n in ["ok.txt"] + evil]))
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
    put(web, ".DS_Store", fx.build([fx.iloc("index.html")] + fx.folder("admin")))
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
    put(tmp_path, "static/.DS_Store", fx.build([fx.iloc("app.css"), fx.iloc("removed.css")]))
    put(tmp_path, ".DS_Store", fx.build([fx.iloc(n) for n in ["index.html", "real.js", "same-length.bin", "old-backup.zip", ".env", "static"]]))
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
    put(tmp_path, ".DS_Store", fx.build([fx.iloc(n) for n in names])[:-2048])
    srv = serve(tmp_path)
    s, res = scan(srv.url)
    assert files(res) == set(names)
    assert res.salvaged and "node addresses in header" in res.salvaged[0]["how"]


def test_oversized_dsstore_is_skipped(tmp_path, serve):
    put(tmp_path, ".DS_Store", fx.build([fx.iloc("a.txt")]) + b"\x00" * (3 * 1024 * 1024))
    srv = serve(tmp_path)
    s = Scanner(srv.url, quiet=True, max_ds_size=1024 * 1024)
    with pytest.raises(SystemExit):
        s.scan()


def test_other_unicode_normalisation_is_tried(tmp_path, serve):
    nfc, nfd = "caf\u00e9.txt", unicodedata.normalize("NFD", "caf\u00e9.txt")
    put(tmp_path, nfc, b"on disk composed")                  # the server has the composed spelling
    put(tmp_path, ".DS_Store", fx.build([fx.iloc(nfd)]))     # the .DS_Store has the decomposed one
    srv = serve(tmp_path)
    s, res = scan(srv.url)
    assert [e.kind for e in res.entries if e.path == nfd] == ["file"]


def test_mirror_stays_inside_the_download_directory(tmp_path, serve, monkeypatch):
    web = tmp_path / "web"
    put(web, "a:b.txt", b"colon")
    put(web, "sub/inner.txt", b"inner")
    put(web, "sub/.DS_Store", fx.build([fx.iloc("inner.txt")]))
    put(web, ".DS_Store", fx.build([fx.iloc("a:b.txt")] + fx.folder("sub")))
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
    docs_ds = fx.build([fx.iloc("a.txt"), fx.iloc("b.txt")])
    put(tmp_path, "docs/.DS_Store", docs_ds)
    put(tmp_path, "vault/known.txt", b"K" * 500)
    vault_ds = fx.build([fx.iloc("known.txt")])               # Finder never recorded the big file
    put(tmp_path, "vault/.DS_Store", vault_ds)
    put(tmp_path, "vault/customers-2024.sqlite", b"S" * 50_000)
    root = (fx.folder("docs") + fx.size("docs", 1000 + 2345 + len(docs_ds))
            + fx.folder("vault") + fx.size("vault", 500 + 50_000 + len(vault_ds)))
    put(tmp_path, ".DS_Store", fx.build(root))
    srv = serve(tmp_path)
    s, res = scan(srv.url)
    cov = {c["path"]: c for c in res.coverage}
    assert cov["docs/"]["ratio"] == 1.0                      # byte-exact: nothing left to find here
    assert cov["vault/"]["finder_bytes"] - cov["vault/"]["discovered_bytes"] == 50_000


def test_depth_limit(tmp_path, serve):
    put(tmp_path, "a/b/c.txt")
    put(tmp_path, "a/b/.DS_Store", fx.build([fx.iloc("c.txt")]))
    put(tmp_path, "a/.DS_Store", fx.build(fx.folder("b")))
    put(tmp_path, ".DS_Store", fx.build(fx.folder("a")))
    srv = serve(tmp_path)
    s, res = scan(srv.url, max_depth=1)
    assert {e.path: e.note for e in res.dirs} == {"/": None, "a/": None, "a/b/": "not scanned: depth limit"}
    assert not res.files


def test_directory_served_with_200_instead_of_a_redirect(tmp_path, serve):
    """Front controllers and some static hosts answer "/dir" with the index page."""
    put(tmp_path, "docs/guide.pdf")
    put(tmp_path, "docs/.DS_Store", fx.build([fx.iloc("guide.pdf")]))
    put(tmp_path, "panel/x.txt")                              # opened in Finder, but its own .DS_Store was not uploaded
    put(tmp_path, "LICENSE", b"MIT")
    put(tmp_path, ".DS_Store", fx.build([fx.iloc("docs"), fx.iloc("LICENSE")] + fx.folder("panel")))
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
    put(tmp_path, "admin/.DS_Store", fx.build(fx.folder("logs")))
    put(tmp_path, ".DS_Store", fx.build(fx.folder("admin") + fx.folder("config")))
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
    put(tmp_path, ".DS_Store", fx.build(fx.folder("vault")))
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
    put(tmp_path, ".DS_Store", fx.build([fx.iloc(n) for n in ["index.php", "old.php", "notes.txt", "gone.txt"]]))
    page = (200, {"Content-Type": "text/html"}, b"<html>front controller: no such route</html>")
    srv = serve(tmp_path, hook=lambda path, exists: page if path.endswith(".php") and not exists else None)
    s, res = scan(srv.url)
    assert files(res) == {"index.php", "notes.txt"}
    assert {e.path: e.kind for e in res.unreached} == {"old.php": "absent", "gone.txt": "absent"}


def test_catch_all_page_that_echoes_the_path(tmp_path, serve):
    put(tmp_path, "real.txt", b"a real file")
    put(tmp_path, ".DS_Store", fx.build([fx.iloc(n) for n in ["real.txt", "a", "old backup.zip", "R&D.txt"]]))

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
    put(tmp_path, ".DS_Store", fx.build([fx.iloc(n) for n in ["real.txt", "ghost.txt", "ghost two.txt"]]))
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
    put(tmp_path, ".DS_Store", fx.build([fx.iloc("x.txt")] + fx.folder("admin")))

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
    put(tmp_path, "media/.DS_Store", fx.build([fx.iloc("film.bin")]))
    put(tmp_path, ".DS_Store", fx.build(fx.folder("media") + fx.size("media", 0)))
    srv = serve(tmp_path)
    s, res = scan(srv.url)
    assert res.coverage == []
    assert [e.size for e in res.dirs if e.path == "media/"] == [None]
