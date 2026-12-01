#!/usr/bin/env python3
"""dsstore-tree — Discover files and directories via exposed .DS_Store files.

Improved build. Changes vs upstream, each aimed at "reveal as much as possible":
  1. Default browser User-Agent (python-requests UA is challenged/blocked by
     Cloudflare and most WAFs, which silently zeroes a whole scan). --user-agent to override.
  2. A parsed name is NEVER dropped. The .DS_Store *name* is the disclosure; HTTP
     probing only ENRICHES it (dir / file / blocked / absent). Upstream discarded
     any name whose HEAD was inconclusive (403/401/405/GET-only routes), losing the
     very data the tool exists to surface.
  3. Existence/type is decided by a single GET with `Range: bytes=0-0`, not HEAD.
     HEAD is widely disabled (405) or mishandled by front controllers, and dir
     detection is broadened to 301/302/307/308 whose target adds a trailing slash.
  4. The parent .DS_Store's record TYPES are read: a child carrying Finder
     window/view state (bwsp/vSrn/vstl/lsv*/icv*/dscl) was OPENED as a folder, so it
     almost certainly has its own .DS_Store. Such a child is flagged HIGH-VALUE even
     when its .DS_Store fetch is blocked at the edge — tells you to retry via the origin.
  5. --delay for light-touch pacing; item logical size shown (spots real files).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urljoin, urlparse

import requests
import urllib3

try:
    from ds_store import DSStore
except ImportError:
    print("[ERROR] ds-store library not found. Install it with: pip install ds-store")
    sys.exit(1)

# Value-level decoder (vendored, dependency-light). Decodes record VALUES the
# ds_store library hides: Spotlight comments, embedded alias/bookmark filesystem
# paths, per-item sizes and modification dates. Optional at runtime: if it cannot
# be imported the tool silently falls back to name-only extraction.
try:
    import dsstore_offensive as dso
except ImportError:
    dso = None

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

DEFAULT_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/148.0.0.0 Safari/537.36")

# Structure codes Finder writes for a child only when that child was opened/browsed
# as its own window (not merely listed). Their presence in the PARENT .DS_Store
# predicts a child .DS_Store on the server.
BROWSED_CODES = {b"bwsp", b"vSrn", b"vstl", b"dscl", b"lsvp", b"lsvP", b"lsvC",
                 b"lsv1", b"lsv2", b"icvp", b"icvo", b"icvt", b"fwi0", b"BKGD",
                 b"ICVO", b"LSVO", b"pBBk", b"pBB0"}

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
COLOR_HI = "\033[1;35m"   # bold magenta — high-value (browsed but unreached)
COLOR_RESET = "\033[0m"


def _c(color: str, text: str, use_color: bool) -> str:
    return f"{color}{text}{COLOR_RESET}" if use_color else text


@dataclass
class Entry:
    """A discovered file or directory. `kind` records how HTTP classified it:
    dir | dir_nods | file | blocked | absent | unknown. A name is emitted even when
    it could not be fetched — the name itself is the disclosure."""
    path: str
    is_dir: bool
    url: str
    downloaded: bool = False
    kind: str = "unknown"
    status: Optional[int] = None
    browsed: bool = False          # parent .DS_Store marks it as opened-in-Finder
    size: Optional[int] = None     # logical size (lg1S/logS) if the parent recorded it
    date: Optional[str] = None     # moDD/modD last-modified, decoded to UTC ISO
    candidate: bool = False        # discovered inside a record VALUE (alias/comment/plist), not a sibling name
    source_code: Optional[str] = None  # record code the candidate came from (pBBk/cmmt/...)


@dataclass
class ScanResult:
    base_url: str
    entries: list[Entry] = field(default_factory=list)
    comments: list = field(default_factory=list)       # {dir, name, code, text}
    value_paths: list = field(default_factory=list)    # {dir, name, source, path, username, volume, url, ...}
    plist_strings: list = field(default_factory=list)  # {name, code, key, value}
    dates: dict = field(default_factory=dict)          # "<dir>/<name>" -> UTC ISO timestamp

    @property
    def dirs(self) -> list[Entry]:
        return [e for e in self.entries if e.is_dir]

    @property
    def files(self) -> list[Entry]:
        return [e for e in self.entries if not e.is_dir and e.kind == "file"]

    @property
    def unreached(self) -> list[Entry]:
        # names the .DS_Store disclosed that we could not fetch/classify
        return [e for e in self.entries if e.kind in ("blocked", "unknown", "absent")]

    @property
    def high_value(self) -> list[Entry]:
        # browsed-in-Finder children whose own .DS_Store we did NOT recover
        return [e for e in self.entries if e.browsed and e.kind != "dir"]

    def to_dict(self) -> dict:
        return {
            "base_url": self.base_url,
            "directories": [e.path for e in self.dirs],
            "files": [{"path": e.path, "url": e.url, "downloaded": e.downloaded} for e in self.files],
            "disclosed_but_unreached": [
                {"path": e.path, "url": e.url, "kind": e.kind, "status": e.status,
                 "browsed_in_finder": e.browsed, "size": e.size}
                for e in self.unreached
            ],
            "high_value_targets": [
                {"path": e.path, "url": e.url, "status": e.status, "size": e.size,
                 "hint": "opened as a Finder window -> its own .DS_Store likely exists; "
                         "retry via the direct origin / without the WAF"}
                for e in self.high_value
            ],
            "comments": self.comments,
            "value_paths": self.value_paths,          # absolute FS paths + usernames from pict/pBBk
            "plist_strings": self.plist_strings,
            "fetch_candidates": [                      # NEW targets discovered inside record VALUES
                {"path": e.path, "url": e.url, "source": e.source_code,
                 "kind": e.kind, "status": e.status, "downloaded": e.downloaded}
                for e in self.entries if e.candidate
            ],
            "dates": self.dates,
            "summary": {
                "directories": len(self.dirs),
                "files": len(self.files),
                "disclosed_but_unreached": len(self.unreached),
                "high_value_targets": len(self.high_value),
                "comments": len(self.comments),
                "value_paths": len(self.value_paths),
                "fetch_candidates": len([e for e in self.entries if e.candidate]),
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
        headers: Optional[dict[str, str]] = None,
        json_output: bool = False,
        user_agent: Optional[str] = None,
        delay: float = 0.0,
        records: bool = False,
        scope: Optional[list[str]] = None,
        appledouble: bool = False,
    ):
        self.url = url.rstrip("/")
        self.download = download
        self.download_dir = "dsstore-tree_" + urlparse(url).netloc
        self.quiet = quiet
        self.color = color and not json_output
        self.max_depth = max_depth
        self.timeout = timeout
        self.threads = threads
        self.json_output = json_output
        self.delay = delay
        self.records = records
        self.scope = scope or []            # host allowlist for auto-queued candidates
        self.appledouble = appledouble
        self.result = ScanResult(base_url=self.url)
        self.scanned_dirs: set[str] = set()

        self.session = requests.Session()
        self.session.verify = False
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

    @staticmethod
    def _is_valid_name(name: str) -> bool:
        if not name or name in (".", ".."):
            return False
        if ".." in name or name.startswith(("/", "\\")):
            return False
        return True

    def _parse_dsstore(self, content: bytes):
        """Return (names, size_by_name, browsed_names, disclosure).

        Primary path uses the vendored `dsstore_offensive` decoder, which never
        raises on an unknown *structure id* and additionally recovers the record
        VALUES (comments, alias/bookmark paths, sizes, dates). `disclosure` is a
        `dsstore_offensive.Disclosure` or None when the decoder is unavailable or
        found nothing. Falls back to the ds_store library when the decoder yields
        no names (preserves the v1.1.0 behaviour)."""
        names: set[str] = set()
        sizes: dict[str, int] = {}
        browsed: set[str] = set()
        disclosure = None
        if dso is not None:
            try:
                recs = dso.parse_records(content)
                for r in recs:
                    if r.filename and self._is_valid_name(r.filename):
                        names.add(r.filename)
                        if r.code.encode("latin-1") in dso.BROWSED_CODES:
                            browsed.add(r.filename)
                        if r.code in ("lg1S", "logS") and isinstance(r.value, int):
                            sizes[r.filename] = r.value
                disclosure = dso.analyse(recs, known_names=names)
            except Exception as e:
                self._log(_c(COLOR_ERR, f"[WARN] offensive parse failed, falling back: {e}", self.color))
        if not names:
            names, sizes, browsed = self._parse_dsstore_dsstore(content)
        return names, sizes, browsed, disclosure

    def _parse_dsstore_dsstore(self, content: bytes) -> tuple[set[str], dict[str, int], set[str]]:
        """Fallback name/size/browsed extraction via the ds_store library (the
        original v1.1.0 path). `browsed_names` are children whose records include
        Finder window/view state -> opened as a folder, so a child .DS_Store is
        expected on the server even if we can't fetch it."""
        names: set[str] = set()
        sizes: dict[str, int] = {}
        browsed: set[str] = set()
        tmp_path: Optional[str] = None
        try:
            fd, tmp_path = tempfile.mkstemp(suffix=".ds_store")
            os.write(fd, content)
            os.close(fd)
            with DSStore.open(tmp_path, "r+") as d:
                for entry in d:
                    n = entry.filename
                    if not (n and self._is_valid_name(n)):
                        continue
                    names.add(n)
                    code = getattr(entry, "code", None)
                    if code in BROWSED_CODES:
                        browsed.add(n)
                    if code in (b"lg1S", b"logS") and isinstance(entry.value, int):
                        sizes[n] = entry.value
        except Exception as e:
            self._log(_c(COLOR_ERR, f"[ERROR] Failed to parse .DS_Store: {e}", self.color))
        finally:
            if tmp_path and os.path.exists(tmp_path):
                os.unlink(tmp_path)
        return names, sizes, browsed

    def _scope_resolve(self, value_path: str) -> Optional[str]:
        """Map a path disclosed inside a record VALUE onto the current web root,
        scope-gated so an auto-queued candidate never leaves the engagement:
          * an absolute http(s) URL is kept only if its host is in scope;
          * a web-relative / rooted path is joined onto the base URL;
          * an absolute filesystem path (/Users/..., /var/www/...) is mapped by its
            basename, then progressively longer tail suffixes, onto the base URL.
        Returns the first in-scope same-host URL, or None."""
        if not value_path:
            return None
        base_host = urlparse(self.url).netloc.lower()
        allowed = {h.lower() for h in self.scope} if self.scope else {base_host}

        if value_path.startswith(("http://", "https://")):
            return value_path if urlparse(value_path).netloc.lower() in allowed else None

        parts = [p for p in value_path.split("/") if p]
        if not parts:
            return None
        # basename first, then progressively longer suffixes; first in-scope wins
        for i in range(len(parts) - 1, -1, -1):
            cu = urljoin(self.url + "/", "/".join(parts[i:]))
            if urlparse(cu).netloc.lower() in allowed:
                return cu
        return None

    def _probe_appledouble(self, url: str) -> tuple[Optional[int], bool]:
        """One ranged GET of an AppleDouble sidecar; True when the body starts with
        the AppleDouble magic (00 05 16 07). Light-touch, opt-in only."""
        try:
            if self.delay:
                time.sleep(self.delay)
            r = self.session.get(url, timeout=self.timeout, allow_redirects=False,
                                 headers={"Range": "bytes=0-7"})
            code = r.status_code
            is_ad = code in (200, 206) and (r.content or b"")[:4] == b"\x00\x05\x16\x07"
            return code, is_ad
        except Exception:
            return None, False

    def _fetch_dsstore(self, base_url: str) -> Optional[bytes]:
        dsstore_url = base_url.rstrip("/") + "/.DS_Store"
        try:
            if self.delay:
                time.sleep(self.delay)
            r = self.session.get(dsstore_url, timeout=self.timeout)
            # a Bud1 file begins \x00\x00\x00\x01Bud1; guard against a 200 HTML
            # "soft 404" / WAF page masquerading as a hit
            if r.status_code == 200 and r.content[:8] == b"\x00\x00\x00\x01Bud1":
                return r.content
        except Exception:
            pass
        return None

    def _probe(self, url: str) -> tuple[str, Optional[int]]:
        """Classify a URL with ONE GET (Range: bytes=0-0, no auto-redirect).
        Returns (kind, status): dir | file | blocked | absent | unknown."""
        try:
            if self.delay:
                time.sleep(self.delay)
            r = self.session.get(url, timeout=self.timeout, allow_redirects=False,
                                  headers={"Range": "bytes=0-0"}, stream=True)
            code = r.status_code
            loc = r.headers.get("Location", "")
            r.close()
            if code in (301, 302, 307, 308):
                # a redirect that only appends a trailing slash is Apache/nginx
                # DirectorySlash -> it is a directory
                path = urlparse(url).path
                loc_path = urlparse(loc).path.rstrip("/")
                if any(h in loc_path for h in self.ERROR_ROUTE_HINTS):
                    return "blocked", code      # front-controller error/login route, NOT a directory
                if loc.rstrip("/").endswith(path.rstrip("/")) and loc.endswith("/"):
                    return "dir", code
                return "unknown", code          # some other redirect (canonical host, etc.)
            if code in (200, 206):
                return "file", code
            if code in (401, 403, 405, 423, 429, 451):
                return "blocked", code          # exists but gated/edge-blocked
            if code == 404:
                return "absent", code
            return "unknown", code
        except Exception:
            return "unknown", None

    def _download_file(self, url: str, local_path: str) -> bool:
        try:
            if self.delay:
                time.sleep(self.delay)
            r = self.session.get(url, stream=True, timeout=self.timeout)
            if r.status_code in (200, 206):
                os.makedirs(os.path.dirname(local_path), exist_ok=True)
                with open(local_path, "wb") as f:
                    for chunk in r.iter_content(chunk_size=8192):
                        f.write(chunk)
                return True
        except Exception as e:
            self._log(_c(COLOR_ERR, f"[ERROR] Download failed {url}: {e}", self.color))
        return False

    # -- core scanning --

    def _classify_entries(self, base_url: str, names: set[str], browsed: set[str]):
        """For every name: fetch its .DS_Store (dir -> recurse); else probe once.
        NOTHING is dropped — an unreachable name is still returned, tagged."""
        dirs_with_ds: list[tuple[str, bytes]] = []
        other: list[tuple[str, str, Optional[int]]] = []   # (name, kind, status)

        def probe(name: str):
            entry_url = urljoin(base_url + "/", name)
            ds_content = self._fetch_dsstore(entry_url)
            if ds_content is not None:
                return ("dir_ds", name, ds_content, 200)
            kind, status = self._probe(entry_url)
            return (kind, name, None, status)

        with ThreadPoolExecutor(max_workers=self.threads) as pool:
            futures = {pool.submit(probe, n): n for n in sorted(names)}
            for future in as_completed(futures):
                kind, name, content, status = future.result()
                if kind == "dir_ds":
                    dirs_with_ds.append((name, content))
                else:
                    other.append((name, kind, status))

        dirs_with_ds.sort(key=lambda x: x[0])
        other.sort()
        return dirs_with_ds, other

    def _scan_dir(self, rel_path: str, ds_content: bytes, depth: int) -> None:
        if rel_path in self.scanned_dirs:
            return
        if self.max_depth > 0 and depth > self.max_depth:
            return

        self.scanned_dirs.add(rel_path)
        base_url = self.url if not rel_path else urljoin(self.url + "/", rel_path)
        indent = "  " * depth

        display_path = rel_path + "/" if rel_path else "/"
        self._log(f"{indent}{_c(COLOR_DIR, f'[DIR] {display_path}', self.color)}")
        self.result.entries.append(Entry(path=display_path, is_dir=True, url=base_url + "/", kind="dir"))

        if self.download and rel_path:
            os.makedirs(os.path.join(self.download_dir, rel_path), exist_ok=True)

        names, sizes, browsed, disc = self._parse_dsstore(ds_content)

        dirs_with_ds: list[tuple[str, bytes]] = []
        if names:
            dirs_with_ds, other = self._classify_entries(base_url, names, browsed)

            for name, kind, status in other:
                rel = f"{rel_path}/{name}" if rel_path else name
                u = urljoin(base_url + "/", name)
                is_browsed = name in browsed
                e = Entry(path=rel, is_dir=(kind in ("dir", "dir_nods")), url=u,
                          kind=("dir_nods" if kind == "dir" else kind),
                          status=status, browsed=is_browsed, size=sizes.get(name),
                          date=(disc.dates.get(name) if disc is not None else None))

                if kind == "file":
                    self._log(f"{indent}  {_c(COLOR_FILE, f'[FILE] {rel}  ({status})', self.color)}")
                    if self.download:
                        lp = os.path.join(self.download_dir, rel)
                        if self._download_file(u, lp):
                            e.downloaded = True
                            self._log(f"{indent}  {_c(COLOR_DL, f'[DOWNLOAD] {rel}', self.color)}")
                elif kind == "dir":
                    self._log(f"{indent}  {_c(COLOR_DIR, f'[DIR] {rel}/ (no .DS_Store)', self.color)}")
                elif is_browsed:
                    # disclosed, Finder-opened, but its .DS_Store was not reachable here
                    self._log(f"{indent}  {_c(COLOR_HI, f'[HIGH-VALUE] {rel}  '
                                              f'(opened in Finder, .DS_Store unreachable: {kind} {status}) '
                                              f'-> retry via origin/no-WAF', self.color)}")
                else:
                    self._log(f"{indent}  {_c(COLOR_INFO, f'[NAME] {rel}  ({kind} {status})', self.color)}")

                self.result.entries.append(e)

        # value-level disclosure: comments, decoded alias/bookmark paths, plist
        # strings, dates -- plus NEW fetch targets auto-queued from those values.
        if disc is not None:
            self._emit_disclosure(rel_path, display_path, indent, disc)

        # opt-in: probe AppleDouble sidecars (._<name>) for each discovered name
        if self.appledouble and names:
            self._scan_appledoubles(rel_path, base_url, names, indent)

        for name, content in dirs_with_ds:
            dir_rel = f"{rel_path}/{name}" if rel_path else name
            self._scan_dir(dir_rel, content, depth + 1)

    def _emit_disclosure(self, rel_path: str, display_path: str, indent: str, disc) -> None:
        """Record every decoded value and auto-queue scope-gated fetch candidates."""
        for c in disc.comments:
            self.result.comments.append({"dir": display_path, **c})
            msg = f"[COMMENT] {c['name']} ({c['code']}): {c['text']}"
            self._log(f"{indent}  {_c(COLOR_HI, msg, self.color)}")
        for p in disc.paths:
            self.result.value_paths.append({"dir": display_path, **p})
            msg = (f"[PATH] {p['source']} -> {p.get('path')}  "
                   f"user={p.get('username')} vol={p.get('volume')}")
            self._log(f"{indent}  {_c(COLOR_HI, msg, self.color)}")
        self.result.plist_strings.extend(disc.plist_strings)
        self.result.dates.update(
            {(f"{rel_path}/{k}" if rel_path else k): v for k, v in disc.dates.items()})

        # turn a disclosed path into a retrieved file: classify (and, with -d,
        # mirror) each NEW candidate not already a known sibling name.
        for t in disc.new_fetch_targets:
            cand = t["path"]
            cu = self._scope_resolve(cand)       # map onto the web root, or skip
            if cu is None:
                continue
            kind, status = self._probe(cu)
            e = Entry(path=cand, is_dir=False, url=cu, kind=kind, status=status,
                      candidate=True, source_code=t["source"])
            if kind == "file" and self.download:
                e.downloaded = self._download_file(
                    cu, os.path.join(self.download_dir, t["basename"]))
            self.result.entries.append(e)
            msg = f"[CANDIDATE {kind} {status}] {cand}  (from {t['source']})"
            self._log(f"{indent}  {_c(COLOR_DL, msg, self.color)}")

    def _scan_appledoubles(self, rel_path: str, base_url: str, names: set, indent: str) -> None:
        for name in sorted(names):
            adu = urljoin(base_url + "/", "._" + name)
            status, is_ad = self._probe_appledouble(adu)
            if not is_ad:
                continue
            rel = f"{rel_path}/._{name}" if rel_path else f"._{name}"
            e = Entry(path=rel, is_dir=False, url=adu, kind="file", status=status,
                      candidate=True, source_code="appledouble")
            if self.download:
                e.downloaded = self._download_file(adu, os.path.join(self.download_dir, rel))
            self.result.entries.append(e)
            msg = f"[APPLEDOUBLE {status}] {rel}  (sidecar may carry the data fork)"
            self._log(f"{indent}  {_c(COLOR_DL, msg, self.color)}")

    def scan(self) -> ScanResult:
        self._log(_c(COLOR_INFO, f"[INFO] Scanning {self.url}", self.color))
        self._log(_c(COLOR_INFO, "[INFO] Fetching root .DS_Store...", self.color))

        root_content = self._fetch_dsstore(self.url)
        if root_content is None:
            msg = f"[ERROR] No .DS_Store found at {self.url}/.DS_Store"
            if self.json_output:
                print(json.dumps({"error": msg}))
            else:
                print(_c(COLOR_ERR, msg, self.color))
            sys.exit(1)

        self._log(_c(COLOR_INFO, "[INFO] Root .DS_Store found! Starting recursive scan...\n", self.color))

        if self.download:
            os.makedirs(self.download_dir, exist_ok=True)
            self._log(_c(COLOR_INFO, f"[INFO] Downloading to: {self.download_dir}/", self.color))

        self._scan_dir("", root_content, depth=0)

        if self.json_output:
            print(json.dumps(self.result.to_dict(), indent=2))
        else:
            self._log(f"\n{'=' * 60}")
            self._log("[SUMMARY]")
            self._log(f"  Directories:            {len(self.result.dirs)}")
            self._log(f"  Files:                  {len(self.result.files)}")
            self._log(f"  Disclosed but unreached:{len(self.result.unreached)}")
            candidates = [e for e in self.result.entries if e.candidate]
            if self.result.comments or self.result.value_paths or candidates:
                self._log(f"  Comments disclosed:     {len(self.result.comments)}")
                self._log(f"  Value paths disclosed:  {len(self.result.value_paths)}")
                self._log(f"  Fetch candidates:       {len(candidates)}")
            hv = self.result.high_value
            if hv:
                self._log(_c(COLOR_HI, f"  High-value (browsed, .DS_Store not recovered): {len(hv)}", self.color))
                for e in hv:
                    self._log(_c(COLOR_HI, f"      {e.path}  -> {e.url}/.DS_Store  (retry via origin)", self.color))
            if self.records:
                self._dump_records()
            if self.download:
                self._log(f"  Downloaded to: {self.download_dir}/")
            self._log("=" * 60)

    def _dump_records(self) -> None:
        """Verbose (-R/--records) dump of every decoded record VALUE."""
        self._log(f"\n{'-' * 60}\n[RECORD VALUES]")
        for c in self.result.comments:
            self._log(_c(COLOR_HI, f"  comment  {c.get('dir')}{c['name']} ({c['code']}): {c['text']}", self.color))
        for p in self.result.value_paths:
            self._log(_c(COLOR_HI, f"  path     {p['source']} -> {p.get('path')}  "
                                   f"user={p.get('username')} vol={p.get('volume')}", self.color))
        for s in self.result.plist_strings:
            self._log(_c(COLOR_INFO, f"  plist    {s.get('name')} [{s.get('key')}] = {s.get('value')}", self.color))
        for e in self.result.entries:
            if e.size is not None:
                self._log(_c(COLOR_INFO, f"  size     {e.path}: {e.size} B", self.color))
        for path, iso in self.result.dates.items():
            self._log(_c(COLOR_INFO, f"  date     {path}: {iso}", self.color))

        return self.result


def main() -> None:
    parser = argparse.ArgumentParser(
        description="  dsstore-tree — discover files and directories via exposed .DS_Store files.",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    parser.add_argument("-u", "--url", required=True, help="Base URL to scan (e.g., https://example.com)")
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
                        help="Print every record VALUE (comments, decoded background paths, sizes, dates)")
    parser.add_argument("--scope", action="append", default=[], metavar="HOST",
                        help="Restrict auto-queued fetch candidates to these hosts (repeatable)")
    parser.add_argument("--appledouble", action="store_true",
                        help="Also probe ._<name> (AppleDouble sidecar) for each discovered name (light-touch)")

    args = parser.parse_args()

    use_color = sys.stdout.isatty() and not args.no_color and not args.json_output
    if not args.quiet and not args.json_output:
        print(BANNER)

    headers: dict[str, str] = {}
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
    )

    result = scanner.scan()

    if args.output:
        with open(args.output, "w") as f:
            json.dump(result.to_dict(), f, indent=2)
        if not args.quiet:
            print(f"[INFO] Results written to {args.output}")


if __name__ == "__main__":
    main()
