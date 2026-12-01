#!/usr/bin/env python3
"""dsstore_offensive — value-level extraction from .DS_Store (Bud1) files.

Reads every record VALUE, not just the sibling names, and turns it into things a
tester can act on:

  * put-back records (ptbL / ptbN): the absolute path a file had before it went
    through the Trash — local username, project location — and its former name,
    which is often a second real filename in the same directory;
  * directory evidence: which names are directories, and which were opened as
    their own Finder window (those usually carry their own .DS_Store);
  * per-directory sizes (lg1S / ph1S / logS / phyS) and modification dates
    (moDD / modD, both on-disk encodings);
  * Spotlight comments (cmmt), background-image Alias/Bookmark paths
    (pict / pBBk / pBB0) and strings inside the view plists;
  * which Finder generation wrote the file.

Record semantics and prevalence figures quoted in the comments come from a
survey of several thousand Finder-written files with git ground truth; see the
README. Parsing is delegated to dsstore_bud1 (bounds-checked, with salvage for
damaged files). mac_alias is used for exact alias decoding when installed,
otherwise a dependency-free byte scan recovers the same path strings.
"""
from __future__ import annotations

import datetime
import plistlib
import re
import struct
from dataclasses import dataclass, field
from typing import Optional

import dsstore_bud1 as bud1

MAC_EPOCH_OFFSET = 978307200  # 1970->2001 seconds (CFAbsoluteTime base)

# --- Bookmark TOC keys we care about (mac_alias/bookmark.py) ---
BMK_PATH = 0x1004          # array of POSIX path components  <-- the prize
BMK_CNID_PATH = 0x1005     # array of CNIDs (ints)
BMK_URL = 0x1003
BMK_FILE_NAME = 0x1020
BMK_VOLUME_PATH = 0x2002
BMK_VOLUME_URL = 0x2005
BMK_VOLUME_NAME = 0x2010
BMK_USER_NAME = 0xC011     # user that created the bookmark  <-- username leak
BMK_FILE_CREATION = 0x1040

MAC_1904_OFFSET = 2082844800   # 1904 -> 1970 seconds ('dutc' base)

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
# Every id that was directory-only against git ground truth: 31,514 names
# predicted, 14 wrong (precision 99.96%), 86% of all directories found.
DIR_CODES = WINDOW_CODES | LISTED_CODES
# Seen on regular files only.
FILE_CODES = {b"info"}
BROWSED_CODES = WINDOW_CODES            # historical name, used by dsstore_tree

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
# Records: structure from dsstore_bud1, values decoded here
# ---------------------------------------------------------------------------

def parse(data: bytes):
    """Return (records, info). `info["mode"]` is "btree" for a clean walk and
    "salvaged" when the file was damaged and records were recovered by carving.
    Raises ValueError when `data` is not a Bud1 file at all."""
    try:
        raw, info = bud1.load(data)
    except bud1.ParseError as e:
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


def parse_records(data: bytes) -> list[Record]:
    """Every record in the .DS_Store. The data type is taken from the file, never
    from a table: the same structure id is stored with different types by
    different macOS versions (moDD/modD are 'dutc' up to 10.13 and an 8-byte
    'blob' from 10.14)."""
    return parse(data)[0]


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
# Alias / Bookmark path extraction — the offensive core of section B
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
# Plist string mining — do bwsp/icvp/lsvp ever carry paths/urls?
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
# Top-level: records -> offensive Disclosure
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
    for n in set(list(logical) + list(physical)):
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


def analyse_bytes(data: bytes, known_names=None) -> Disclosure:
    records, info = parse(data)
    return analyse(records, known_names, info)
