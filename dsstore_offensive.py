#!/usr/bin/env python3
"""dsstore_offensive — value-level extraction from .DS_Store (Bud1) files.

This is the module proposed for dsstore-tree.  Where the current tool extracts
only sibling *names*, this reads every record VALUE and surfaces the offensive
payload: Spotlight comments (cmmt/extn/GRP0), filesystem PATHS + usernames +
volume names embedded in background-image Alias/Bookmark records (pict / pBBk /
pBB0 via BKGD=PctB), strings hidden in the view plists (bwsp/icvp/lsvp), and the
per-item size/date recon signals (lg1S/ph1S, moDD/modD).

Dependency-light:  mac_alias is used when present (authoritative path decode),
otherwise a dependency-free byte-scan fallback recovers the same path strings.
plistlib is stdlib.  No network, no filesystem writes.

Primary sources: al45tair/ds_store (buddy.py/store.py), al45tair/mac_alias
(bookmark.py kBookmark* keys, alias.py TAG_* records), Wim Lewis DSStoreFormat.pod.
"""
from __future__ import annotations

import datetime
import plistlib
import re
import struct
from dataclasses import dataclass, field
from typing import Optional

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

# structure ids whose presence on a child predicts a child .DS_Store (folder opened)
BROWSED_CODES = {b"bwsp", b"vSrn", b"vstl", b"dscl", b"lsvp", b"lsvP", b"lsvC",
                 b"lsv1", b"lsv2", b"icvp", b"icvo", b"icvt", b"fwi0", b"BKGD",
                 b"ICVO", b"LSVO", b"pBBk", b"pBB0", b"lsvo", b"icgo", b"icsp"}

# structure ids that may carry a free-text / path string value
TEXT_CODES = {b"cmmt", b"extn", b"GRP0"}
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
    browsed: list = field(default_factory=list)        # names opened as a folder
    new_fetch_targets: list = field(default_factory=list)  # {path, basename, source, name}


# ---------------------------------------------------------------------------
# Low-level Bud1 / B-tree walk (self-contained; mirrors dsparse.py)
# ---------------------------------------------------------------------------

def parse_records(data: bytes) -> list[Record]:
    """Return every record in the .DS_Store as a Record. Never raises on an
    unknown structure id (only on an unknown *data type*, whose length is
    unknowable). Trusts the file's own typecode field — NOT a spec table (the
    spec mislabels moDD/modD as 'dutc' but Finder writes them as 'blob')."""
    if data[:8] != b"\x00\x00\x00\x01Bud1":
        raise ValueError("not a Bud1 .DS_Store")
    magic1, magic2, offset, size, offset2, _unk = struct.unpack_from(">I4sIII16s", data, 0)
    BASE = 4

    def u32(off):
        return struct.unpack_from(">I", data, off)[0]

    # root/directory block
    pos = BASE + offset
    blk_count = u32(pos); pos += 4
    pos += 4  # unknown2
    offsets = []
    to_read = (blk_count + 255) & ~255
    for _ in range(to_read):
        offsets.append(u32(pos)); pos += 4
    offsets = offsets[:blk_count]
    toc_count = u32(pos); pos += 4
    toc = {}
    for _ in range(toc_count):
        nlen = data[pos]; pos += 1
        name = data[pos:pos + nlen]; pos += nlen
        toc[name] = u32(pos); pos += 4

    def block_off(num):
        a = offsets[num]
        return (a & ~0x1F) + BASE

    dsdb = block_off(toc[b"DSDB"])
    rootnode = u32(dsdb)

    records: list[Record] = []

    def read_record(off):
        start = off
        nlen = struct.unpack_from(">I", data, off)[0]; off += 4
        filename = data[off:off + 2 * nlen].decode("utf-16be"); off += 2 * nlen
        code = data[off:off + 4]; off += 4
        typ = data[off:off + 4]; off += 4
        value, note, off = decode_value(code, typ, data, off)
        return Record(filename, code.decode("latin-1"), typ.decode("latin-1"),
                      value, note), off

    def walk(num):
        off = block_off(num)
        nxt = struct.unpack_from(">I", data, off)[0]; off += 4
        count = struct.unpack_from(">I", data, off)[0]; off += 4
        if nxt:
            for _ in range(count):
                ptr = struct.unpack_from(">I", data, off)[0]; off += 4
                walk(ptr)
                rec, off = read_record(off)
                records.append(rec)
            walk(nxt)
        else:
            for _ in range(count):
                rec, off = read_record(off)
                records.append(rec)

    walk(rootnode)
    return records


def decode_value(code, typ, data, off):
    if typ == b"bool":
        return bool(data[off]), None, off + 1
    if typ in (b"long", b"shor"):
        return struct.unpack_from(">I", data, off)[0], None, off + 4
    if typ == b"type":
        return data[off:off + 4].decode("latin-1"), None, off + 4
    if typ in (b"comp", b"dutc"):
        v = struct.unpack_from(">Q", data, off)[0]
        note = "dutc 1/65536s since 1904" if typ == b"dutc" else None
        return v, note, off + 8
    if typ == b"ustr":
        vlen = struct.unpack_from(">I", data, off)[0]; off += 4
        s = data[off:off + 2 * vlen].decode("utf-16be")
        return s, "utf-16be", off + 2 * vlen
    if typ == b"blob":
        vlen = struct.unpack_from(">I", data, off)[0]; off += 4
        raw = data[off:off + vlen]
        return decode_blob(code, bytes(raw)), None, off + vlen
    raise ValueError("unknown data type %r" % typ)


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
    for order in ("<d", ">d"):
        try:
            val = struct.unpack(order, b8)[0]
        except Exception:
            continue
        if -300_000_000 < val < 1_100_000_000:
            try:
                iso = datetime.datetime.fromtimestamp(
                    val + MAC_EPOCH_OFFSET, datetime.timezone.utc
                ).strftime("%Y-%m-%d %H:%M:%S UTC")
            except Exception:
                iso = None
            return val + MAC_EPOCH_OFFSET, iso
    return None, b8.hex()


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
                vp = getattr(al.volume, "posix_path", None)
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
    def walk(node, keypath):
        if isinstance(node, dict):
            for k, v in node.items():
                walk(v, keypath + [str(k)])
        elif isinstance(node, (list, tuple)):
            for v in node:
                walk(v, keypath)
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
    walk(plist, [])


# ---------------------------------------------------------------------------
# Top-level: records -> offensive Disclosure
# ---------------------------------------------------------------------------

def analyse(records: list[Record], known_names: Optional[set] = None) -> Disclosure:
    known_names = {n.lower() for n in (known_names or set())}
    d = Disclosure()
    logical = {}
    physical = {}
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
        # sizes
        if r.code in ("lg1S", "logS") and isinstance(r.value, int):
            logical[r.filename] = r.value
        if r.code in ("ph1S", "phyS") and isinstance(r.value, int):
            physical[r.filename] = r.value
        # dates
        if r.code in ("moDD", "modD") and isinstance(r.value, dict) and r.value.get("iso"):
            d.dates[r.filename] = r.value["iso"]
        # browsed
        if codeb in BROWSED_CODES and r.filename not in d.browsed:
            d.browsed.append(r.filename)
    for n in set(list(logical) + list(physical)):
        d.sizes[n] = {"logical": logical.get(n), "physical": physical.get(n)}

    # new fetch targets: any path/basename not already a known sibling name
    def consider(path, source, name):
        if not path:
            return
        base = path.rstrip("/").split("/")[-1]
        if base and base.lower() not in known_names:
            d.new_fetch_targets.append({"path": path, "basename": base,
                                        "source": source, "record_name": name})
    for p in d.paths:
        for ap in (p.get("all_paths") or [p.get("path")]):
            consider(ap, p["source"], p["name"])
    for s in d.plist_strings:
        if isinstance(s.get("value"), str) and s["value"].startswith("/"):
            consider(s["value"], s["code"], s["name"])
    # comments can name files too (e.g. "mirror at /path/x.bak")
    for c in d.comments:
        for m in re.finditer(r"(/[\w./\-]+)", c["text"]):
            consider(m.group(1), c["code"], c["name"])
    return d


def analyse_bytes(data: bytes, known_names=None) -> Disclosure:
    return analyse(parse_records(data), known_names)
