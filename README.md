# dsstore-tree

Recursively discover files and directories on web servers by parsing exposed `.DS_Store` files.

![dsstore-tree](static/dsstore-tree-demo.png)

## Features

- **Recursive discovery** — follows nested `.DS_Store` files to map full directory trees
- **Every disclosed name is kept** — a name that comes out of a `.DS_Store` is the disclosure, so it is always reported even when the server blocks the follow-up request (`403`/`401`/`405`, or routes that only answer `GET`). Entries are tagged `dir` / `file` / `blocked` / `absent` / `unknown` with the HTTP status.
- **High-value targeting** — a child whose parent `.DS_Store` carries Finder window/view state (`bwsp`, `vSrn`, list-view columns…) was *opened as a folder*, so it almost certainly has its own `.DS_Store`. Such a child is flagged **HIGH-VALUE** even when its `.DS_Store` is blocked here — a cue to retry it via the direct origin / without the WAF.
- **Record-value decoding** — beyond sibling *names*, the record **values** are decoded: Spotlight **comments** (`cmmt`/`extn`/`GRP0`), filesystem **paths** + usernames + volume names embedded in background-image Alias/Bookmark records (`pict`/`pBBk`/`pBB0`), strings hidden in view **plists** (`bwsp`/`icvp`/`lsvp`), and per-item **sizes** (`lg1S`/`ph1S`) and **modification dates** (`moDD`/`modD`, decoded to UTC). Uses a vendored, dependency-light parser (`mac_alias` is used for authoritative path decode when installed, otherwise a dependency-free byte-scan fallback recovers the same strings).
- **Follows disclosed paths** — a path found *inside* a record value (an alias/bookmark path, a comment, a plist string) is treated as a new fetch target: it is mapped onto the current web root, classified with the same single ranged `GET`, and — with `-d` — mirrored. Auto-queued candidates are **scope-gated** (same host by default; `--scope` to allowlist more).
- **Error-route aware** — a `3xx` redirect that lands on a front-controller error/login route (`/oops`, `/403`, `/login`, `/signin`, `/error`…) is classified `blocked`, never mistaken for a directory.
- **Browser User-Agent by default** — the stock `python-requests` UA is challenged or blocked by Cloudflare and most WAFs, which silently zeroes a scan; a real UA is sent by default (`-A` to override).
- **Robust classification** — type is decided with a single ranged `GET` (not `HEAD`, which front controllers often disable or mishandle); directory detection covers `301/302/307/308` trailing-slash redirects. A `200` is only treated as a `.DS_Store` hit when it actually begins with the `Bud1` magic, so soft-404 / WAF pages are not mistaken for data.
- **Concurrent scanning** — parallel HTTP requests, with optional `--delay` for light-touch pacing
- **Download & mirror** — optionally download all discovered files preserving directory structure
- **JSON output** — machine-readable results (`directories`, `files`, `disclosed_but_unreached`, `high_value_targets`, plus the decoded `comments`, `value_paths`, `plist_strings`, `fetch_candidates`, and `dates`)
- **Proxy support** — route through HTTP/SOCKS proxies (e.g., Burp Suite)
- **Custom headers** — add cookies, auth tokens, or any HTTP headers
- **Depth limiting** — control recursion depth
- **Colored output** — visual distinction between files, directories, and status messages

## Installation

Install via `pipx` (recommended):

```
pipx install git+https://github.com/vflame6/dsstore-tree.git
```

Or manually:

```
git clone https://github.com/vflame6/dsstore-tree.git
cd dsstore-tree
pip3 install -r requirements.txt
```

## Usage

```
dsstore-tree -u https://example.com
```

### Options

```
-u, --url URL         Base URL to scan (required)
-d, --download        Download and mirror discovered files
-q, --quiet           Suppress informational output
-j, --json            Output results as JSON
-o, --output FILE     Write JSON results to file
-A, --user-agent UA   Override the default browser User-Agent
-H, --header K:V       Custom header (repeatable)
--proxy URL           HTTP/SOCKS proxy (e.g., http://127.0.0.1:8080)
--threads N           Concurrent requests (default: 10)
--timeout SEC         HTTP timeout in seconds (default: 10)
--delay SEC           Delay between requests (light-touch pacing)
--depth N             Max recursion depth (0 = unlimited)
--records             Print every decoded record VALUE (comments, paths, sizes, dates)
--scope HOST          Restrict auto-queued fetch candidates to these hosts (repeatable)
--appledouble         Also probe ._<name> (AppleDouble sidecar) for each discovered name
--no-color            Disable colored output
```

### Examples

Basic scan:
```
dsstore-tree -u https://target.com
```

Scan through Burp Suite proxy:
```
dsstore-tree -u https://target.com --proxy http://127.0.0.1:8080
```

Download all files and save JSON report:
```
dsstore-tree -u https://target.com -d -o report.json
```

With authentication:
```
dsstore-tree -u https://target.com -H "Cookie: session=abc123"
```

JSON output for piping:
```
dsstore-tree -u https://target.com -j | jq '.files[].path'
```

Show the decoded record values (comments, embedded paths, sizes, dates):
```
dsstore-tree -u https://target.com --records
```

List paths disclosed *inside* records that were then reached as files:
```
dsstore-tree -u https://target.com -j | jq '.fetch_candidates[] | select(.kind=="file") | .url'
```

## About .DS_Store

`.DS_Store` (Desktop Services Store) is a hidden file created by macOS Finder to store folder display preferences (icon positions, view options, etc.). When deployed to web servers accidentally, these files leak the names of files and directories — even those not linked or indexed anywhere.

This is a known information disclosure vulnerability. dsstore-tree automates the exploitation by recursively parsing these files to reconstruct the full directory tree of a web application.

## License

MIT
