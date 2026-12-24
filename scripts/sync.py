#!/usr/bin/env python3
"""
Sync r/source/<Name> -> r/clash/<Name>.yaml, r/loon/<Name>.list, r/quanx/<Name>.list,
regenerate icon/icon.json, and rewrite self-repo URLs in c/* for 1:1 repo portability.
Zero third-party dependencies (Python 3.9+ stdlib only).
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parent.parent
SOURCE_DIR = ROOT / "r" / "source"
CLASH_DIR = ROOT / "r" / "clash"
LOON_DIR = ROOT / "r" / "loon"
QUANX_DIR = ROOT / "r" / "quanx"
ICON_DIR = ROOT / "icon"
CONFIG_DIR = ROOT / "c"

UA = "Mozilla/5.0 (compatible; Google-Agent; +https://developers.google.com/crawling/docs/crawlers-fetchers/google-agent)"

TYPE_NORMALIZE = {
    "DOMAIN": "DOMAIN",
    "HOST": "DOMAIN",
    "DOMAIN-SUFFIX": "DOMAIN-SUFFIX",
    "HOST-SUFFIX": "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD": "DOMAIN-KEYWORD",
    "HOST-KEYWORD": "DOMAIN-KEYWORD",
    "IP-CIDR": "IP-CIDR",
    "IP-CIDR6": "IP-CIDR6",
    "IP6-CIDR": "IP-CIDR6",
    "IP-ASN": "IP-ASN",
    "PROCESS-NAME": "PROCESS-NAME",
    "USER-AGENT": "USER-AGENT",
}

TYPE_ORDER = {
    "DOMAIN": 0,
    "DOMAIN-SUFFIX": 1,
    "DOMAIN-KEYWORD": 2,
    "IP-CIDR": 3,
    "IP-CIDR6": 4,
    "IP-ASN": 5,
    "PROCESS-NAME": 6,
    "USER-AGENT": 7,
}

CLASH_TYPES = {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "IP-CIDR", "IP-CIDR6", "IP-ASN", "PROCESS-NAME"}
LOON_TYPES = {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "IP-CIDR", "IP-CIDR6", "IP-ASN", "USER-AGENT"}
QUANX_TYPES = {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "IP-CIDR", "IP-CIDR6", "IP-ASN", "USER-AGENT"}

QUANX_MAP = {
    "DOMAIN": "HOST",
    "DOMAIN-SUFFIX": "HOST-SUFFIX",
    "DOMAIN-KEYWORD": "HOST-KEYWORD",
    "IP-CIDR": "IP-CIDR",
    "IP-CIDR6": "IP6-CIDR",
    "IP-ASN": "IP-ASN",
    "USER-AGENT": "USER-AGENT",
}

DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$")
UNSPECIFIED_V4 = ipaddress.ip_network("0.0.0.0/8")


def to_raw_url(url: str) -> str:
    return re.sub(
        r"^https://github\.com/([^/]+/[^/]+)/blob/(.+)$",
        r"https://raw.githubusercontent.com/\1/\2",
        url.strip(),
    )


def fetch_url(url: str) -> str:
    raw = to_raw_url(url)
    if shutil.which("curl"):
        res = subprocess.run(
            ["curl", "-fsSL", "--compressed", "--retry", "3", "--retry-delay", "2", "--max-time", "60", "-A", UA, raw],
            capture_output=True,
            check=False,
        )
        if res.returncode != 0:
            raise RuntimeError(f"curl exit {res.returncode}: {res.stderr.decode('utf-8', 'replace').strip()}")
        return res.stdout.decode("utf-8", errors="replace")
    import gzip, time
    last_err: Exception | None = None
    for attempt in range(3):
        try:
            req = urllib.request.Request(raw, headers={"User-Agent": UA, "Accept-Encoding": "gzip"})
            with urllib.request.urlopen(req, timeout=60) as resp:
                data = resp.read()
                if resp.headers.get("Content-Encoding", "").lower() == "gzip":
                    data = gzip.decompress(data)
                return data.decode("utf-8", errors="replace")
        except Exception as exc:
            last_err = exc
            time.sleep(1.5 * (attempt + 1))
    raise RuntimeError(f"Failed after 3 retries: {last_err}")


def parse_rule_line(line: str) -> tuple[str, str, str] | None:
    s = line.strip()
    if not s or s.startswith("#") or s.startswith("//") or s.startswith(";"):
        return None
    if s in ("payload:", "rules:"):
        return None

    if s.startswith("- "):
        s = s[2:].strip()
    if (s.startswith("'") and s.endswith("'")) or (s.startswith('"') and s.endswith('"')):
        s = s[1:-1].strip()
    if not s or s.startswith("#"):
        return None

    if " #" in s:
        s = s.split(" #", 1)[0].strip()

    if "," in s:
        parts = [p.strip() for p in s.split(",")]
        rtype = TYPE_NORMALIZE.get(parts[0].upper())
        if not rtype or len(parts) < 2 or not parts[1]:
            return None
        val = parts[1]
        if rtype in ("DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD"):
            val = val.lower().lstrip(".")
            if not val:
                return None
            return (rtype, val, "")
        if rtype in ("IP-CIDR", "IP-CIDR6"):
            try:
                net = ipaddress.ip_network(val, strict=False)
                rtype = "IP-CIDR6" if net.version == 6 else "IP-CIDR"
                val = str(net)
            except ValueError:
                return None
            return (rtype, val, "no-resolve")
        if rtype == "IP-ASN":
            if not val.isdigit():
                return None
            return (rtype, val, "no-resolve")
        return (rtype, val, "")

    if "/" in s and " " not in s:
        try:
            net = ipaddress.ip_network(s, strict=False)
            rtype = "IP-CIDR6" if net.version == 6 else "IP-CIDR"
            return (rtype, str(net), "no-resolve")
        except ValueError:
            pass

    cand = s.lower()
    if cand.startswith("+."):
        dom = cand[2:]
        if DOMAIN_RE.match(dom):
            return ("DOMAIN-SUFFIX", dom, "")
    elif cand.startswith("."):
        dom = cand[1:]
        if DOMAIN_RE.match(dom):
            return ("DOMAIN-SUFFIX", dom, "")
    elif DOMAIN_RE.match(cand):
        return ("DOMAIN", cand, "")

    return None


def parse_document(text: str, is_sgmodule: bool = False) -> set[tuple[str, str, str]]:
    rules: set[tuple[str, str, str]] = set()
    in_rule_section = not is_sgmodule
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if is_sgmodule and stripped.startswith("[") and stripped.endswith("]"):
            in_rule_section = stripped.lower() == "[rule]"
            continue
        if not in_rule_section:
            continue
        parsed = parse_rule_line(raw_line)
        if parsed:
            rules.add(parsed)
    return rules


def filter_dirty_ips(rules: set[tuple[str, str, str]], name: str) -> set[tuple[str, str, str]]:
    """Strip unspecified 0.0.0.0/8 IP ranges from non-Lan rule sets."""
    if name.lower() == "lan":
        return rules
    cleaned: set[tuple[str, str, str]] = set()
    for t, v, extra in rules:
        if t == "IP-CIDR":
            net = ipaddress.ip_network(v, strict=False)
            if net.subnet_of(UNSPECIFIED_V4):
                continue
        cleaned.add((t, v, extra))
    return cleaned


def converge_subdomains(rules: set[tuple[str, str, str]]) -> set[tuple[str, str, str]]:
    suffixes = {v for t, v, _ in rules if t == "DOMAIN-SUFFIX"}
    result: set[tuple[str, str, str]] = set()
    for t, v, extra in rules:
        if t == "DOMAIN":
            parts = v.split(".")
            if any(".".join(parts[i:]) in suffixes for i in range(len(parts) - 1)):
                continue
        elif t == "DOMAIN-SUFFIX":
            parts = v.split(".")
            if any(".".join(parts[i:]) in suffixes for i in range(1, len(parts) - 1)):
                continue
        result.add((t, v, extra))
    return result


def format_rule(t: str, v: str, extra: str, target: str, name: str) -> str:
    if target == "quanx":
        # Standard 3-field Quantumult X filter syntax: TYPE,VALUE,POLICY (no 'no-resolve')
        qt = QUANX_MAP[t]
        return f"{qt},{v},{name}"
    return f"{t},{v},{extra}" if extra else f"{t},{v}"


def sync_one(source_file: Path, url_cache: dict[str, str]) -> tuple[str, dict[str, int]]:
    name = source_file.stem
    urls: list[str] = []
    manual_includes: set[tuple[str, str, str]] = set()
    manual_excludes: set[tuple[str, str, str]] = set()

    for raw_line in source_file.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("http://") or line.startswith("https://"):
            urls.append(line)
        elif line.startswith("!"):
            p = parse_rule_line(line[1:])
            if p:
                manual_excludes.add(p)
        else:
            p = parse_rule_line(line)
            if p:
                manual_includes.add(p)

    merged: set[tuple[str, str, str]] = set(manual_includes)
    for u in urls:
        merged |= parse_document(url_cache[u], is_sgmodule=u.lower().endswith(".sgmodule"))

    if not merged:
        raise RuntimeError(f"{name}: parsed 0 rules (aborting to prevent empty overwrite)")

    merged -= manual_excludes
    merged = filter_dirty_ips(merged, name)
    merged = converge_subdomains(merged)

    ordered = sorted(merged, key=lambda x: (TYPE_ORDER[x[0]], x[1]))

    clash_lines = [f"  - {format_rule(t, v, e, 'clash', name)}" for t, v, e in ordered if t in CLASH_TYPES]
    loon_lines = [format_rule(t, v, e, "loon", name) for t, v, e in ordered if t in LOON_TYPES]
    quanx_lines = [format_rule(t, v, e, "quanx", name) for t, v, e in ordered if t in QUANX_TYPES]

    CLASH_DIR.mkdir(parents=True, exist_ok=True)
    LOON_DIR.mkdir(parents=True, exist_ok=True)
    QUANX_DIR.mkdir(parents=True, exist_ok=True)

    clash_header = f"# NAME: {name}\n# TOTAL: {len(clash_lines)}\n\npayload:\n"
    loon_header = f"# NAME: {name}\n# TOTAL: {len(loon_lines)}\n\n"
    quanx_header = f"# NAME: {name}\n# TOTAL: {len(quanx_lines)}\n\n"

    (CLASH_DIR / f"{name}.yaml").write_text(clash_header + "\n".join(clash_lines) + "\n", encoding="utf-8")
    (LOON_DIR / f"{name}.list").write_text(loon_header + "\n".join(loon_lines) + "\n", encoding="utf-8")
    (QUANX_DIR / f"{name}.list").write_text(quanx_header + "\n".join(quanx_lines) + "\n", encoding="utf-8")

    return name, {"clash": len(clash_lines), "loon": len(loon_lines), "quanx": len(quanx_lines)}


def sync_icons(repo: str, branch: str) -> int:
    if not ICON_DIR.is_dir():
        return 0
    repo_name = repo.split("/")[-1]
    base = f"https://raw.githubusercontent.com/{repo}/{branch}/icon/"
    files = sorted(f for f in os.listdir(ICON_DIR) if f.lower().endswith(".png"))
    data = {
        "name": f"{repo_name}-icon",
        "description": f"{repo_name} icons",
        "icons": [{"name": n, "url": base + quote(n)} for n in files],
    }
    (ICON_DIR / "icon.json").write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return len(files)


def sync_configs(repo: str, branch: str) -> int:
    """Rewrite self-repo raw/tree URLs inside c/* to match current GITHUB_REPOSITORY/GITHUB_REF_NAME."""
    if not CONFIG_DIR.is_dir():
        return 0
    raw_pat = re.compile(
        r"https://raw\.githubusercontent\.com/[^/\s]+/[^/\s]+/(?:refs/heads/)?[^/\s]+/(r/(?:clash|loon|quanx)/|icon/)"
    )
    tree_pat = re.compile(r"https://github\.com/[^/\s]+/[^/\s]+/tree/[^/\s]+/r\b")
    changed = 0
    for p in sorted(CONFIG_DIR.iterdir()):
        if not p.is_file() or p.name.startswith("."):
            continue
        old = p.read_text(encoding="utf-8")
        new = raw_pat.sub(rf"https://raw.githubusercontent.com/{repo}/{branch}/\1", old)
        new = tree_pat.sub(f"https://github.com/{repo}/tree/{branch}/r", new)
        if new != old:
            p.write_text(new, encoding="utf-8")
            changed += 1
    return changed


def main() -> int:
    repo = os.environ.get("GITHUB_REPOSITORY", "KPP69/v")
    branch = os.environ.get("GITHUB_REF_NAME", "main")

    source_files = sorted(
        p for p in SOURCE_DIR.iterdir()
        if p.is_file() and not p.name.startswith(".") and p.name.lower() != "readme.md"
    )
    if not source_files:
        print("No files in r/source/", file=sys.stderr)
        return 1

    all_urls: list[str] = []
    seen: set[str] = set()
    for sf in source_files:
        for line in sf.read_text(encoding="utf-8").splitlines():
            s = line.strip()
            if (s.startswith("http://") or s.startswith("https://")) and s not in seen:
                seen.add(s)
                all_urls.append(s)

    print(f"Fetching {len(all_urls)} unique upstream URLs across {len(source_files)} rule sets...")
    url_cache: dict[str, str] = {}
    errors: list[str] = []

    def _fetch(u: str) -> tuple[str, str | None, str | None]:
        try:
            return (u, fetch_url(u), None)
        except Exception as exc:
            return (u, None, str(exc))

    with ThreadPoolExecutor(max_workers=6) as pool:
        for u, body, err in pool.map(_fetch, all_urls):
            if err is not None:
                errors.append(f"FETCH ERR {u}: {err}")
            else:
                url_cache[u] = body or ""

    if errors:
        for e in errors:
            print(e, file=sys.stderr)
        return 1

    for sf in source_files:
        name, counts = sync_one(sf, url_cache)
        print(f"  {name:16s} -> clash={counts['clash']:6d} | loon={counts['loon']:6d} | quanx={counts['quanx']:6d}")

    icon_count = sync_icons(repo, branch)
    cfg_changed = sync_configs(repo, branch)
    print(f"Icons synced: {icon_count} -> icon/icon.json | Configs rewritten: {cfg_changed}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
