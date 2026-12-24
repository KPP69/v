#!/usr/bin/env python3
"""
Sync r/source/<Name> -> r/clash/<Name>.yaml, r/loon/<Name>.list, r/quanx/<Name>.list,
and regenerate icon/icon.json for 1:1 repo portability.
Supports the complete Clash (Mihomo, 33 types), Loon (17 types), and Quantumult X (9 types)
rule-set matrices, including nested logic rules (AND/OR/NOT) and client-specific port syntax.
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

UA = "Mozilla/5.0 (compatible; Google-Agent; +https://developers.google.com/crawling/docs/crawlers-fetchers/google-agent)"

# Canonical internal rule types (36 canonical types covering all 3 clients)
TYPE_NORMALIZE = {
    # Domain
    "DOMAIN": "DOMAIN",
    "HOST": "DOMAIN",
    "DOMAIN-SUFFIX": "DOMAIN-SUFFIX",
    "HOST-SUFFIX": "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD": "DOMAIN-KEYWORD",
    "HOST-KEYWORD": "DOMAIN-KEYWORD",
    "DOMAIN-WILDCARD": "DOMAIN-WILDCARD",
    "HOST-WILDCARD": "DOMAIN-WILDCARD",
    "DOMAIN-REGEX": "DOMAIN-REGEX",
    "GEOSITE": "GEOSITE",
    # Destination IP / Geo / ASN
    "IP-CIDR": "IP-CIDR",
    "IP-CIDR6": "IP-CIDR6",
    "IP6-CIDR": "IP-CIDR6",
    "IP-SUFFIX": "IP-SUFFIX",
    "GEOIP": "GEOIP",
    "IP-ASN": "IP-ASN",
    # Source IP / Geo / ASN
    "SRC-IP-CIDR": "SRC-IP-CIDR",
    "SRC-IP-SUFFIX": "SRC-IP-SUFFIX",
    "SRC-GEOIP": "SRC-GEOIP",
    "SRC-IP-ASN": "SRC-IP-ASN",
    # Ports
    "DST-PORT": "DST-PORT",
    "DEST-PORT": "DST-PORT",
    "SRC-PORT": "SRC-PORT",
    "IN-PORT": "IN-PORT",
    # Network / Protocol / Inbound / OS
    "NETWORK": "NETWORK",
    "PROTOCOL": "PROTOCOL",
    "IN-TYPE": "IN-TYPE",
    "IN-USER": "IN-USER",
    "IN-NAME": "IN-NAME",
    "UID": "UID",
    "DSCP": "DSCP",
    # Process
    "PROCESS-NAME": "PROCESS-NAME",
    "PROCESS-PATH": "PROCESS-PATH",
    "PROCESS-NAME-REGEX": "PROCESS-NAME-REGEX",
    "PROCESS-PATH-REGEX": "PROCESS-PATH-REGEX",
    "PROCESS-NAME-WILDCARD": "PROCESS-NAME-WILDCARD",
    "PROCESS-PATH-WILDCARD": "PROCESS-PATH-WILDCARD",
    # HTTP
    "USER-AGENT": "USER-AGENT",
    "URL-REGEX": "URL-REGEX",
    # Logic
    "AND": "AND",
    "OR": "OR",
    "NOT": "NOT",
}

TYPE_ORDER = {
    "DOMAIN": 0,
    "DOMAIN-SUFFIX": 1,
    "DOMAIN-KEYWORD": 2,
    "DOMAIN-WILDCARD": 3,
    "DOMAIN-REGEX": 4,
    "GEOSITE": 5,
    "IP-CIDR": 6,
    "IP-CIDR6": 7,
    "IP-SUFFIX": 8,
    "GEOIP": 9,
    "IP-ASN": 10,
    "SRC-IP-CIDR": 11,
    "SRC-IP-SUFFIX": 12,
    "SRC-GEOIP": 13,
    "SRC-IP-ASN": 14,
    "DST-PORT": 15,
    "SRC-PORT": 16,
    "IN-PORT": 17,
    "NETWORK": 18,
    "PROTOCOL": 19,
    "IN-TYPE": 20,
    "IN-USER": 21,
    "IN-NAME": 22,
    "UID": 23,
    "DSCP": 24,
    "PROCESS-NAME": 25,
    "PROCESS-PATH": 26,
    "PROCESS-NAME-REGEX": 27,
    "PROCESS-PATH-REGEX": 28,
    "PROCESS-NAME-WILDCARD": 29,
    "PROCESS-PATH-WILDCARD": 30,
    "USER-AGENT": 31,
    "URL-REGEX": 32,
    "AND": 33,
    "OR": 34,
    "NOT": 35,
}

# Full per-client supported rule-type matrices
# Clash (Mihomo behavior: classical) — all 33 supported types
CLASH_MAP = {
    "DOMAIN": "DOMAIN",
    "DOMAIN-SUFFIX": "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD": "DOMAIN-KEYWORD",
    "DOMAIN-WILDCARD": "DOMAIN-WILDCARD",
    "DOMAIN-REGEX": "DOMAIN-REGEX",
    "GEOSITE": "GEOSITE",
    "IP-CIDR": "IP-CIDR",
    "IP-CIDR6": "IP-CIDR6",
    "IP-SUFFIX": "IP-SUFFIX",
    "GEOIP": "GEOIP",
    "IP-ASN": "IP-ASN",
    "SRC-IP-CIDR": "SRC-IP-CIDR",
    "SRC-IP-SUFFIX": "SRC-IP-SUFFIX",
    "SRC-GEOIP": "SRC-GEOIP",
    "SRC-IP-ASN": "SRC-IP-ASN",
    "DST-PORT": "DST-PORT",
    "SRC-PORT": "SRC-PORT",
    "IN-PORT": "IN-PORT",
    "NETWORK": "NETWORK",
    "IN-TYPE": "IN-TYPE",
    "IN-USER": "IN-USER",
    "IN-NAME": "IN-NAME",
    "UID": "UID",
    "DSCP": "DSCP",
    "PROCESS-NAME": "PROCESS-NAME",
    "PROCESS-PATH": "PROCESS-PATH",
    "PROCESS-NAME-REGEX": "PROCESS-NAME-REGEX",
    "PROCESS-PATH-REGEX": "PROCESS-PATH-REGEX",
    "PROCESS-NAME-WILDCARD": "PROCESS-NAME-WILDCARD",
    "PROCESS-PATH-WILDCARD": "PROCESS-PATH-WILDCARD",
    "AND": "AND",
    "OR": "OR",
    "NOT": "NOT",
}

# Loon ([Remote Rule] / [Rule]) — all 17 supported types (PROCESS-PATH maps to Loon's PROCESS-NAME)
LOON_MAP = {
    "DOMAIN": "DOMAIN",
    "DOMAIN-SUFFIX": "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD": "DOMAIN-KEYWORD",
    "DOMAIN-WILDCARD": "DOMAIN-WILDCARD",
    "IP-CIDR": "IP-CIDR",
    "IP-CIDR6": "IP-CIDR6",
    "GEOIP": "GEOIP",
    "IP-ASN": "IP-ASN",
    "DST-PORT": "DEST-PORT",
    "SRC-PORT": "SRC-PORT",
    "PROTOCOL": "PROTOCOL",
    "PROCESS-NAME": "PROCESS-NAME",
    "PROCESS-PATH": "PROCESS-NAME",
    "USER-AGENT": "USER-AGENT",
    "URL-REGEX": "URL-REGEX",
    "AND": "AND",
    "OR": "OR",
    "NOT": "NOT",
}

# Quantumult X ([filter_remote] / [filter_local]) — all 9 supported types
QUANX_MAP = {
    "DOMAIN": "HOST",
    "DOMAIN-SUFFIX": "HOST-SUFFIX",
    "DOMAIN-KEYWORD": "HOST-KEYWORD",
    "DOMAIN-WILDCARD": "HOST-WILDCARD",
    "IP-CIDR": "IP-CIDR",
    "IP-CIDR6": "IP6-CIDR",
    "GEOIP": "GEOIP",
    "IP-ASN": "IP-ASN",
    "USER-AGENT": "USER-AGENT",
}

LOGIC_TYPES = frozenset(("AND", "OR", "NOT"))
DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$")
PORT_SIMPLE_RE = re.compile(r"^\d+(?:-\d+)?$")
PORT_SLASH_RE = re.compile(r"^\d+(?:-\d+)?(?:/\d+(?:-\d+)?)+$")
PORT_CMP_RE = re.compile(r"^(?:>=|<=|>|<|=)\s*\d+$")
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
    import gzip
    import time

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


def _extract_balanced_parens(s: str) -> str | None:
    """Extract the leading balanced '(...)' group from s, or None if malformed."""
    s = s.strip()
    if not s.startswith("("):
        return None
    depth = 0
    in_quote: str | None = None
    for idx, ch in enumerate(s):
        if in_quote:
            if ch == in_quote:
                in_quote = None
            continue
        if ch in ("'", '"'):
            in_quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return s[: idx + 1]
    return None


def _split_top_level_commas(s: str) -> list[str]:
    """Split s by commas at parenthesis depth 0."""
    items: list[str] = []
    depth = 0
    in_quote: str | None = None
    start = 0
    for idx, ch in enumerate(s):
        if in_quote:
            if ch == in_quote:
                in_quote = None
            continue
        if ch in ("'", '"'):
            in_quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "," and depth == 0:
            items.append(s[start:idx].strip())
            start = idx + 1
    tail = s[start:].strip()
    if tail:
        items.append(tail)
    return items


def _parse_logic_rule(rtype: str, rest: str) -> tuple[str, str, str] | None:
    """Parse AND/OR/NOT logic rule into canonical form."""
    outer = _extract_balanced_parens(rest)
    if not outer or len(outer) < 4:
        return None
    inner = outer[1:-1].strip()
    raw_subs = _split_top_level_commas(inner)
    if not raw_subs:
        return None
    if rtype == "NOT" and len(raw_subs) != 1:
        return None

    canonical_subs: list[str] = []
    for sub in raw_subs:
        if not (sub.startswith("(") and sub.endswith(")")):
            return None
        parsed = parse_rule_line(sub[1:-1].strip())
        if not parsed:
            return None
        st, sv, se = parsed
        canonical_subs.append(f"({st},{sv},{se})" if se else f"({st},{sv})")

    return (rtype, f"({','.join(canonical_subs)})", "")


def _format_logic_expr(expr: str, target: str) -> str | None:
    """Recursively render canonical logic expression for target client, or None if any sub-rule is unsupported."""
    if not (expr.startswith("(") and expr.endswith(")")):
        return None
    raw_subs = _split_top_level_commas(expr[1:-1].strip())
    if not raw_subs:
        return None

    rendered: list[str] = []
    for sub in raw_subs:
        if not (sub.startswith("(") and sub.endswith(")")):
            return None
        parsed = parse_rule_line(sub[1:-1].strip())
        if not parsed:
            return None
        st, sv, se = parsed
        formatted = format_rule(st, sv, se, target, "")
        if not formatted:
            return None
        rendered.append(f"({formatted})")

    return f"({','.join(rendered)})"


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
        head, rest = s.split(",", 1)
        rtype = TYPE_NORMALIZE.get(head.strip().upper())
        if not rtype:
            return None

        if rtype in LOGIC_TYPES:
            return _parse_logic_rule(rtype, rest)

        parts = [p.strip() for p in s.split(",")]
        if len(parts) < 2 or not parts[1]:
            return None
        val = parts[1]
        has_no_resolve = any(p.lower() == "no-resolve" for p in parts[2:])

        if rtype in ("DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD"):
            val = val.lower().lstrip(".")
            return (rtype, val, "") if val else None
        if rtype == "DOMAIN-WILDCARD":
            return (rtype, val.lower(), "")
        if rtype in ("IP-CIDR", "IP-CIDR6", "SRC-IP-CIDR"):
            try:
                net = ipaddress.ip_network(val, strict=False)
                if rtype != "SRC-IP-CIDR":
                    rtype = "IP-CIDR6" if net.version == 6 else "IP-CIDR"
                val = str(net)
            except ValueError:
                return None
            return (rtype, val, "" if rtype == "SRC-IP-CIDR" else "no-resolve")
        if rtype in ("IP-SUFFIX", "SRC-IP-SUFFIX"):
            try:
                iface = ipaddress.ip_interface(val)
                val = str(iface)
            except ValueError:
                return None
            return (rtype, val, "no-resolve" if (rtype == "IP-SUFFIX" and has_no_resolve) else "")
        if rtype in ("GEOIP", "SRC-GEOIP"):
            return (rtype, val.upper(), "no-resolve" if (rtype == "GEOIP" and has_no_resolve) else "")
        if rtype in ("IP-ASN", "SRC-IP-ASN"):
            if not val.isdigit():
                return None
            return (rtype, val, "no-resolve" if rtype == "IP-ASN" else "")
        if rtype in ("DST-PORT", "SRC-PORT"):
            if PORT_SIMPLE_RE.match(val) or PORT_SLASH_RE.match(val):
                return (rtype, val, "")
            if PORT_CMP_RE.match(val):
                return (rtype, re.sub(r"\s+", "", val), "")
            return None
        if rtype == "IN-PORT":
            return (rtype, val, "") if (PORT_SIMPLE_RE.match(val) or PORT_SLASH_RE.match(val)) else None
        if rtype in ("UID", "DSCP"):
            return (rtype, val, "") if val.isdigit() else None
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


def format_yaml_item(rule: str) -> str:
    if any(ch in rule for ch in (": ", " #", "'", '"', "*", "?", "[", "]", "{", "}", "(", ")")) or rule[0] in (
        "&",
        "!",
        "%",
        "@",
        "`",
    ):
        escaped = rule.replace("'", "''")
        return f"  - '{escaped}'"
    return f"  - {rule}"


def format_rule(t: str, v: str, extra: str, target: str, name: str) -> str | None:
    if target == "quanx":
        qt = QUANX_MAP.get(t)
        if not qt:
            return None
        return f"{qt},{v},{name}"

    if target == "loon":
        lt = LOON_MAP.get(t)
        if not lt:
            return None
        if t in ("DST-PORT", "SRC-PORT") and PORT_SLASH_RE.match(v):
            return None
        if t in LOGIC_TYPES:
            rendered = _format_logic_expr(v, "loon")
            return f"{lt},{rendered}" if rendered else None
        return f"{lt},{v},{extra}" if extra else f"{lt},{v}"

    ct = CLASH_MAP.get(t)
    if not ct:
        return None
    if t in ("DST-PORT", "SRC-PORT") and PORT_CMP_RE.match(v):
        return None
    if t in LOGIC_TYPES:
        rendered = _format_logic_expr(v, "clash")
        return f"{ct},{rendered}" if rendered else None
    return f"{ct},{v},{extra}" if extra else f"{ct},{v}"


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

    clash_lines: list[str] = []
    loon_lines: list[str] = []
    quanx_lines: list[str] = []

    for t, v, e in ordered:
        c_rule = format_rule(t, v, e, "clash", name)
        if c_rule:
            clash_lines.append(format_yaml_item(c_rule))
        l_rule = format_rule(t, v, e, "loon", name)
        if l_rule:
            loon_lines.append(l_rule)
        q_rule = format_rule(t, v, e, "quanx", name)
        if q_rule:
            quanx_lines.append(q_rule)

    CLASH_DIR.mkdir(parents=True, exist_ok=True)
    LOON_DIR.mkdir(parents=True, exist_ok=True)
    QUANX_DIR.mkdir(parents=True, exist_ok=True)

    (CLASH_DIR / f"{name}.yaml").write_text(
        f"# NAME: {name}\n# TOTAL: {len(clash_lines)}\n\npayload:\n" + "\n".join(clash_lines) + "\n",
        encoding="utf-8",
    )
    (LOON_DIR / f"{name}.list").write_text(
        f"# NAME: {name}\n# TOTAL: {len(loon_lines)}\n\n" + "\n".join(loon_lines) + "\n",
        encoding="utf-8",
    )
    (QUANX_DIR / f"{name}.list").write_text(
        f"# NAME: {name}\n# TOTAL: {len(quanx_lines)}\n\n" + "\n".join(quanx_lines) + "\n",
        encoding="utf-8",
    )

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

    valid_names = {sf.stem for sf in source_files}
    for out_dir, ext in ((CLASH_DIR, ".yaml"), (LOON_DIR, ".list"), (QUANX_DIR, ".list")):
        if out_dir.is_dir():
            for existing in out_dir.iterdir():
                if existing.is_file() and existing.suffix == ext and existing.stem not in valid_names:
                    existing.unlink()

    icon_count = sync_icons(repo, branch)
    print(f"Icons synced: {icon_count} -> icon/icon.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
