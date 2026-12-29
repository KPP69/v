#!/usr/bin/env python3
"""
Sync r/source/<Name> -> r/clash/<Name>.yaml, r/loon/<Name>.list, r/quanx/<Name>.list,
r/shadowrocket/<Name>.list, r/surge/<Name>.list, and regenerate icon/icon.json for 1:1 repo portability.
Supports the complete Clash (Mihomo, 33 types), Loon (17 types), Quantumult X (9 types),
Shadowrocket (11 types), and Surge (17 types) rule-set matrices, including nested logic rules (AND/OR/NOT), comma-safe regex/quoted values,
RFC-1123 domain validation, private-IP filtering, and orphan output pruning.
Zero third-party dependencies (Python 3.9+ stdlib only).
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import subprocess
import tempfile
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
SHADOWROCKET_DIR = ROOT / "r" / "shadowrocket"
SURGE_DIR = ROOT / "r" / "surge"
ICON_DIR = ROOT / "icon"

UA = "Mozilla/5.0 (compatible; Google-Agent; +https://developers.google.com/crawling/docs/crawlers-fetchers/google-agent)"

# Canonical internal rule types (36 canonical types covering all 5 clients)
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
    "SRC-IP": "SRC-IP-CIDR",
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
    "USER-AGENT": "USER-AGENT",
    "URL-REGEX": "URL-REGEX",
    "AND": "AND",
    "OR": "OR",
    "NOT": "NOT",
}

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


SHADOWROCKET_MAP = {
    "DOMAIN": "DOMAIN",
    "DOMAIN-SUFFIX": "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD": "DOMAIN-KEYWORD",
    "IP-CIDR": "IP-CIDR",
    "IP-CIDR6": "IP-CIDR",
    "GEOIP": "GEOIP",
    "IP-ASN": "IP-ASN",
    "DST-PORT": "DEST-PORT",
    "PROTOCOL": "PROTOCOL",
    "USER-AGENT": "USER-AGENT",
    "URL-REGEX": "URL-REGEX",
}

SURGE_MAP = {
    "DOMAIN": "DOMAIN",
    "DOMAIN-SUFFIX": "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD": "DOMAIN-KEYWORD",
    "DOMAIN-WILDCARD": "DOMAIN-WILDCARD",
    "IP-CIDR": "IP-CIDR",
    "IP-CIDR6": "IP-CIDR6",
    "GEOIP": "GEOIP",
    "IP-ASN": "IP-ASN",
    "SRC-IP-CIDR": "SRC-IP",
    "DST-PORT": "DEST-PORT",
    "PROTOCOL": "PROTOCOL",
    "PROCESS-NAME": "PROCESS-NAME",
    "USER-AGENT": "USER-AGENT",
    "URL-REGEX": "URL-REGEX",
    "AND": "AND",
    "OR": "OR",
    "NOT": "NOT",
}

LOGIC_TYPES = frozenset(("AND", "OR", "NOT"))
REGEX_TYPES = frozenset(("DOMAIN-REGEX", "URL-REGEX", "PROCESS-NAME-REGEX", "PROCESS-PATH-REGEX"))
QUOTED_CSV_TYPES = frozenset(("PROCESS-NAME", "PROCESS-PATH", "PROCESS-NAME-WILDCARD", "PROCESS-PATH-WILDCARD", "IN-USER", "IN-NAME"))

LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\Z")
PORT_SIMPLE_RE = re.compile(r"^(\d+)(?:-(\d+))?$")
PORT_SLASH_RE = re.compile(r"^\d+(?:-\d+)?(?:/\d+(?:-\d+)?)+$")
PORT_CMP_RE = re.compile(r"^(>=|<=|>|<|=)\s*(\d+)$")

NON_ROUTABLE_NETS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("255.255.255.255/32"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::ffff:0:0/96"),
    ipaddress.ip_network("2001:db8::/32"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
)


def to_raw_url(url: str) -> str:
    return re.sub(
        r"^https://github\.com/([^/]+/[^/]+)/blob/(.+)$",
        r"https://raw.githubusercontent.com/\1/\2",
        url.strip(),
    )


def fetch_url(url: str) -> str:
    raw = to_raw_url(url)
    if shutil.which("curl"):
        fd, tmp_path = tempfile.mkstemp(prefix="sync_fetch_", suffix=".tmp")
        os.close(fd)
        try:
            res = subprocess.run(
                [
                    "curl", "-fsSL", "--compressed",
                    "--proto", "=http,https", "--proto-redir", "=http,https",
                    "--connect-timeout", "10", "--retry", "3", "--retry-delay", "2",
                    "--retry-connrefused", "--retry-max-time", "90", "--max-time", "60",
                    "-A", UA, "-o", tmp_path, "--", raw,
                ],
                capture_output=True,
                check=False,
            )
            if res.returncode != 0:
                raise RuntimeError(f"curl exit {res.returncode}: {res.stderr.decode('utf-8', 'replace').strip()}")
            return Path(tmp_path).read_text(encoding="utf-8", errors="replace")
        finally:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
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
            if attempt < 2:
                time.sleep(1.5 * (attempt + 1))
    raise RuntimeError(f"Failed after 3 retries: {last_err}")


def _strip_unquoted_comment(s: str) -> str:
    """Strip inline ' #' comment only when outside single/double quotes."""
    in_quote: str | None = None
    for i, ch in enumerate(s):
        if in_quote:
            if ch == in_quote:
                in_quote = None
            continue
        if ch in ("'", '"'):
            in_quote = ch
        elif ch == "#" and i > 0 and s[i - 1].isspace():
            return s[:i].rstrip()
    return s


def _split_csv_respecting_quotes(s: str) -> list[str]:
    """Split s by commas outside quotes/braces."""
    parts: list[str] = []
    in_quote: str | None = None
    brace_depth = 0
    start = 0
    for i, ch in enumerate(s):
        if in_quote:
            if ch == in_quote:
                in_quote = None
            continue
        if ch in ("'", '"'):
            in_quote = ch
        elif ch == "{":
            brace_depth += 1
        elif ch == "}" and brace_depth > 0:
            brace_depth -= 1
        elif ch == "," and brace_depth == 0:
            parts.append(s[start:i].strip())
            start = i + 1
    parts.append(s[start:].strip())
    return parts


def _extract_balanced_parens(s: str) -> str | None:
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


def _valid_port_part(part: str) -> bool:
    m = PORT_SIMPLE_RE.match(part)
    if not m:
        return False
    p1 = int(m.group(1))
    if not (0 <= p1 <= 65535):
        return False
    if m.group(2) is not None:
        p2 = int(m.group(2))
        if not (0 <= p2 <= 65535) or p1 > p2:
            return False
    return True


def _valid_port_value(val: str, allow_cmp: bool = True) -> str | None:
    if _valid_port_part(val):
        return val
    if PORT_SLASH_RE.match(val):
        if all(_valid_port_part(seg) for seg in val.split("/")):
            return val
        return None
    if allow_cmp:
        m = PORT_CMP_RE.match(val)
        if m and 0 <= int(m.group(2)) <= 65535:
            return f"{m.group(1)}{m.group(2)}"
    return None


def _valid_domain(val: str, allow_single_label: bool = False) -> bool:
    if not val or len(val) > 253:
        return False
    labels = val.split(".")
    if not allow_single_label and len(labels) < 2:
        return False
    return all(len(lbl) <= 63 and LABEL_RE.match(lbl) for lbl in labels)


def _parse_regex_value(rest: str) -> str | None:
    """Parse regex payload without splitting inside {m,n} quantifiers; validate with re.compile."""
    val = rest.strip()
    if not val:
        return None
    # Strip trailing policy token ONLY if outside braces/parens/brackets and looks like a policy
    parts = _split_csv_respecting_quotes(val)
    if len(parts) >= 2 and re.match(r"^(?:DIRECT|REJECT(?:-[A-Za-z0-9]+)?|PROXY)$", parts[-1], re.I):
        val = ",".join(parts[:-1]).strip()
    try:
        re.compile(val)
    except re.error:
        return None
    return val if val else None


def _parse_logic_rule(rtype: str, rest: str) -> tuple[str, str, str] | None:
    stripped_rest = rest.strip()
    outer = _extract_balanced_parens(stripped_rest)
    if not outer or len(outer) < 4:
        return None
    trailing = stripped_rest[len(outer):].strip()
    if trailing and not re.match(r"^,\s*(?:no-resolve|DIRECT|PROXY|REJECT(?:-[A-Za-z0-9]+)?)$", trailing, re.I):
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
    if "\n" in line or "\r" in line:
        return None
    s = line.strip()
    if not s or s.startswith("#") or s.startswith("//") or s.startswith(";"):
        return None
    if s in ("payload:", "rules:"):
        return None

    if s.startswith("- "):
        s = s[2:].strip()
    s = _strip_unquoted_comment(s)
    if (s.startswith("'") and s.endswith("'")) or (s.startswith('"') and s.endswith('"')):
        s = s[1:-1].strip()
    if not s or s.startswith("#"):
        return None

    if "," in s:
        head, rest = s.split(",", 1)
        rtype = TYPE_NORMALIZE.get(head.strip().upper())
        if not rtype:
            return None

        if rtype in LOGIC_TYPES:
            return _parse_logic_rule(rtype, rest)

        if rtype in REGEX_TYPES:
            val = _parse_regex_value(rest)
            if not val:
                return None
            if rtype == "URL-REGEX" and val.startswith("/") and "://" not in val:
                return None
            return (rtype, val, "")

        if rtype in QUOTED_CSV_TYPES:
            parts = _split_csv_respecting_quotes(rest)
            val = parts[0] if parts else ""
            return (rtype, val, "") if val else None

        if rtype == "USER-AGENT":
            parts = _split_csv_respecting_quotes(rest)
            if not parts or not parts[0]:
                return None
            if len(parts) >= 2 and re.match(r"^[A-Za-z0-9_-]+$", parts[-1]):
                val = ",".join(parts[:-1]).strip()
            else:
                val = rest.strip()
            return (rtype, val, "") if val else None

        parts = _split_csv_respecting_quotes(rest)
        if not parts or not parts[0]:
            return None
        val = parts[0]
        has_no_resolve = any(p.lower() == "no-resolve" for p in parts[1:])

        if rtype in ("DOMAIN", "DOMAIN-SUFFIX"):
            val = val.lower().lstrip(".")
            try:
                ip = ipaddress.ip_address(val)
                net = ipaddress.ip_network(f"{ip}/{ip.max_prefixlen}", strict=False)
                return ("IP-CIDR6" if net.version == 6 else "IP-CIDR", str(net), "no-resolve")
            except ValueError:
                pass
            return (rtype, val, "") if _valid_domain(val, allow_single_label=True) else None
        if rtype == "DOMAIN-KEYWORD":
            val = val.lower()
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
            if not (val.isascii() and val.isdigit()):
                return None
            return (rtype, val, "no-resolve" if rtype == "IP-ASN" else "")
        if rtype in ("DST-PORT", "SRC-PORT"):
            pv = _valid_port_value(val, allow_cmp=True)
            return (rtype, pv, "") if pv else None
        if rtype == "IN-PORT":
            pv = _valid_port_value(val, allow_cmp=False)
            return (rtype, pv, "") if pv else None
        if rtype == "UID":
            return (rtype, val, "") if (val.isascii() and val.isdigit()) else None
        if rtype == "DSCP":
            return (rtype, val, "") if (val.isascii() and val.isdigit() and 0 <= int(val) <= 63) else None
        return (rtype, val, "")

    if "/" in s and " " not in s:
        try:
            net = ipaddress.ip_network(s, strict=False)
            rtype = "IP-CIDR6" if net.version == 6 else "IP-CIDR"
            return (rtype, str(net), "no-resolve")
        except ValueError:
            pass

    cand = s.lower()
    try:
        ip = ipaddress.ip_address(cand)
        net = ipaddress.ip_network(f"{ip}/{ip.max_prefixlen}", strict=False)
        return ("IP-CIDR6" if net.version == 6 else "IP-CIDR", str(net), "no-resolve")
    except ValueError:
        pass
    if cand.startswith("+."):
        dom = cand[2:]
        if _valid_domain(dom, allow_single_label=True):
            return ("DOMAIN-SUFFIX", dom, "")
    elif cand.startswith("."):
        dom = cand[1:]
        if _valid_domain(dom, allow_single_label=True):
            return ("DOMAIN-SUFFIX", dom, "")
    elif _valid_domain(cand, allow_single_label=False):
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


def _is_dirty_cidr(v: str) -> bool:
    net = ipaddress.ip_network(v, strict=False)
    if net.prefixlen == 0:
        return True
    return any(net.version == bad.version and net.overlaps(bad) for bad in NON_ROUTABLE_NETS)


def _logic_has_dirty_ip(expr: str) -> bool:
    inner = expr.strip()
    if inner.startswith("(") and inner.endswith(")"):
        inner = inner[1:-1]
    for raw_sub in _split_top_level_commas(inner):
        sub = raw_sub.strip()
        if sub.startswith("(") and sub.endswith(")"):
            sub = sub[1:-1].strip()
        parsed = parse_rule_line(sub)
        if not parsed:
            continue
        st, sv, _ = parsed
        if st in ("IP-CIDR", "IP-CIDR6") and _is_dirty_cidr(sv):
            return True
        if st in LOGIC_TYPES and _logic_has_dirty_ip(sv):
            return True
    return False


def filter_dirty_ips(rules: set[tuple[str, str, str]], name: str) -> set[tuple[str, str, str]]:
    if name.lower() == "lan":
        return rules
    cleaned: set[tuple[str, str, str]] = set()
    for t, v, extra in rules:
        if t in ("IP-CIDR", "IP-CIDR6") and _is_dirty_cidr(v):
            continue
        if t in LOGIC_TYPES and _logic_has_dirty_ip(v):
            continue
        cleaned.add((t, v, extra))
    return cleaned


def converge_subdomains(rules: set[tuple[str, str, str]]) -> set[tuple[str, str, str]]:
    suffixes = {v for t, v, _ in rules if t == "DOMAIN-SUFFIX"}
    result: set[tuple[str, str, str]] = set()
    seen_ci: set[tuple[str, str]] = set()
    cidr_buckets: dict[tuple[str, str], list[ipaddress.IPv4Network | ipaddress.IPv6Network]] = {}

    for t, v, extra in sorted(rules, key=lambda x: (TYPE_ORDER[x[0]], x[1])):
        if t == "DOMAIN":
            parts = v.split(".")
            if any(".".join(parts[i:]) in suffixes for i in range(len(parts))):
                continue
        elif t == "DOMAIN-SUFFIX":
            parts = v.split(".")
            if any(".".join(parts[i:]) in suffixes for i in range(1, len(parts))):
                continue
        elif t in ("PROCESS-NAME", "PROCESS-PATH", "USER-AGENT"):
            key = (t, v.lower())
            if key in seen_ci:
                continue
            seen_ci.add(key)
        elif t in ("IP-CIDR", "IP-CIDR6"):
            cidr_buckets.setdefault((t, extra), []).append(ipaddress.ip_network(v, strict=False))
            continue
        result.add((t, v, extra))

    for (t, extra), nets in cidr_buckets.items():
        for collapsed in ipaddress.collapse_addresses(nets):
            result.add((t, str(collapsed), extra))
    return result


def format_yaml_item(rule: str) -> str:
    if not rule:
        return "  - ''"
    if "\t" in rule:
        escaped = rule.replace("\\", "\\\\").replace('"', '\\"').replace("\t", "\\t")
        return f'  - "{escaped}"'
    if (
        rule.endswith(":")
        or any(ch in rule for ch in (": ", " #", "'", '"', "*", "?", "[", "]", "{", "}", "(", ")"))
        or rule[0] in ("&", "!", "%", "@", "`")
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

    if target == "shadowrocket":
        st = SHADOWROCKET_MAP.get(t)
        if not st:
            return None
        if t == "DST-PORT" and (PORT_SLASH_RE.match(v) or PORT_CMP_RE.match(v)):
            return None
        return f"{st},{v},{extra}" if extra else f"{st},{v}"

    if target == "surge":
        st = SURGE_MAP.get(t)
        if not st:
            return None
        if t == "DST-PORT" and (PORT_SLASH_RE.match(v) or PORT_CMP_RE.match(v)):
            return None
        if t in LOGIC_TYPES:
            rendered = _format_logic_expr(v, "surge")
            return f"{st},{rendered}" if rendered else None
        return f"{st},{v},{extra}" if extra else f"{st},{v}"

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


def atomic_write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    try:
        tmp.write_text(content, encoding="utf-8")
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def sync_one(source_file: Path, url_cache: dict[str, str]) -> tuple[str, dict[str, int], dict[Path, str]]:
    name = source_file.stem
    urls: list[str] = []
    manual_includes: set[tuple[str, str, str]] = set()
    manual_excludes: set[tuple[str, str]] = set()

    for raw_line in source_file.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("http://") or line.startswith("https://"):
            urls.append(line)
        elif line.startswith("!"):
            p = parse_rule_line(line[1:])
            if p:
                manual_excludes.add((p[0], p[1]))
        else:
            p = parse_rule_line(line)
            if p:
                manual_includes.add(p)

    merged: set[tuple[str, str, str]] = set(manual_includes)
    for u in urls:
        parsed_u = parse_document(url_cache[u], is_sgmodule=u.lower().endswith(".sgmodule"))
        if not parsed_u:
            raise RuntimeError(f"{name}: upstream URL parsed 0 rules ({u})")
        merged |= parsed_u

    if not merged:
        raise RuntimeError(f"{name}: parsed 0 rules (aborting to prevent empty overwrite)")

    if manual_excludes:
        merged = {r for r in merged if (r[0], r[1]) not in manual_excludes}
    merged = filter_dirty_ips(merged, name)
    merged = converge_subdomains(merged)

    ordered = sorted(merged, key=lambda x: (TYPE_ORDER[x[0]], x[1]))

    clash_lines: list[str] = []
    loon_lines: list[str] = []
    quanx_lines: list[str] = []
    sr_lines: list[str] = []
    surge_lines: list[str] = []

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
        sr_rule = format_rule(t, v, e, "shadowrocket", name)
        if sr_rule:
            sr_lines.append(sr_rule)
        sg_rule = format_rule(t, v, e, "surge", name)
        if sg_rule:
            surge_lines.append(sg_rule)

    staged = {
        CLASH_DIR / f"{name}.yaml": f"# NAME: {name}\n# TOTAL: {len(clash_lines)}\n\npayload:\n" + "\n".join(clash_lines) + "\n",
        LOON_DIR / f"{name}.list": f"# NAME: {name}\n# TOTAL: {len(loon_lines)}\n\n" + "\n".join(loon_lines) + "\n",
        QUANX_DIR / f"{name}.list": f"# NAME: {name}\n# TOTAL: {len(quanx_lines)}\n\n" + "\n".join(quanx_lines) + "\n",
        SHADOWROCKET_DIR / f"{name}.list": f"# NAME: {name}\n# TOTAL: {len(sr_lines)}\n\n" + "\n".join(sr_lines) + "\n",
        SURGE_DIR / f"{name}.list": f"# NAME: {name}\n# TOTAL: {len(surge_lines)}\n\n" + "\n".join(surge_lines) + "\n",
    }
    counts = {
        "clash": len(clash_lines),
        "loon": len(loon_lines),
        "quanx": len(quanx_lines),
        "shadowrocket": len(sr_lines),
        "surge": len(surge_lines),
    }
    return name, counts, staged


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
    atomic_write(ICON_DIR / "icon.json", json.dumps(data, ensure_ascii=False, indent=2) + "\n")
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

    seen_stems: dict[str, Path] = {}
    for sf in source_files:
        if sf.stem in seen_stems:
            print(f"Duplicate source stem {sf.stem!r}: {seen_stems[sf.stem].name} vs {sf.name}", file=sys.stderr)
            return 1
        seen_stems[sf.stem] = sf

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

    all_staged: dict[Path, str] = {}
    summary_rows: list[tuple[str, dict[str, int]]] = []
    for sf in source_files:
        name, counts, staged = sync_one(sf, url_cache)
        all_staged.update(staged)
        summary_rows.append((name, counts))

    for target_path, content in all_staged.items():
        atomic_write(target_path, content)

    for name, counts in summary_rows:
        print(
            f"  {name:16s} -> clash={counts['clash']:6d} | loon={counts['loon']:6d} | "
            f"quanx={counts['quanx']:6d} | sr={counts['shadowrocket']:6d} | surge={counts['surge']:6d}"
        )

    valid_names = {sf.stem for sf in source_files}
    for out_dir, ext in (
        (CLASH_DIR, ".yaml"),
        (LOON_DIR, ".list"),
        (QUANX_DIR, ".list"),
        (SHADOWROCKET_DIR, ".list"),
        (SURGE_DIR, ".list"),
    ):
        if out_dir.is_dir():
            for existing in out_dir.iterdir():
                if existing.is_file() and existing.suffix == ext and existing.stem not in valid_names:
                    existing.unlink()

    icon_count = sync_icons(repo, branch)
    print(f"Icons synced: {icon_count} -> icon/icon.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
