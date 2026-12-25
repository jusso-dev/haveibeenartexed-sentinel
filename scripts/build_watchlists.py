#!/usr/bin/env python3
"""Build Microsoft Sentinel watchlists of ARTEX indicators from public feeds.

Standard library only. Downloads the upstream feeds, keeps ARTEX-family rows (ARTEX and its
forks AntiFox and ScopeWeaver), normalises and merges them, and writes one CSV per watchlist
to ``watchlists/``. Nothing is written when the result is unchanged, so a daily run only
produces a commit when an upstream feed actually changed.

    python3 scripts/build_watchlists.py              # download, build, write
    python3 scripts/build_watchlists.py --offline    # use the last downloaded copies only
    python3 scripts/build_watchlists.py --check      # exit 1 if the watchlists would change
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import io
import ipaddress
import json
import re
import sys
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WATCHLIST_DIR = ROOT / "watchlists"
CONFIG_DIR = ROOT / "config"
CACHE_DIR = ROOT / ".cache" / "feeds"

FAMILY = {"artex", "antifox", "scopeweaver"}
FAMILY_RE = re.compile(r"artex|artx|antifox|scopeweaver|nemesiis", re.I)
CONF_RANK = {"low": 1, "medium": 2, "high": 3}
RANK_CONF = {v: k for k, v in CONF_RANK.items()}
CONSOLE_FRESH_DAYS = 45
MAX_WATCHLIST_BYTES = 3_500_000  # Sentinel accepts up to 3.8 MB per uploaded file

TD_RAW = "https://raw.githubusercontent.com/ThreatDefence/agentic-attack-detections/main/"


@dataclass(frozen=True)
class Feed:
    key: str
    url: str
    fallback: str | None
    source: str
    licence: str
    min_rows: int


FEEDS = [
    Feed("threatdefence_indicators", TD_RAW + "iocs/indicators.csv", None,
         "ThreatDefence agentic-attack-detections", "MIT", 100),
    Feed("threatdefence_consoles", TD_RAW + "exposure/consoles.csv", None,
         "ThreatDefence agentic-attack-detections", "MIT", 500),
    Feed("threatdefence_proxies", TD_RAW + "exposure/artex-proxy-pool.csv", None,
         "ThreatDefence agentic-attack-detections", "MIT", 1),
    Feed("ciphercortex", "https://raw.githubusercontent.com/CipherCortex/artex-iocs/main/iocs.csv", None,
         "CipherCortex artex-iocs", "MIT", 1000),
    Feed("aof", "https://aof.s4.nz/data/user-agents.json", None,
         "AOF User-Agent Tracker", "MIT", 50),
    Feed("talos", "https://raw.githubusercontent.com/Cisco-Talos/IOCs/main/2026/11/artex-and-beyond.txt", None,
         "Cisco Talos", "CC0-1.0", 1000),
    Feed("fbi", "https://raw.githubusercontent.com/ferlosec/haveibeenartexed/main/src/haveibeenartexed/data/feed/fbi/261113.csv",
         None, "FBI FLASH 20261113-001 (transcribed by ferlosec/haveibeenartexed)", "US government work (public domain)", 10),
]

WATCHLISTS = {
    "ArtexIoC_IP": "IP addresses and ranges: ARTEX consoles, proxies, C2 and reported attack sources",
    "ArtexIoC_Domain": "Domains used by ARTEX operators and payload hosting",
    "ArtexIoC_Url": "Payload, beacon and webshell URLs",
    "ArtexIoC_FileHash": "SHA256, SHA1 and MD5 hashes of ARTEX payloads and tooling",
    "ArtexIoC_UserAgent": "User agents sent by ARTEX agents (exact, prefix, suffix, contains or one-star glob)",
    "ArtexIoC_Artifact": "File names, paths, URI and command-line markers, scheduled tasks",
    "ArtexIoC_CVE": "CVEs exploited by ARTEX operators in reported intrusions",
}
COLUMNS = ["Key", "Indicator", "IndicatorType", "MatchType", "Keyword", "Confidence", "Category", "Port",
           "FirstSeen", "LastSeen", "Added", "Sources", "Reference", "Context"]

# Stock desktop browser strings from a random pool tell nothing on their own.
STOCK_BROWSER_RE = re.compile(r"^Mozilla/5\.0 \([^)]*\)( AppleWebKit/[\d.]+ \(KHTML, like Gecko\)| Gecko/\d+)", re.I)
# Generic HTTP clients: kept for hunting, never alerted on.
GENERIC_UA_RE = re.compile(r"^(python-requests|python/|curl/|wget/|go-http-client|okhttp|axios|node-fetch|"
                           r"aiohttp|boto3|botocore|mozilla/5\.0 \(x11; linux x86_64; rv:38\.0\))", re.I)
GENERIC_FILE_NAMES = {"msdtc.exe", "relay.php", "exploit.class", "srv.exe", "srv.bin", "sh.aspx", "dbx.php",
                      "cs.err", "cs.out", "px.txt", "zrun.sh", "zloop.sh", "deliver.out", "recon2.bat"}
# Browser strings made only of standard tokens, such as a truncated Chrome string: bots send these too.
PLAIN_BROWSER_RE = re.compile(r"^Mozilla/5\.0 \((Windows|Macintosh|X11|Linux)[^)]*\)"
                              r"( (AppleWebKit/[\d.]+|\(KHTML, like Gecko\)|Chrome/[\d.]+|Safari/[\d.]+|Gecko/\d+|Firefox/[\d.]+))*$")
FAMILY_WORDS = ("scopeweaver", "nemesiis", "antifox", "artex", "artx")


def family_keyword(value: str) -> str:
    low = value.lower()
    return next((w for w in FAMILY_WORDS if w in low), "")


@dataclass
class Ioc:
    watchlist: str
    indicator: str
    itype: str
    match: str = "exact"
    keyword: str = ""
    rank: int = 2
    category: str = ""
    ports: set[str] = field(default_factory=set)
    first_seen: str = ""
    last_seen: str = ""
    added: str = ""
    # Attribution: original reporter -> report URLs. "Reporter (via Aggregator)" when it came through one.
    attrib: dict[str, list[str]] = field(default_factory=dict)
    context: str = ""

    @property
    def key(self) -> tuple[str, str, str, str]:
        return self.watchlist, self.itype, self.match, self.indicator.lower()


class Collector:
    def __init__(self, allow: dict[str, set[str]], today: dt.date, caps: dict[tuple[str, str], int] | None = None):
        self.items: dict[tuple[str, str, str, str], Ioc] = {}
        self.allow = allow
        self.caps = caps or {}
        self.today = today
        self.skipped: dict[str, int] = {}

    def skip(self, reason: str) -> None:
        self.skipped[reason] = self.skipped.get(reason, 0) + 1

    def add(self, ioc: Ioc) -> None:
        if not ioc.indicator:
            return
        if ioc.indicator.lower() in self.allow.get(ioc.itype, set()):
            self.skip(f"allowlisted {ioc.itype}")
            return
        if ioc.itype == "domain" and domain_allowlisted(ioc.indicator, self.allow.get("domain", set())):
            self.skip("allowlisted domain")
            return
        ioc.context = clean(ioc.context, 200)
        ioc.keyword = family_keyword(ioc.indicator)
        cap = self.caps.get((ioc.itype if ioc.itype not in ("ipv4", "ipv6", "cidr") else "ip", ioc.indicator.lower()))
        if cap:
            ioc.rank = min(ioc.rank, cap)
        cur = self.items.get(ioc.key)
        if cur is None:
            self.items[ioc.key] = ioc
            return
        if ioc.rank > cur.rank:
            cur.rank, cur.category, cur.context = ioc.rank, ioc.category or cur.category, ioc.context or cur.context
        cur.category = cur.category or ioc.category
        cur.context = cur.context or ioc.context
        cur.ports |= ioc.ports
        merge_attrib(cur.attrib, ioc.attrib)
        cur.first_seen = min(filter(None, [cur.first_seen, ioc.first_seen]), default="")
        cur.last_seen = max(filter(None, [cur.last_seen, ioc.last_seen]), default="")


# ---------------------------------------------------------------- helpers

def clean(text: str, limit: int) -> str:
    text = re.sub(r"\s+", " ", (text or "")).strip().replace('"', "'").replace(",", ";")
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def conf(value: str) -> int:
    value = (value or "").lower()
    if value.startswith("reported-"):
        value = value.split("-", 1)[1].split("+", 1)[0]
        return {"confirmed": 3, "high": 3, "medium": 2}.get(value, 1)
    if value.startswith("pivot-"):
        return 2 if value == "pivot-high" else 1
    return {"confirmed": 3, "high": 3, "medium": 2, "low": 1, "suspected": 1}.get(value, 1)


def load_aliases(path: Path) -> dict[str, str]:
    if not path.exists():
        return {}
    return {r["Alias"].strip(): r["Reporter"].strip() for r in csv.DictReader(io.StringIO(path.read_text(encoding="utf-8")))
            if r.get("Alias") and r.get("Reporter")}


REPORTER_ALIASES = load_aliases(CONFIG_DIR / "reporters.csv")


def make_attrib(source: str, ref: str) -> dict[str, list[str]]:
    """Pair reporters with their report URLs.

    ``source`` is "Name", "Name via Aggregator" or "A | B | C via Aggregator" (CipherCortex lists every
    reporter of a row, in the same order as its URLs). ``ref`` is one URL or "url | url | url".
    """
    names, via = (source.rsplit(" via ", 1) + [""])[:2] if " via " in source else (source, "")
    names_l = [n.strip() for n in names.split("|") if n.strip()] or [via or "unknown"]
    urls = [u.strip() for u in re.split(r"[|;]| , ", ref or "") if u.strip().startswith("http")]
    pairs = list(zip(names_l, urls)) if len(names_l) == len(urls) else \
        [(n, urls[i] if i < len(urls) else "") for i, n in enumerate(names_l)] if len(urls) <= len(names_l) else \
        [(names_l[0], u) for u in urls] + [(n, "") for n in names_l[1:]]
    out: dict[str, list[str]] = {}
    for name, url in pairs:
        name = REPORTER_ALIASES.get(name, name)
        key = f"{name} (via {via})" if via and via.lower() not in name.lower() else name
        out.setdefault(key, [])
        if url and url not in out[key]:
            out[key].append(url)
    return out


def attribution_text(attrib: dict[str, list[str]]) -> str:
    """One entry per reporter, sorted: 'Cisco Talos (direct and via CipherCortex); Shodan (via CipherCortex)'."""
    via: dict[str, set[str]] = {}
    for key in attrib:
        m = re.fullmatch(r"(.*?) \(via (.*)\)", key)
        name, agg = (m.group(1), m.group(2)) if m else (key, "")
        via.setdefault(name, set()).add(agg)
    parts = []
    for name in sorted(via, key=str.lower):
        aggs = sorted(a for a in via[name] if a)
        if not aggs:
            parts.append(name)
        elif "" in via[name]:
            parts.append(f"{name} (direct and via {' + '.join(aggs)})")
        else:
            parts.append(f"{name} (via {' + '.join(aggs)})")
    return "; ".join(parts).replace(",", "")


def merge_attrib(into: dict[str, list[str]], new: dict[str, list[str]]) -> None:
    for name, urls in new.items():
        have = into.setdefault(name, [])
        have.extend(u for u in urls if u not in have)


def best_reference(attrib: dict[str, list[str]]) -> str:
    """A report URL, preferring a write-up over a scanner host page."""
    urls = [u for us in attrib.values() for u in us]
    preferred = [u for u in urls if not re.search(r"shodan\.io|censys\.io", u)]
    return (preferred or urls or [""])[0]


def norm_date(text: str) -> str:
    text = (text or "").strip()
    return text if re.fullmatch(r"\d{4}-\d{2}(-\d{2})?", text) else ""


def domain_allowlisted(domain: str, allow: set[str]) -> bool:
    d = domain.lower()
    return any(d == a or d.endswith("." + a) for a in allow)


def parse_ip(value: str) -> tuple[str, str] | None:
    """Return (normalised, type) for a public IP address or range, else None."""
    value = value.strip().strip("[]")
    try:
        if "/" in value:
            net = ipaddress.ip_network(value, strict=False)
            if (net.version == 4 and net.prefixlen < 16) or (net.version == 6 and net.prefixlen < 32):
                return None
            if not net.is_global:
                return None
            return str(net), "cidr" if net.version == 4 else "cidr6"
        ip = ipaddress.ip_address(value)
    except ValueError:
        return None
    if not ip.is_global:
        return None
    return str(ip), f"ipv{ip.version}"


DOMAIN_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def parse_domain(value: str) -> str | None:
    d = value.strip().lower().rstrip(".")
    if d.startswith("*."):
        d = d[2:]
    return d if DOMAIN_RE.match(d) else None


def glob_to_match(pattern: str) -> tuple[str, str] | None:
    """Convert a feed wildcard into (value, match type). None when it cannot be matched safely."""
    stars = pattern.count("*")
    if stars == 0:
        return pattern, "exact"
    if stars == 1 and pattern.endswith("*"):
        return (pattern[:-1], "prefix") if len(pattern) >= 5 else None
    if stars == 1 and pattern.startswith("*"):
        return (pattern[1:], "suffix") if len(pattern) >= 5 else None
    if stars == 1:
        prefix, suffix = pattern.split("*")
        return (pattern, "glob") if len(prefix) >= 4 else None
    if stars == 2 and pattern.startswith("*") and pattern.endswith("*") and len(pattern) >= 7:
        return pattern[1:-1], "contains"
    return None


# ---------------------------------------------------------------- feed parsers

def add_ip(col: Collector, raw: str, rank: int, category: str, source: str, ref: str, context: str,
           first: str = "", last: str = "", port: str = "") -> None:
    parsed = parse_ip(raw)
    if not parsed:
        col.skip("non-public or invalid IP")
        return
    value, itype = parsed
    col.add(Ioc("ArtexIoC_IP", value, itype, rank=rank, category=category, ports={port} if port else set(),
                first_seen=first, last_seen=last, attrib=make_attrib(source, ref), context=context))


def add_domain(col: Collector, raw: str, rank: int, category: str, source: str, ref: str, context: str, first: str = "") -> None:
    if parse_ip(raw):
        add_ip(col, raw, rank, category, source, ref, context, first)
        return
    d = parse_domain(raw)
    if not d:
        col.skip("invalid domain")
        return
    col.add(Ioc("ArtexIoC_Domain", d, "domain", rank=rank, category=category, first_seen=first,
                attrib=make_attrib(source, ref), context=context))


def add_url(col: Collector, raw: str, rank: int, source: str, ref: str, context: str, first: str = "") -> None:
    raw = raw.strip()
    try:
        parts = urllib.parse.urlsplit(raw)
    except ValueError:
        col.skip("invalid URL")
        return
    host = (parts.hostname or "").lower()
    if parts.scheme not in ("http", "https") or not host:
        col.skip("invalid URL")
        return
    if domain_allowlisted(host, col.allow.get("domain", set())):
        col.skip("allowlisted URL host")
        return
    col.add(Ioc("ArtexIoC_Url", raw, "url", rank=rank, category="payload", first_seen=first,
                attrib=make_attrib(source, ref), context=context))
    port = str(parts.port) if parts.port else ""
    if parse_ip(host):
        add_ip(col, host, rank, "url-host", source, ref, f"Host of {raw}", first, port=port)
    else:
        add_domain(col, host, rank, "url-host", source, ref, f"Host of {raw}", first)


def add_hash(col: Collector, raw: str, rank: int, source: str, ref: str, context: str, first: str = "") -> None:
    h = raw.strip().lower()
    kind = {64: "sha256", 40: "sha1", 32: "md5"}.get(len(h))
    if not kind or not re.fullmatch(r"[0-9a-f]+", h):
        col.skip("invalid hash")
        return
    col.add(Ioc("ArtexIoC_FileHash", h, kind, rank=rank, category="file", first_seen=first,
                attrib=make_attrib(source, ref), context=context))


def add_ua(col: Collector, raw: str, rank: int, source: str, ref: str, context: str, first: str = "",
           wildcard: bool | None = None, regex: str = "") -> None:
    ua = raw.strip()
    note = re.search(r"\s+\[[^\]]*\]$", ua)
    if note:  # "Mozilla/5.0 (...) [exact, nothing after; web-shell caller]"
        ua = ua[: note.start()].strip()
        rank = min(rank, 2)
    if len(ua) < 5:
        col.skip("user agent too short")
        return
    if wildcard is False:
        value, match = ua, "exact"
    elif ua.endswith("-") and "*" not in ua:
        value, match = ua, "prefix"
    else:
        converted = glob_to_match(ua)
        if not converted:
            col.skip("user agent wildcard not matchable")
            return
        value, match = converted
    keyword = family_keyword(value)
    if STOCK_BROWSER_RE.match(value) and not keyword:
        col.skip("stock browser user agent")
        return
    if GENERIC_UA_RE.match(value) or (PLAIN_BROWSER_RE.match(value) and not keyword):
        rank = 1
    if match != "exact" and not keyword:
        literal = value.replace("*", "")
        rank = 1 if len(literal) < 12 else min(rank, 2)
    values = [(value, match)]
    # 'ARTEX*' with the feed regex ^artex([-_ /].*)?$: the bare name, or the name and a separator.
    if match == "prefix" and regex and re.search(r"\(\[-_ /\]\.\*\)\?\$$", regex):
        values = [(value, "exact")] + [(value + sep, "prefix") for sep in "-_ /"]
    for v, m in values:
        col.add(Ioc("ArtexIoC_UserAgent", v, "user_agent", match=m, rank=rank,
                    category="user-agent", first_seen=first, attrib=make_attrib(source, ref),
                    context=context))


def add_artifact(col: Collector, itype: str, value: str, match: str, rank: int, source: str, ref: str,
                 context: str, first: str = "") -> None:
    value = value.strip()
    if "<" in value or ">" in value:
        col.skip("artifact placeholder not matchable")
        return
    if match == "contains":
        value = value.strip("*")
    if itype == "file_name" and match == "exact" and value[-1:] in "-_":
        match = "prefix"
    if "*" in value and match != "glob":
        col.skip("artifact wildcard not matchable")
        return
    if len(value.replace("*", "")) < 5:
        col.skip("artifact too short")
        return
    keyword = family_keyword(value)
    if itype == "marker" and not keyword:
        col.skip("marker without a family keyword")
        return
    stem = re.sub(r"\.[A-Za-z0-9]{1,5}$", "", value.lstrip("/\\"))
    if not keyword and ((match != "exact" and len(value) < 8) or (itype == "file_name" and len(stem) < 6)):
        rank = 1
    col.add(Ioc("ArtexIoC_Artifact", value, itype, match=match, rank=rank, category=itype,
                first_seen=first, attrib=make_attrib(source, ref), context=context))


def add_file_path(col: Collector, raw: str, rank: int, source: str, ref: str, context: str, first: str = "") -> None:
    v = re.sub(r"\s+\([^)]*\)$", "", raw.strip()).strip()
    if not v or "<" in v or "[" in v or " " in v:
        col.skip("file path pattern not matchable")
        return
    sep = "\\" if ("\\" in v or v.startswith("%") or re.match(r"^[A-Za-z]:", v)) else "/"
    if sep == "\\":
        v = v.replace("/", "\\")
    if v.endswith(sep):
        folder = re.sub(r"^[A-Za-z]:", "", v)
        add_artifact(col, "folder", folder, "contains", rank, source, ref, context, first)
        return
    name = v.rsplit(sep, 1)[-1]
    directory = v[: -len(name)] if len(name) < len(v) else ""
    if "*" in directory:
        col.skip("file path pattern not matchable")
        return
    if "*" in name:
        converted = glob_to_match(name)
        if not converted:
            col.skip("file glob not matchable")
            return
        value, match = converted
        add_artifact(col, "file_name", value, match, rank, source, ref, context, first)
        return
    if directory:
        # A known folder is kept: names such as systemd-timesyncd or msdtc.exe masquerade as system files.
        suffix = re.sub(r"^%TEMP%", r"\\Temp", v, flags=re.I)
        suffix = re.sub(r"^%APPDATA%", r"\\AppData\\Roaming", suffix, flags=re.I)
        suffix = re.sub(r"^[A-Za-z]:", "", suffix)
        if suffix.startswith("%"):
            col.skip("file path with unknown variable")
            return
        add_artifact(col, "file_path", suffix, "suffix", rank, source, ref, context, first)
    elif name.lower() in GENERIC_FILE_NAMES:
        col.skip("generic file name")
    else:
        add_artifact(col, "file_name", name, "exact", rank, source, ref, context, first)


def read_csv(text: str) -> list[dict[str, str]]:
    return list(csv.DictReader(io.StringIO(text)))


def parse_threatdefence(col: Collector, text: str) -> int:
    n = 0
    src = "ThreatDefence"
    for r in read_csv(text):
        if not FAMILY & set(r.get("framework", "").lower().split()):
            continue
        n += 1
        t, v, rank = r["type"], r["value"], conf(r["confidence"])
        ref = r.get("source_url", "")
        ctx = f"{r.get('source', '')}: {r.get('context', '')}".strip(": ")
        first = norm_date(r.get("reported", ""))
        source = f"{r['source']} via {src}" if r.get("source") else src
        if t == "ipv4":
            add_ip(col, v, rank, "reported", source, ref, ctx, first)
        elif t == "domain":
            add_domain(col, v, rank, "reported", source, ref, ctx, first)
        elif t == "url":
            add_url(col, v, rank, source, ref, ctx, first)
        elif t in ("sha256", "sha1", "md5"):
            add_hash(col, v, rank, source, ref, ctx, first)
        elif t == "user_agent":
            add_ua(col, v, rank, source, ref, ctx, first)
        elif t == "file_name":
            add_file_path(col, v, rank, source, ref, ctx, first)
        elif t == "file_path":
            add_file_path(col, v, rank, source, ref, ctx, first)
        elif t == "uri_string":
            add_artifact(col, "uri_marker", v, "contains", rank, source, ref, ctx, first)
        elif t == "string" and len(v) >= 8 and FAMILY_RE.search(v) and " " not in v.strip():
            add_artifact(col, "marker", v, "contains", rank, source, ref, ctx, first)
    return n


def parse_consoles(col: Collector, text: str) -> int:
    n = 0
    for r in read_csv(text):
        if not FAMILY & set(r.get("framework", "").lower().split()):
            continue
        if r.get("honeypot", "").strip().lower() in ("yes", "true", "1"):
            col.skip("console honeypot")
            continue
        n += 1
        last = norm_date(r.get("last_seen", ""))
        fresh = bool(last) and (col.today - dt.date.fromisoformat(last[:10])).days <= CONSOLE_FRESH_DAYS
        ctx = f"Exposed {r['framework']} console on port {r.get('port', '')} ({r.get('matched_on', '')}); " \
              f"{r.get('asn', '')} {r.get('country', '')}"
        add_ip(col, r["address"], 2 if fresh else 1, "console", "ThreatDefence console list",
               "https://github.com/ThreatDefence/agentic-attack-detections/blob/main/exposure/consoles.csv",
               ctx, last=last, port=r.get("port", ""))
    return n


def parse_proxies(col: Collector, text: str) -> int:
    rows = read_csv(text)
    for r in rows:
        ctx = f"ARTEX traffic proxy ({r.get('header', '')}); {r.get('asn', '')} {r.get('org', '')}"
        add_ip(col, r["address"], 2, "proxy", "ThreatDefence proxy pool",
               "https://github.com/ThreatDefence/agentic-attack-detections/blob/main/exposure/artex-proxy-pool.csv",
               ctx, last=norm_date(r.get("last_seen", "")), port=r.get("port", ""))
    return len(rows)


def parse_ciphercortex(col: Collector, text: str) -> int:
    rows = read_csv(text)
    for r in rows:
        t, v, rank = r["type"], r["indicator"], conf(r["confidence"])
        ref = r.get("source_url", "")
        ctx = r.get("notes", "")
        first = norm_date(r.get("first_reported", ""))
        source = f"{r['source_name']} via CipherCortex" if r.get("source_name") else "CipherCortex"
        if t in ("ipv4", "ipv6", "host"):
            notes = ctx.lower()
            category = "console" if ("title=artex" in notes or "title=antifox" in notes or "console" in notes) else "reported"
            add_ip(col, v, rank, category, source, ref, ctx, first)
        elif t == "cidr":
            add_ip(col, v, rank, "range", source, ref, ctx, first)
        elif t == "ip_port":
            host, _, port = v.rpartition(":")
            add_ip(col, host, rank, "c2", source, ref, ctx, first, port=port)
        elif t == "domain":
            add_domain(col, v, rank, "reported", source, ref, ctx, first)
        elif t == "url":
            add_url(col, v, rank, source, ref, ctx, first)
        elif t in ("sha256", "sha1", "md5"):
            add_hash(col, v, rank, source, ref, ctx, first)
        elif t == "user_agent":
            add_ua(col, v, rank, source, ref, ctx, first)
        elif t == "file_path":
            add_file_path(col, v, rank, source, ref, ctx, first)
        elif t == "url_path":
            add_artifact(col, "uri_marker", v, "contains", rank, source, ref, ctx, first)
        elif t == "string_marker":
            if len(v) >= 8 and FAMILY_RE.search(v) and "<" not in v and " (" not in v and not re.search(r"\s\+\s|\s/\s", v):
                add_artifact(col, "marker", v, "contains", rank, source, ref, ctx, first)
            else:
                col.skip("marker not matchable")
        elif t == "scheduled_task":
            if re.fullmatch(r"[A-Za-z0-9_.-]{4,}", v):
                add_artifact(col, "scheduled_task", v, "exact", rank, source, ref, ctx, first)
        elif t == "exploited_cve":
            if re.fullmatch(r"CVE-\d{4}-\d{4,}", v.strip(), re.I):
                col.add(Ioc("ArtexIoC_CVE", v.strip().upper(), "cve", rank=rank, category="exploited-cve",
                            first_seen=first, attrib=make_attrib(source, ref), context=ctx))
    return len(rows)


def parse_aof(col: Collector, text: str) -> int:
    data = json.loads(text)
    n = 0
    for e in data.get("user_agents", []):
        if e.get("tool", "").lower() not in FAMILY:
            continue
        n += 1
        rank = 1 if e.get("heuristic") else conf(e.get("confidence", "low"))
        ctx = f"{e.get('source', '')}. {e.get('notes', '')}"
        add_ua(col, e["ua"], rank, "AOF User-Agent Tracker", e.get("source_url", ""), ctx,
               norm_date(e.get("first_seen", "")), wildcard=bool(e.get("wildcard")), regex=e.get("regex", ""))
    return n


def parse_talos(col: Collector, text: str) -> int:
    n = 0
    section = ""
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.endswith(":"):
            section = line[:-1]
            continue
        if "ip" in section.lower() and parse_ip(line):
            n += 1
            add_ip(col, line, 2, "reported", "Cisco Talos",
                   "https://github.com/Cisco-Talos/IOCs/blob/main/2026/11/artex-and-beyond.txt",
                   f"Cisco Talos, ARTEX and beyond: {section}", "2026-11")
    return n


def parse_fbi(col: Collector, text: str) -> int:
    """The FLASH's own IOC,Description spreadsheet. It gives no confidence: indicators are high, except the
    'Outbound API calls' entries, which are AI services also used legitimately. Blank rows and the trailing
    disclaimer (no Description) are not indicators."""
    reader = csv.DictReader(io.StringIO(text))
    if reader.fieldnames and not {"IOC", "Description"} <= set(reader.fieldnames):
        raise RuntimeError(f"fbi: expected columns IOC,Description, got {','.join(reader.fieldnames)}")
    src, ref, first = "FBI FLASH 20261113-001", "https://www.ic3.gov/csa/2026/261113.pdf", "2026-11-13"
    n = 0
    for r in reader:
        v, desc = (r.get("IOC") or "").strip(), (r.get("Description") or "").strip()
        if not v or not desc:
            continue
        n += 1
        rank, context = 3, f"{src}: {desc}"
        if desc.lower() == "outbound api calls":
            rank, context = 1, f"{context}; an AI service also used legitimately"
        (add_ip if parse_ip(v) else add_domain)(col, v, rank, "reported", src, ref, context, first)
    return n


def parse_manual(col: Collector, path: Path) -> int:
    if not path.exists():
        return 0
    n = 0
    for r in csv.DictReader(io.StringIO(path.read_text(encoding="utf-8"))):
        if not r.get("Indicator") or r["Indicator"].startswith("#"):
            continue
        n += 1
        t, v, rank = r["IndicatorType"].strip(), r["Indicator"].strip(), conf(r.get("Confidence", "medium"))
        src, ref, ctx, first = r.get("Source", "manual"), r.get("Reference", ""), r.get("Context", ""), norm_date(r.get("FirstSeen", ""))
        if t in ("ipv4", "ipv6", "cidr", "ip"):
            add_ip(col, v, rank, r.get("Category") or "reported", src, ref, ctx, first)
        elif t == "domain":
            add_domain(col, v, rank, r.get("Category") or "reported", src, ref, ctx, first)
        elif t == "url":
            add_url(col, v, rank, src, ref, ctx, first)
        elif t in ("sha256", "sha1", "md5", "hash"):
            add_hash(col, v, rank, src, ref, ctx, first)
        elif t == "user_agent":
            add_ua(col, v, rank, src, ref, ctx, first)
        elif t == "file_path":
            add_file_path(col, v, rank, src, ref, ctx, first)
        elif t in ("uri_marker", "marker", "scheduled_task", "file_name"):
            match = "exact" if t in ("scheduled_task", "file_name") else "contains"
            add_artifact(col, t, v, match, rank, src, ref, ctx, first)
        elif t == "cve":
            col.add(Ioc("ArtexIoC_CVE", v.upper(), "cve", rank=rank, category="exploited-cve", first_seen=first,
                        attrib=make_attrib(src, ref), context=ctx))
        else:
            raise ValueError(f"{path.name}: unknown IndicatorType {t!r} for {v!r}")
    return n


PARSERS = {
    "threatdefence_indicators": parse_threatdefence,
    "threatdefence_consoles": parse_consoles,
    "threatdefence_proxies": parse_proxies,
    "ciphercortex": parse_ciphercortex,
    "aof": parse_aof,
    "talos": parse_talos,
    "fbi": parse_fbi,
}


# ---------------------------------------------------------------- fetch, build, write

def fetch(feed: Feed, cache: Path, offline: bool) -> tuple[str, str]:
    """Return (text, origin). Falls back to the last good cached copy when a download fails."""
    path = cache / f"{feed.key}.data"
    if not offline:
        last_error = None
        for url in filter(None, [feed.url, feed.fallback]):
            for attempt in range(3):
                try:
                    req = urllib.request.Request(url, headers={"User-Agent": "haveibeenartexed-sentinel/1.0"})
                    with urllib.request.urlopen(req, timeout=60) as resp:
                        return resp.read().decode("utf-8-sig"), "downloaded"
                except Exception as exc:  # noqa: BLE001 - report and fall back
                    last_error = exc
                    time.sleep(2 * (attempt + 1))
        print(f"  ! {feed.key}: download failed ({last_error}); trying cached copy", file=sys.stderr)
    if path.exists():
        return path.read_text(encoding="utf-8"), "cached"
    raise RuntimeError(f"{feed.key}: no download and no cached copy")


def load_allowlist(path: Path) -> dict[str, set[str]]:
    allow: dict[str, set[str]] = {}
    if path.exists():
        for r in csv.DictReader(io.StringIO(path.read_text(encoding="utf-8"))):
            if r.get("Type") and r.get("Value") and not r["Type"].startswith("#"):
                allow.setdefault(r["Type"].strip(), set()).add(r["Value"].strip().lower())
    return allow


def load_caps(path: Path) -> dict[tuple[str, str], int]:
    caps: dict[tuple[str, str], int] = {}
    if path.exists():
        for r in csv.DictReader(io.StringIO(path.read_text(encoding="utf-8"))):
            if r.get("Type") and r.get("Value") and not r["Type"].startswith("#"):
                caps[(r["Type"].strip(), r["Value"].strip().lower())] = CONF_RANK[r.get("MaxConfidence", "low").strip()]
    return caps


def previous_added(directory: Path) -> dict[tuple[str, str, str, str], str]:
    out = {}
    for name in WATCHLISTS:
        path = directory / f"{name}.csv"
        if path.exists():
            for r in csv.DictReader(io.StringIO(path.read_text(encoding="utf-8"))):
                out[(name, r["IndicatorType"], r["MatchType"], r["Indicator"].lower())] = r.get("Added", "")
    return out


def reports_by_reporter(items) -> dict[str, list[str]]:
    """Every report URL each reporter is credited with, most cited first (scanner host pages left out)."""
    counts: dict[str, dict[str, int]] = {}
    for item in items:
        for key, urls in item.attrib.items():
            name = re.sub(r" \(via .*\)$", "", key)
            for url in urls:
                if not re.search(r"shodan\.io/host|censys\.io/hosts", url):
                    counts.setdefault(name, {}).setdefault(url, 0)
                    counts[name][url] += 1
    return {name: [u for u, _ in sorted(urls.items(), key=lambda x: (-x[1], x[0]))][:5]
            for name, urls in sorted(counts.items(), key=lambda x: x[0].lower())}


def drop_shadowed(items: list[Ioc]) -> list[Ioc]:
    """Drop a 'contains' row when a 'prefix' row has the same value: the contains row matches a superset,
    so keep the stronger of the two under the broader match and merge the sources."""
    by_value: dict[tuple[str, str], dict[str, Ioc]] = {}
    for i in items:
        by_value.setdefault((i.itype, i.indicator.lower()), {})[i.match] = i
    out = []
    for group in by_value.values():
        if "contains" in group and "prefix" in group:
            keep, drop = group["contains"], group.pop("prefix")
            keep.rank = max(keep.rank, drop.rank)
            merge_attrib(keep.attrib, drop.attrib)
        out.extend(group.values())
    return out


def render(items: list[Ioc]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(COLUMNS)
    for i in sorted(items, key=lambda x: (x.itype, x.indicator.lower(), x.match)):
        w.writerow([f"{i.itype}|{i.match}|{i.indicator.lower()}", i.indicator, i.itype, i.match, i.keyword, RANK_CONF[i.rank], i.category, ";".join(sorted(i.ports)),
                    i.first_seen, i.last_seen, i.added, attribution_text(i.attrib),
                    best_reference(i.attrib), i.context])
    return buf.getvalue()


def build(texts: dict[str, str], today: dt.date, out_dir: Path) -> tuple[dict[str, str], dict]:
    col = Collector(load_allowlist(CONFIG_DIR / "allowlist.csv"), today, load_caps(CONFIG_DIR / "downgrade.csv"))
    counts = {}
    for feed in FEEDS:
        n = PARSERS[feed.key](col, texts[feed.key])
        if n < feed.min_rows:
            raise RuntimeError(f"{feed.key}: only {n} ARTEX rows (expected at least {feed.min_rows}); refusing to build")
        counts[feed.key] = n
    counts["manual"] = parse_manual(col, CONFIG_DIR / "manual_iocs.csv")

    added = previous_added(out_dir)
    by_list: dict[str, list[Ioc]] = {name: [] for name in WATCHLISTS}
    for item in col.items.values():
        item.added = added.get(item.key) or today.isoformat()
        by_list[item.watchlist].append(item)
    by_list = {name: drop_shadowed(items) for name, items in by_list.items()}
    files = {f"{name}.csv": render(items) for name, items in by_list.items()}
    # Every reporter's own report URLs per indicator (the CSV keeps one Reference). Used by build_stix.py.
    attribution = {f"{i.itype}|{i.match}|{i.indicator.lower()}": {k: v for k, v in sorted(i.attrib.items())}
                   for items in by_list.values() for i in items}
    files["attribution.json"] = "{\n" + ",\n".join(
        f"{json.dumps(k)}:{json.dumps(v, ensure_ascii=False, separators=(',', ':'))}"
        for k, v in sorted(attribution.items())) + "\n}\n"
    for name, text in files.items():
        if not name.startswith("ArtexIoC_"):
            continue
        size = len(text.encode("utf-8"))
        if size > MAX_WATCHLIST_BYTES:
            raise RuntimeError(f"{name} is {size} bytes, over the {MAX_WATCHLIST_BYTES} byte watchlist limit")
    stats = {
        "feeds": counts,
        "watchlists": {name: {"rows": len(items),
                              "high": sum(i.rank == 3 for i in items),
                              "medium": sum(i.rank == 2 for i in items),
                              "low": sum(i.rank == 1 for i in items)} for name, items in by_list.items()},
        "skipped": dict(sorted(col.skipped.items())),
        "reports": reports_by_reporter(col.items.values()),
    }
    return files, stats


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--offline", action="store_true", help="use cached feed copies only")
    ap.add_argument("--check", action="store_true", help="exit 1 if the watchlists would change; write nothing")
    ap.add_argument("--out", type=Path, default=WATCHLIST_DIR)
    ap.add_argument("--cache", type=Path, default=CACHE_DIR)
    ap.add_argument("--today", type=dt.date.fromisoformat, default=dt.datetime.now(dt.timezone.utc).date())
    args = ap.parse_args(argv)

    args.cache.mkdir(parents=True, exist_ok=True)
    texts, origins = {}, {}
    for feed in FEEDS:
        texts[feed.key], origins[feed.key] = fetch(feed, args.cache, args.offline)
    files, stats = build(texts, args.today, args.out)
    # Cache only after the whole build validated, so a bad upstream never replaces a good copy.
    for feed in FEEDS:
        if origins[feed.key] == "downloaded":
            (args.cache / f"{feed.key}.data").write_text(texts[feed.key], encoding="utf-8")

    changed = [n for n, t in files.items() if not (args.out / n).exists() or (args.out / n).read_text(encoding="utf-8") != t]
    for name, s in stats["watchlists"].items():
        print(f"  {name:<20} {s['rows']:>6} rows  (high {s['high']}, medium {s['medium']}, low {s['low']})")
    stale = [k for k, v in origins.items() if v == "cached"]
    if stale:
        print(f"  ! used cached copies for: {', '.join(stale)}")
    meta_path = args.out / "meta.json"
    old_meta = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.exists() else {}
    meta = {
        # 'generated' moves only when a watchlist changed, so an unchanged day makes no commit.
        "generated": args.today.isoformat() if changed else old_meta.get("generated", args.today.isoformat()),
        "feeds": {f.key: {"url": f.url, "source": f.source, "licence": f.licence, "rows": stats["feeds"][f.key],
                          "sha256": hashlib.sha256(texts[f.key].encode("utf-8")).hexdigest()} for f in FEEDS},
        "manual_rows": stats["feeds"]["manual"],
        "watchlists": {n: {"description": WATCHLISTS[n], **stats["watchlists"][n]} for n in WATCHLISTS},
        "skipped": stats["skipped"],
        "reports": stats["reports"],
    }
    meta_changed = meta != old_meta
    if args.check:
        print("changed: " + (", ".join(changed + (["meta.json"] if meta_changed else [])) or "none"))
        return 1 if changed or meta_changed else 0
    args.out.mkdir(parents=True, exist_ok=True)
    for name in changed:
        (args.out / name).write_text(files[name], encoding="utf-8")
    if meta_changed:
        meta_path.write_text(json.dumps(meta, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if not changed and not meta_changed:
        print("No change: watchlists already match the feeds.")
    else:
        print("Updated: " + ", ".join(changed + (["meta.json"] if meta_changed else [])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
