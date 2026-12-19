#!/usr/bin/env python3
"""Build STIX 2.1 bundles from the ARTEX watchlists, with the original reporter of every indicator.

Standard library only. Reads watchlists/*.csv and writes stix/:

    stix/artex-iocs.json              one STIX 2.1 bundle with every indicator
    stix/artex-iocs-high.json         high confidence only, for direct blocking
    stix/taxii2/...                   a static, read-only TAXII 2.1 tree (discovery, api root, collection,
                                      manifest and paged objects) that any client can read from GitHub

Every indicator gets a deterministic id (uuid5 of its type and value), so ids stay stable across daily
runs, and the previously published bundle is the state, so there is no separate state file. Attribution: each reporter (Cisco Talos, FBI, Microsoft, ...) becomes a STIX identity, and each
indicator lists its reporters in external_references with the report URL; created_by_ref names this project
as the aggregator. Indicators that drop out of the feeds are kept for 30 days with revoked=true, so consumers
that sync incrementally remove them too.
"""
from __future__ import annotations

import argparse
import csv
import io
import datetime as dt
import hashlib
import json
import re
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WATCHLISTS = ROOT / "watchlists"
OUT = ROOT / "stix"
REPO_URL = "https://github.com/jusso-dev/haveibeenartexed-sentinel"
NS = uuid.UUID("6f1c2a52-8f3e-4c2e-9d1a-41a7e7f0a5b1")
PAGE_SIZE = 1000
REVOKED_KEEP_DAYS = 30
TLP_CLEAR = "marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487"  # STIX 2.1 TLP v2 CLEAR

PRODUCER = {
    "type": "identity", "spec_version": "2.1",
    "id": f"identity--{uuid.uuid5(NS, 'producer:haveibeenartexed-sentinel')}",
    "created": "2026-12-19T00:00:00.000Z", "modified": "2026-12-19T00:00:00.000Z",
    "name": "haveibeenartexed-sentinel",
    "description": "Aggregates public ARTEX indicators from the reporters named on each indicator. " + REPO_URL,
    "identity_class": "system",
    "object_marking_refs": [TLP_CLEAR],
}
TLP_CLEAR_OBJECT = {
    "type": "marking-definition", "spec_version": "2.1", "id": TLP_CLEAR,
    "created": "2022-10-01T00:00:00.000Z", "name": "TLP:CLEAR",
    "extensions": {"extension-definition--60a3c5c5-0d10-413e-aab3-9e08dde9e88d":
                   {"extension_type": "property-extension", "tlp_2_0": "clear"}},
}
MALWARE = {
    "type": "malware", "spec_version": "2.1",
    "id": f"malware--{uuid.uuid5(NS, 'malware:artex')}",
    "created": "2026-12-19T00:00:00.000Z", "modified": "2026-12-19T00:00:00.000Z",
    "created_by_ref": PRODUCER["id"],
    "name": "ARTEX", "is_family": True,
    "aliases": ["ARTEX", "AntiFox", "ScopeWeaver"],
    "malware_types": ["remote-access-trojan", "dropper"],
    "description": "ARTEX is an open-source agentic offensive framework used by threat actors to automate recon, "
                   "exploitation and post-exploitation. AntiFox and ScopeWeaver are forks.",
    "external_references": [
        {"source_name": "FBI FLASH 20261113-001", "url": "https://www.ic3.gov/csa/2026/261113.pdf"},
        {"source_name": "Microsoft Threat Intelligence",
         "url": "https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/"},
    ],
    "object_marking_refs": [TLP_CLEAR],
}
CONFIDENCE = {"high": 85, "medium": 60, "low": 25}
VALID_DAYS = {"ipv4": 90, "ipv6": 90, "cidr": 90, "domain": 180, "url": 90}


def esc(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def glob_to_regex(value: str, match: str) -> str:
    body = re.escape(value).replace(r"\*", ".*")
    return {"exact": f"^{body}$", "prefix": f"^{body}", "suffix": f"{body}$", "contains": body,
            "glob": f"^{body}$"}[match]


def pattern_for(row: dict[str, str]) -> str | None:
    v, t, m = row["Indicator"], row["IndicatorType"], row["MatchType"]
    if t == "ipv4":
        return f"[ipv4-addr:value = '{v}']"
    if t == "ipv6":
        return f"[ipv6-addr:value = '{v}']"
    if t == "cidr":
        return f"[{'ipv6' if ':' in v else 'ipv4'}-addr:value ISSUBSET '{v}']"
    if t == "domain":
        return f"[domain-name:value = '{esc(v)}']"
    if t == "url":
        return f"[url:value = '{esc(v)}']"
    if t in ("sha256", "sha1", "md5"):
        algo = {"sha256": "SHA-256", "sha1": "SHA-1", "md5": "MD5"}[t]
        return f"[file:hashes.'{algo}' = '{v}']"
    if t == "user_agent":
        prop = "network-traffic:extensions.'http-request-ext'.request_header.'User-Agent'"
        if m == "exact":
            return f"[{prop} = '{esc(v)}']"
        return f"[{prop} MATCHES '{esc(glob_to_regex(v, m))}']"
    if t == "file_name":
        return f"[file:name = '{esc(v)}']" if m == "exact" else f"[file:name MATCHES '{esc(glob_to_regex(v, m))}']"
    if t == "file_path":
        return f"[file:parent_directory_ref.path MATCHES '{esc(glob_to_regex(v.rsplit(chr(92), 1)[0] if chr(92) in v else v.rsplit('/', 1)[0], 'suffix'))}' AND file:name = '{esc(re.split(r'[/\\\\]', v)[-1])}']"
    if t == "folder":
        return f"[directory:path MATCHES '{esc(glob_to_regex(v.rstrip(chr(92)).rstrip('/'), 'contains'))}']"
    if t == "uri_marker":
        return f"[url:value MATCHES '{esc(glob_to_regex(v, 'contains'))}']"
    if t == "scheduled_task":
        return f"[process:command_line MATCHES '{esc(glob_to_regex(v, 'contains'))}']"
    if t == "marker":
        return f"[process:command_line MATCHES '{esc(glob_to_regex(v, 'contains'))}']"
    return None


ATTRIB_CACHE = WATCHLISTS / "attribution.json"
_ATTRIB: dict[str, dict[str, list[str]]] | None = None


def report_urls(row: dict[str, str]) -> dict[str, str]:
    """Reporter -> its own report URL for this indicator, from the builder's attribution cache. Without the
    cache, the Reference URL is attached only when the row has a single reporter, so it is never misattributed."""
    global _ATTRIB
    if _ATTRIB is None:
        _ATTRIB = json.loads(ATTRIB_CACHE.read_text(encoding="utf-8")) if ATTRIB_CACHE.exists() else {}
    key = f"{row['IndicatorType']}|{row['MatchType']}|{row['Indicator'].lower()}"
    if key in _ATTRIB:
        out = {}
        for name, urls in _ATTRIB[key].items():
            name = re.sub(r" \(via .*\)$", "", name)
            preferred = [u for u in urls if not re.search(r"shodan\.io|censys\.io", u)] or urls
            if preferred and name not in out:
                out[name] = preferred[0]
        return out
    names = reporters(row.get("Sources", ""))
    return {names[0][0]: row["Reference"]} if len(names) == 1 and row.get("Reference") else {}


def stix_time(date: str, default: str) -> str:
    date = (date or "").strip()
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", date):
        return f"{date}T00:00:00.000Z"
    if re.fullmatch(r"\d{4}-\d{2}", date):
        return f"{date}-01T00:00:00.000Z"
    return default


def reporters(sources: str) -> list[tuple[str, str]]:
    """'Cisco Talos (direct and via CipherCortex); FBI (via ThreatDefence)' -> [(reporter, how it was collected)]."""
    out = []
    for part in [p.strip() for p in sources.split(";") if p.strip()]:
        m = re.fullmatch(r"(.*?) \(((?:direct and )?via .*)\)", part)
        out.append((m.group(1).strip(), m.group(2).replace(" + ", ", ").strip()) if m else (part, ""))
    return out


def identity_for(name: str) -> dict:
    return {
        "type": "identity", "spec_version": "2.1", "id": f"identity--{uuid.uuid5(NS, 'reporter:' + name.lower())}",
        "created": "2026-12-19T00:00:00.000Z", "modified": "2026-12-19T00:00:00.000Z",
        "name": name, "identity_class": "organization",
        "description": "Original reporter of ARTEX indicators, as credited by the upstream feeds.",
        "object_marking_refs": [TLP_CLEAR],
    }


def build_objects(today: dt.date, previous: dict[str, dict]) -> tuple[list[dict], dict[str, dict]]:
    now = f"{today.isoformat()}T00:00:00.000Z"
    identities: dict[str, dict] = {}
    indicators: dict[str, dict] = {}
    for path in sorted(WATCHLISTS.glob("ArtexIoC_*.csv")):
        for row in csv.DictReader(io.StringIO(path.read_text(encoding="utf-8"))):
            t = row["IndicatorType"]
            if t == "cve":
                continue
            pattern = pattern_for(row)
            if not pattern:
                continue
            ind_id = f"indicator--{uuid.uuid5(NS, f'{t}:{row['MatchType']}:{row['Indicator'].lower()}')}"
            refs, labels = [], ["artex", row["Confidence"], t]
            if row.get("Category"):
                labels.append(row["Category"])
            urls = report_urls(row)
            for name, via in reporters(row.get("Sources", "")):
                ident = identities.setdefault(name, identity_for(name))
                ref = {"source_name": name, "external_id": ident["id"]}
                ref["description"] = f"Reported by {name}" + (f"; collected {via}" if via else "; collected directly")
                if urls.get(name):
                    ref["url"] = urls[name]
                refs.append(ref)
            refs.append({"source_name": "haveibeenartexed-sentinel", "url": f"{REPO_URL}/blob/main/watchlists/{path.name}"})
            valid_from = stix_time(row.get("FirstSeen") or row.get("Added"), now)
            obj = {
                "type": "indicator", "spec_version": "2.1", "id": ind_id,
                "created": stix_time(row.get("Added"), now),
                "created_by_ref": PRODUCER["id"],
                "name": f"ARTEX {t.replace('_', ' ')}: {row['Indicator']}"[:250],
                "description": (row.get("Context") or "")[:1000] + (f" Reported by: {row['Sources']}." if row.get("Sources") else ""),
                "indicator_types": ["malicious-activity"] if row["Confidence"] != "low" else ["anomalous-activity"],
                "pattern": pattern, "pattern_type": "stix", "pattern_version": "2.1",
                "valid_from": valid_from,
                "confidence": CONFIDENCE.get(row["Confidence"], 25),
                "labels": labels,
                "external_references": refs,
                "object_marking_refs": [TLP_CLEAR],
            }
            if t in VALID_DAYS:
                last = row.get("LastSeen") or row.get("Added") or row.get("FirstSeen") or today.isoformat()
                try:
                    last_date = dt.date.fromisoformat(last[:10]) if len(last) >= 10 else today
                except ValueError:
                    last_date = today
                # Fixed by the evidence date, so it does not move (and churn 'modified') on every daily run.
                until = last_date + dt.timedelta(days=VALID_DAYS[t])
                obj["valid_until"] = f"{until.isoformat()}T00:00:00.000Z"
            # 'modified' only moves when the content changed, so incremental consumers see real updates only.
            prev = previous.get(ind_id)
            obj["modified"] = prev["modified"] if prev and fingerprint(prev) == fingerprint(obj) else now
            indicators[ind_id] = obj

    # Revoke indicators that left the feeds; drop them after REVOKED_KEEP_DAYS.
    for ind_id, prev in previous.items():
        if ind_id in indicators:
            continue
        if prev.get("revoked"):
            gone = dt.date.fromisoformat(prev["modified"][:10])
            if (today - gone).days > REVOKED_KEEP_DAYS:
                continue
            indicators[ind_id] = prev
        else:
            indicators[ind_id] = {**prev, "revoked": True, "modified": now}

    relationships = []
    for ind_id, obj in indicators.items():
        if obj.get("revoked"):
            continue
        relationships.append({
            "type": "relationship", "spec_version": "2.1",
            "id": f"relationship--{uuid.uuid5(NS, 'indicates:' + ind_id)}",
            "created": obj["created"], "modified": obj["created"],
            "created_by_ref": PRODUCER["id"],
            "relationship_type": "indicates", "source_ref": ind_id, "target_ref": MALWARE["id"],
            "object_marking_refs": [TLP_CLEAR],
        })
    fixed = [TLP_CLEAR_OBJECT, PRODUCER, MALWARE] + sorted(identities.values(), key=lambda o: o["name"])
    objects = fixed + sorted(indicators.values(), key=lambda o: o["id"]) + sorted(relationships, key=lambda o: o["id"])
    return objects, indicators


def fingerprint(obj: dict) -> str:
    """Hash of an indicator's content, without the timestamps the builder sets."""
    body = {k: v for k, v in obj.items() if k not in ("created", "modified")}
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()


def previous_indicators(path: Path) -> dict[str, dict]:
    """The last published bundle is the state: indicators by id, including revoked ones."""
    if not path.exists():
        return {}
    objects = json.loads(path.read_text(encoding="utf-8"))["objects"]
    return {o["id"]: o for o in objects if o["type"] == "indicator"}


def bundle(objects: list[dict], seed: str) -> dict:
    return {"type": "bundle", "id": f"bundle--{uuid.uuid5(NS, seed)}", "objects": objects}


def write_json(path: Path, data) -> None:
    """Small documents are indented; a list of objects is written one object per line, which keeps it valid
    JSON while making the daily git diff one line per changed indicator."""
    path.parent.mkdir(parents=True, exist_ok=True)
    key = next((k for k in ("objects", "collections") if isinstance(data, dict) and isinstance(data.get(k), list)
                and len(data[k]) > 20), None)
    if key is None:
        text = json.dumps(data, indent=1, ensure_ascii=False)
    else:
        head = {k: v for k, v in data.items() if k != key}
        lines = [json.dumps(o, ensure_ascii=False, separators=(",", ":")) for o in data[key]]
        inner = ",\n".join(lines)
        prefix = json.dumps(head, ensure_ascii=False)[:-1]
        text = f'{prefix}{", " if head else ""}"{key}": [\n{inner}\n]}}'
        json.loads(text)
    path.write_text(text + "\n", encoding="utf-8")


def write_taxii(objects: list[dict], out: Path) -> None:
    """A static TAXII 2.1 tree. GitHub serves it read-only; it has no filtering or authentication, so
    clients that need added_after must page through and filter themselves."""
    base = out / "taxii2"
    collection_id = str(uuid.uuid5(NS, "collection:artex-iocs"))
    write_json(base / "discovery.json", {
        "title": "haveibeenartexed-sentinel ARTEX indicators (static)",
        "description": "Static TAXII 2.1 export of public ARTEX indicators. " + REPO_URL,
        "default": "api1/", "api_roots": ["api1/"],
    })
    write_json(base / "api1" / "index.json", {
        "title": "ARTEX indicators", "versions": ["application/taxii+json;version=2.1"],
        "max_content_length": 10485760,
    })
    collection = {
        "id": collection_id, "title": "ARTEX IoCs", "can_read": True, "can_write": False,
        "description": "Every ARTEX indicator, its reporters and the ARTEX malware family object.",
        "media_types": ["application/stix+json;version=2.1"],
    }
    write_json(base / "api1" / "collections" / "index.json", {"collections": [collection]})
    write_json(base / "api1" / "collections" / collection_id / "index.json", collection)
    coll = base / "api1" / "collections" / collection_id
    write_json(coll / "manifest.json", {"objects": [
        {"id": o["id"], "date_added": o.get("modified", o.get("created")), "version": o.get("modified", o.get("created")),
         "media_type": "application/stix+json;version=2.1"} for o in objects]})
    pages = [objects[i:i + PAGE_SIZE] for i in range(0, len(objects), PAGE_SIZE)] or [[]]
    pages_dir = coll / "objects"
    for old in pages_dir.glob("page-*.json") if pages_dir.exists() else []:
        old.unlink()
    for n, page in enumerate(pages, start=1):
        envelope = {"more": n < len(pages), "objects": page}
        if n < len(pages):
            envelope["next"] = f"page-{n + 1:04d}.json"
        write_json(pages_dir / f"page-{n:04d}.json", envelope)
    write_json(pages_dir / "index.json", {"pages": len(pages), "page_size": PAGE_SIZE, "first": "page-0001.json"})


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--today", type=dt.date.fromisoformat, default=dt.datetime.now(dt.timezone.utc).date())
    ap.add_argument("--out", type=Path, default=OUT)
    args = ap.parse_args(argv)

    previous = previous_indicators(args.out / "artex-iocs.json")
    objects, indicators = build_objects(args.today, previous)
    public = objects
    write_json(args.out / "artex-iocs.json", bundle(public, "bundle:all"))
    high = {o["id"] for o in public if o["type"] == "indicator" and o.get("confidence", 0) >= 85 and not o.get("revoked")}
    write_json(args.out / "artex-iocs-high.json", bundle(
        [o for o in public if o["type"] != "indicator" and o["type"] != "relationship"]
        + [o for o in public if o["id"] in high]
        + [o for o in public if o["type"] == "relationship" and o["source_ref"] in high], "bundle:high"))
    write_taxii(public, args.out)
    active = sum(1 for o in indicators.values() if not o.get("revoked"))
    revoked = len(indicators) - active
    reporters_n = sum(1 for o in public if o["type"] == "identity") - 1
    print(f"  STIX 2.1: {active} indicators, {revoked} revoked, {reporters_n} reporters, {len(high)} high confidence")
    return 0


if __name__ == "__main__":
    sys.exit(main())
