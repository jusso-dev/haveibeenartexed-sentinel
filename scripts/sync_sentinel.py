#!/usr/bin/env python3
"""Push the ARTEX watchlists (and optionally the STIX indicators) into a Microsoft Sentinel workspace.

Standard library only. Authenticates with an Azure access token for https://management.azure.com, taken
from (in order) the AZURE_ACCESS_TOKEN environment variable or ``az account get-access-token``. Use a
service principal or managed identity with the Microsoft Sentinel Contributor role on the workspace.

    python3 scripts/sync_sentinel.py --subscription SUB --resource-group RG --workspace WS
    python3 scripts/sync_sentinel.py ... --dry-run          # show what would change, send nothing
    python3 scripts/sync_sentinel.py ... --stix --workspace-id GUID   # also upload STIX to Threat Intelligence

Watchlists: the Sentinel bulk update only appends, so rows that left the feeds are deleted item by item.
New and changed rows are uploaded as one CSV (create or update). Large lists are uploaded in parts.
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WATCHLISTS = ROOT / "watchlists"
ARM = "https://management.azure.com"
API = "2025-09-01"
TI_API = "2024-02-01-preview"
KEY = "Key"  # unique per row: "<type>|<match>|<indicator>"
MAX_RAW_BYTES = 3_500_000
DESCRIPTIONS = json.loads((WATCHLISTS / "meta.json").read_text(encoding="utf-8")).get("watchlists", {}) \
    if (WATCHLISTS / "meta.json").exists() else {}


def token() -> str:
    if os.environ.get("AZURE_ACCESS_TOKEN"):
        return os.environ["AZURE_ACCESS_TOKEN"]
    out = subprocess.run(["az", "account", "get-access-token", "--resource", ARM, "--query", "accessToken", "-o", "tsv"],
                         check=True, capture_output=True, text=True)
    return out.stdout.strip()


class Client:
    def __init__(self, bearer: str, dry_run: bool):
        self.bearer, self.dry_run = bearer, dry_run

    def call(self, method: str, url: str, body: dict | None = None) -> dict:
        if self.dry_run and method != "GET":
            return {}
        data = json.dumps(body).encode() if body is not None else None
        for attempt in range(6):
            req = urllib.request.Request(url, data=data, method=method, headers={
                "Authorization": f"Bearer {self.bearer}", "Content-Type": "application/json"})
            try:
                with urllib.request.urlopen(req, timeout=120) as resp:
                    text = resp.read().decode()
                    return json.loads(text) if text else {}
            except urllib.error.HTTPError as exc:
                if exc.code == 404 and method == "GET":
                    return {}
                if exc.code in (429, 500, 502, 503, 504) and attempt < 5:
                    time.sleep(int(exc.headers.get("Retry-After", 0) or 2 ** attempt * 5))
                    continue
                raise RuntimeError(f"{method} {url} -> {exc.code}: {exc.read().decode()[:500]}") from None
        raise RuntimeError(f"{method} {url}: retries exhausted")


def rows_of(path: Path) -> list[dict[str, str]]:
    return list(csv.DictReader(io.StringIO(path.read_text(encoding="utf-8"))))


def row_key(row: dict[str, str]) -> str:
    return row.get(KEY) or f"{row.get('IndicatorType', '')}|{row.get('MatchType', '')}|{row.get('Indicator', '').lower()}"


def to_csv(rows: list[dict[str, str]], columns: list[str]) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=columns, extrasaction="ignore", lineterminator="\r\n")
    w.writeheader()
    w.writerows(rows)
    return buf.getvalue()


def chunks(rows: list[dict[str, str]], columns: list[str]) -> list[str]:
    """Split rows into CSV parts under the upload size limit."""
    parts, current, size = [], [], 0
    header = len(to_csv([], columns).encode())
    for row in rows:
        line = len(to_csv([row], columns).encode()) - header
        if current and size + line > MAX_RAW_BYTES:
            parts.append(to_csv(current, columns))
            current, size = [], 0
        current.append(row)
        size += line
    if current:
        parts.append(to_csv(current, columns))
    return parts


def sync_watchlist(c: Client, base: str, alias: str, path: Path) -> None:
    wanted = rows_of(path)
    columns = list(wanted[0].keys()) if wanted else []
    url = f"{base}/watchlists/{alias}?api-version={API}"
    existing = c.call("GET", url)
    current: dict[str, tuple[str, dict]] = {}
    if existing:
        next_url = f"{base}/watchlists/{alias}/watchlistItems?api-version={API}"
        while next_url:
            page = c.call("GET", next_url)
            for item in page.get("value", []):
                props = item.get("properties", {})
                if props.get("isDeleted"):
                    continue
                kv = props.get("itemsKeyValue", {})
                current[row_key(kv)] = (item["name"], kv)
            next_url = page.get("nextLink")
    want_by_key = {row_key(r): r for r in wanted}
    stale = [k for k in current if k not in want_by_key]
    changed = [r for k, r in want_by_key.items()
               if k not in current or any(str(current[k][1].get(col, "")) != r.get(col, "") for col in columns)]
    print(f"  {alias}: {len(wanted)} rows; {len(changed)} new or changed, {len(stale)} to delete"
          + (" (dry run)" if c.dry_run else ""))
    for i, k in enumerate(stale, 1):
        c.call("DELETE", f"{base}/watchlists/{alias}/watchlistItems/{current[k][0]}?api-version={API}")
        if i % 200 == 0:
            print(f"    deleted {i}/{len(stale)}")
    # A changed row is deleted first; the upload then re-adds it with its new values.
    for i, r in enumerate([r for r in changed if row_key(r) in current], 1):
        c.call("DELETE", f"{base}/watchlists/{alias}/watchlistItems/{current[row_key(r)][0]}?api-version={API}")
    for n, raw in enumerate(chunks(changed, columns) if changed else ([] if existing else [to_csv([], columns)]), 1):
        c.call("PUT", url, {"properties": {
            "displayName": alias, "provider": "haveibeenartexed-sentinel",
            "source": f"{alias}.csv", "sourceType": "Local file",
            "description": DESCRIPTIONS.get(alias, {}).get("description", "ARTEX indicators")
                           + ". https://github.com/jusso-dev/haveibeenartexed-sentinel",
            "itemsSearchKey": KEY, "contentType": "text/csv", "numberOfLinesToSkip": 0,
            "rawContent": raw, "labels": ["ARTEX", "IoC"],
        }})
        if n > 1 or len(raw) > 1_000_000:
            time.sleep(30)  # let the previous part finish processing


def upload_stix(c: Client, workspace_id: str, bundle: Path) -> None:
    objects = json.loads(bundle.read_text(encoding="utf-8"))["objects"]
    objects = [o for o in objects if o["type"] in ("indicator", "identity", "relationship", "malware")]
    url = f"https://api.ti.sentinel.azure.com/workspaces/{workspace_id}/threat-intelligence-stix-objects:upload?api-version={TI_API}"
    errors = 0
    for i in range(0, len(objects), 100):
        result = c.call("POST", url, {"sourcesystem": "haveibeenartexed-sentinel", "stixobjects": objects[i:i + 100]})
        errors += len(result.get("errors", []))
        if (i // 100) % 90 == 89:
            time.sleep(60)  # 100 requests per minute
    print(f"  STIX upload: {len(objects)} objects sent, {errors} rejected" + (" (dry run)" if c.dry_run else ""))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--subscription", default=os.environ.get("SENTINEL_SUBSCRIPTION_ID"))
    ap.add_argument("--resource-group", default=os.environ.get("SENTINEL_RESOURCE_GROUP"))
    ap.add_argument("--workspace", default=os.environ.get("SENTINEL_WORKSPACE_NAME"))
    ap.add_argument("--workspace-id", default=os.environ.get("SENTINEL_WORKSPACE_ID"), help="workspace GUID, for --stix")
    ap.add_argument("--only", nargs="*", help="watchlist aliases to sync (default: all)")
    ap.add_argument("--stix", action="store_true", help="also upload stix/artex-iocs.json to Threat Intelligence")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)
    if not (args.subscription and args.resource_group and args.workspace):
        ap.error("--subscription, --resource-group and --workspace are required (or the SENTINEL_* variables)")
    c = Client(token(), args.dry_run)
    base = (f"{ARM}/subscriptions/{args.subscription}/resourceGroups/{args.resource_group}/providers/"
            f"Microsoft.OperationalInsights/workspaces/{args.workspace}/providers/Microsoft.SecurityInsights")
    for path in sorted(WATCHLISTS.glob("ArtexIoC_*.csv")):
        if args.only and path.stem not in args.only:
            continue
        sync_watchlist(c, base, path.stem, path)
    if args.stix:
        if not args.workspace_id:
            ap.error("--stix needs --workspace-id (the workspace GUID)")
        upload_stix(c, args.workspace_id, ROOT / "stix" / "artex-iocs.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
