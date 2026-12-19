#!/usr/bin/env python3
"""Write ATTRIBUTION.md: every reporter behind the ARTEX indicators, how many of each type they reported,
and the feeds they reached this repository through. Standard library only."""
from __future__ import annotations

import csv
import io
import json
import re
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WATCHLISTS = ROOT / "watchlists"
SHORT = {"ArtexIoC_IP": "IPs", "ArtexIoC_Domain": "Domains", "ArtexIoC_Url": "URLs", "ArtexIoC_FileHash": "Hashes",
         "ArtexIoC_UserAgent": "User agents", "ArtexIoC_Artifact": "Artifacts", "ArtexIoC_CVE": "CVEs"}


def main() -> int:
    counts: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    paths: dict[str, set[str]] = defaultdict(set)
    refs: dict[str, str] = {}
    for name in SHORT:
        for row in csv.DictReader(io.StringIO((WATCHLISTS / f"{name}.csv").read_text(encoding="utf-8"))):
            parts = [p.strip() for p in row["Sources"].split(";") if p.strip()]
            for part in parts:
                m = re.fullmatch(r"(.*?) \(((?:direct and )?via .*)\)", part)
                reporter = m.group(1) if m else part
                counts[reporter][name] += 1
                if m:
                    for hop in m.group(2).replace("direct and ", "direct + ").replace("via ", "").split(" + "):
                        paths[reporter].add(hop.strip())
                else:
                    paths[reporter].add("direct")
                if row.get("Reference") and reporter not in refs and (len(parts) == 1 or not m):
                    refs[reporter] = row["Reference"]
    meta = json.loads((WATCHLISTS / "meta.json").read_text(encoding="utf-8"))
    lines = [
        "# Attribution",
        "",
        "Every indicator in this repository credits the organisation that first reported it. This file is",
        f"generated from the watchlists on {meta['generated']}; do not edit it by hand.",
        "",
        "Each watchlist row has a `Sources` column (the reporters, and the feed each one came through) and a",
        "`Reference` column (the report URL). The STIX 2.1 bundles in [`stix/`](stix/) carry the same",
        "attribution: one `identity` object per reporter, and `external_references` on each indicator.",
        "",
        "## Feeds",
        "",
        "| Feed | Licence | Rows used |",
        "|---|---|---|",
    ]
    for key, f in meta["feeds"].items():
        url = f["url"].replace("raw.githubusercontent.com/", "github.com/").replace("/main/", "/blob/main/") \
            if "raw.githubusercontent.com" in f["url"] else f["url"]
        lines.append(f"| [{f['source']}]({url}) | {f['licence']} | {f['rows']:,} |")
    lines += [
        "",
        "Only the feeds' public files are used; the licence of each feed applies to its data.",
        "",
        "## Reporters",
        "",
        "| Reporter | " + " | ".join(SHORT.values()) + " | Reached us via | Reports |",
        "|---|" + "---:|" * len(SHORT) + "---|---|",
    ]
    for reporter in sorted(counts, key=lambda r: (-sum(counts[r].values()), r.lower())):
        c = counts[reporter]
        via = ", ".join(sorted(paths[reporter]))
        urls = meta.get("reports", {}).get(reporter) or ([refs[reporter]] if reporter in refs else [])
        ref = " ".join(f"[{n}]({u})" for n, u in enumerate(urls[:3], 1))
        cells = " | ".join(f"{c[n]:,}" if c[n] else "" for n in SHORT)
        lines.append(f"| {reporter} | {cells} | {via} | {ref} |")
    lines.append("")
    (ROOT / "ATTRIBUTION.md").write_text("\n".join(lines), encoding="utf-8")
    print(f"  ATTRIBUTION.md: {len(counts)} reporters")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
