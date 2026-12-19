"""Tests for scripts/sync_sentinel.py against a fake Sentinel API. Standard library only."""
from __future__ import annotations

import csv
import io
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import sync_sentinel as ss  # noqa: E402

COLS = ["Key", "Indicator", "IndicatorType", "MatchType", "Confidence", "Sources"]


class FakeSentinel:
    """Holds watchlist items; PUT appends and de-duplicates like the real bulk update."""

    def __init__(self, items: list[dict] | None = None, exists: bool = True):
        self.items = {f"id{i}": dict(r) for i, r in enumerate(items or [])}
        self.exists = exists or bool(items)
        self.calls: list[tuple[str, str]] = []
        self.dry_run = False
        self.next_id = 1000

    def call(self, method, url, body=None):
        self.calls.append((method, url.split("?")[0].rsplit("/", 2)[-2] if "watchlistItems/" in url else method))
        if method == "GET" and "watchlistItems" in url:
            return {"value": [{"name": k, "properties": {"itemsKeyValue": v}} for k, v in self.items.items()]}
        if method == "GET":
            return {"name": "x"} if self.exists else {}
        if method == "DELETE":
            del self.items[url.split("?")[0].rsplit("/", 1)[-1]]
            return {}
        if method == "PUT":
            self.exists = True
            for row in csv.DictReader(io.StringIO(body["properties"]["rawContent"])):
                if row not in self.items.values():
                    self.items[f"id{self.next_id}"] = row
                    self.next_id += 1
            return {}
        raise AssertionError(method)


def write(rows: list[dict]) -> Path:
    tmp = Path(tempfile.mkdtemp()) / "ArtexIoC_Test.csv"
    with tmp.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=COLS)
        w.writeheader()
        w.writerows(rows)
    return tmp


def row(ind, conf="high", src="Talos"):
    return {"Key": f"ipv4|exact|{ind}", "Indicator": ind, "IndicatorType": "ipv4", "MatchType": "exact",
            "Confidence": conf, "Sources": src}


class SyncTests(unittest.TestCase):
    def test_new_watchlist_gets_every_row(self):
        api = FakeSentinel(exists=False)
        ss.sync_watchlist(api, "base", "ArtexIoC_Test", write([row("1.1.1.1"), row("2.2.2.2")]))
        self.assertEqual(sorted(r["Indicator"] for r in api.items.values()), ["1.1.1.1", "2.2.2.2"])

    def test_removed_rows_deleted_and_changed_rows_replaced(self):
        api = FakeSentinel([row("1.1.1.1"), row("2.2.2.2", conf="medium"), row("3.3.3.3")])
        ss.sync_watchlist(api, "base", "ArtexIoC_Test",
                          write([row("1.1.1.1"), row("2.2.2.2", conf="high"), row("4.4.4.4")]))
        got = sorted((r["Indicator"], r["Confidence"]) for r in api.items.values())
        self.assertEqual(got, [("1.1.1.1", "high"), ("2.2.2.2", "high"), ("4.4.4.4", "high")])

    def test_unchanged_list_sends_nothing(self):
        api = FakeSentinel([row("1.1.1.1"), row("2.2.2.2")])
        ss.sync_watchlist(api, "base", "ArtexIoC_Test", write([row("1.1.1.1"), row("2.2.2.2")]))
        self.assertFalse([c for c in api.calls if c[0] in ("PUT", "DELETE")])

    def test_chunks_respect_size_limit(self):
        rows = [row(f"10.0.{i // 256}.{i % 256}", src="x" * 400) for i in range(20000)]
        parts = ss.chunks(rows, COLS)
        self.assertGreater(len(parts), 1)
        self.assertTrue(all(len(p.encode()) <= ss.MAX_RAW_BYTES + 1000 for p in parts))
        self.assertEqual(sum(len(list(csv.DictReader(io.StringIO(p)))) for p in parts), len(rows))


if __name__ == "__main__":
    unittest.main()
