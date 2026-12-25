"""Tests for the watchlist, STIX and attribution builders. Standard library only: python3 -m unittest."""
from __future__ import annotations

import csv
import io
import datetime as dt
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import build_stix  # noqa: E402
import build_watchlists as bw  # noqa: E402

TODAY = dt.date(2026, 12, 19)


def collector() -> bw.Collector:
    return bw.Collector({"domain": {"api.anthropic.com", "github.com"}}, TODAY)


def only(col: bw.Collector, watchlist: str) -> list[bw.Ioc]:
    return [i for i in col.items.values() if i.watchlist == watchlist]


class IpTests(unittest.TestCase):
    def test_public_ip_kept_private_dropped(self):
        col = collector()
        for ip in ("203.0.113.5", "10.0.0.1", "127.0.0.1", "8.8.8.8", "not-an-ip"):
            bw.add_ip(col, ip, 2, "reported", "Test", "", "")
        self.assertEqual([i.indicator for i in only(col, "ArtexIoC_IP")], ["8.8.8.8"])

    def test_wide_ranges_rejected(self):
        col = collector()
        bw.add_ip(col, "45.0.0.0/8", 3, "range", "Test", "", "")
        bw.add_ip(col, "45.138.12.0/24", 3, "range", "Test", "", "")
        bw.add_ip(col, "2a01:4f8::/32", 3, "range", "Test", "", "")
        self.assertEqual({(i.indicator, i.itype) for i in only(col, "ArtexIoC_IP")},
                         {("45.138.12.0/24", "cidr"), ("2a01:4f8::/32", "cidr6")})

    def test_merge_keeps_highest_confidence_and_all_reporters(self):
        col = collector()
        bw.add_ip(col, "8.8.4.4", 1, "console", "Shodan via CipherCortex", "https://a.example/1", "old")
        bw.add_ip(col, "8.8.4.4", 3, "reported", "FBI FLASH 20261113-001", "https://b.example/2", "FBI")
        [ioc] = only(col, "ArtexIoC_IP")
        self.assertEqual(ioc.rank, 3)
        self.assertEqual(ioc.category, "reported")
        self.assertEqual(set(ioc.attrib), {"Shodan (via CipherCortex)", "FBI FLASH 20261113-001"})


class AttributionTests(unittest.TestCase):
    def test_multiple_reporters_paired_with_urls(self):
        a = bw.make_attrib("Cisco Talos IOCs | ReversingLabs IOC CSV via CipherCortex",
                           "https://talos.example/x | https://rl.example/y")
        self.assertEqual(a, {"Cisco Talos (via CipherCortex)": ["https://talos.example/x"],
                             "ReversingLabs (via CipherCortex)": ["https://rl.example/y"]})

    def test_semicolon_separated_urls_are_split(self):
        a = bw.make_attrib("Field Effect", "https://a.example/1 ; https://b.example/2")
        self.assertEqual(a["Field Effect"], ["https://a.example/1", "https://b.example/2"])

    def test_direct_and_aggregated_report_collapse(self):
        text = bw.attribution_text({"Cisco Talos": [], "Cisco Talos (via CipherCortex)": [], "Shodan (via CipherCortex)": []})
        self.assertEqual(text, "Cisco Talos (direct and via CipherCortex); Shodan (via CipherCortex)")

    def test_best_reference_prefers_write_up(self):
        a = {"Shodan": ["https://www.shodan.io/host/1.2.3.4"], "Wiz": ["https://wiz.example/blog"]}
        self.assertEqual(bw.best_reference(a), "https://wiz.example/blog")


class UserAgentTests(unittest.TestCase):
    def rows(self, *calls) -> dict[str, tuple[str, int]]:
        col = collector()
        for args in calls:
            bw.add_ua(col, *args)
        return {(i.indicator, i.match): i.rank for i in only(col, "ArtexIoC_UserAgent")}

    def test_wildcards_become_match_types(self):
        got = self.rows(("artex-ctrl-*", 3, "T", "", ""), ("*artex-canary-*", 2, "T", "", ""),
                        ("artex-i*-probe/1.0", 2, "T", "", ""), ("ARTX-", 3, "T", "", ""))
        self.assertIn(("artex-ctrl-", "prefix"), got)
        self.assertIn(("artex-canary-", "contains"), got)
        self.assertIn(("artex-i*-probe/1.0", "glob"), got)
        self.assertIn(("ARTX-", "prefix"), got)

    def test_family_regex_expands_to_separators(self):
        col = collector()
        bw.add_ua(col, "ARTEX*", 2, "AOF", "", "", wildcard=True, regex=r"^[Aa][Rr][Tt][Ee][Xx]([-_ /].*)?$")
        got = {(i.indicator, i.match): i.rank for i in only(col, "ArtexIoC_UserAgent")}
        self.assertEqual(set(got), {("ARTEX", "exact"), ("ARTEX-", "prefix"), ("ARTEX_", "prefix"),
                                    ("ARTEX ", "prefix"), ("ARTEX/", "prefix")})

    def test_stock_and_generic_agents(self):
        got = self.rows(("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36", 3, "T", "", ""),
                        ("python-requests/2.34.2", 3, "T", "", ""),
                        ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120", 2, "T", "", ""))
        self.assertNotIn(("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36", "exact"), got)
        self.assertEqual(got[("python-requests/2.34.2", "exact")], 1)
        self.assertEqual(got[("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120", "exact")], 1)

    def test_annotation_stripped(self):
        got = self.rows(("Mozilla/5.0 (Windows NT 10.0; Win64; x64) [exact, nothing after; web-shell caller]", 3, "T", "", ""))
        self.assertIn(("Mozilla/5.0 (Windows NT 10.0; Win64; x64)", "exact"), got)


class ArtifactTests(unittest.TestCase):
    def test_paths(self):
        col = collector()
        for raw in ("%TEMP%\\mrsx.log", "C:\\ProgramData\\artx5v\\", "C:\\Windows\\Temp\\cs.out", "artex_sh.aspx",
                    "g<10 hex>.aspx (hidden web-shell)", "C:\\Users\\Public\\artx*.ps1", "/tmp/zz*.jsp"):
            bw.add_file_path(col, raw, 3, "Test", "", "")
        got = {(i.itype, i.indicator, i.match) for i in only(col, "ArtexIoC_Artifact")}
        self.assertEqual(got, {
            ("file_path", "\\Temp\\mrsx.log", "suffix"),
            ("folder", "\\ProgramData\\artx5v\\", "contains"),
            ("file_path", "\\Windows\\Temp\\cs.out", "suffix"),
            ("file_name", "artex_sh.aspx", "exact"),
            ("file_name", "artx*.ps1", "glob"),
        })

    def test_marker_needs_family_keyword(self):
        col = collector()
        bw.add_artifact(col, "marker", "HELLO123", "contains", 3, "T", "", "")
        bw.add_artifact(col, "marker", "ARTEX_WRITE_PROBE", "contains", 3, "T", "", "")
        self.assertEqual([i.indicator for i in only(col, "ArtexIoC_Artifact")], ["ARTEX_WRITE_PROBE"])


class DomainUrlTests(unittest.TestCase):
    def test_allowlist_and_url_host(self):
        col = collector()
        bw.add_domain(col, "api.anthropic.com", 3, "reported", "T", "", "")
        bw.add_url(col, "https://github.com/x/y", 3, "T", "", "")
        bw.add_url(col, "http://down.zhzy999.net/sec.exe", 3, "T", "", "")
        self.assertEqual({i.indicator for i in only(col, "ArtexIoC_Domain")}, {"down.zhzy999.net"})
        self.assertEqual({i.indicator for i in only(col, "ArtexIoC_Url")}, {"http://down.zhzy999.net/sec.exe"})


class FbiTests(unittest.TestCase):
    TEXT = ("IOC,Description\n38.244.50.120,IP Address\nxcai.pro,Domain\napi.x.ai,Outbound API calls\n,\n"
            "The artifacts contained in this spreadsheet should not be considered standalone indicators.,\n")

    def test_flash_spreadsheet(self):
        col = collector()
        self.assertEqual(bw.parse_fbi(col, self.TEXT), 3)
        ips, domains = only(col, "ArtexIoC_IP"), {i.indicator: i for i in only(col, "ArtexIoC_Domain")}
        self.assertEqual([(i.indicator, i.rank, i.first_seen) for i in ips], [("38.244.50.120", 3, "2026-11-13")])
        self.assertEqual(domains["xcai.pro"].context, "FBI FLASH 20261113-001: Domain")
        self.assertEqual(domains["api.x.ai"].rank, 1)

    def test_unexpected_columns_refused(self):
        with self.assertRaises(RuntimeError):
            bw.parse_fbi(collector(), "type,value\nipv4,38.244.50.120\n")


class StixTests(unittest.TestCase):
    def test_patterns(self):
        cases = {
            ("1.2.3.4", "ipv4", "exact"): "[ipv4-addr:value = '1.2.3.4']",
            ("45.138.12.0/24", "cidr", "exact"): "[ipv4-addr:value ISSUBSET '45.138.12.0/24']",
            ("a" * 64, "sha256", "exact"): f"[file:hashes.'SHA-256' = '{'a' * 64}']",
            ("it's.example", "domain", "exact"): "[domain-name:value = 'it\\'s.example']",
            ("artex-ctrl-", "user_agent", "prefix"):
                "[network-traffic:extensions.'http-request-ext'.request_header.'User-Agent' MATCHES '^artex\\\\-ctrl\\\\-']",
        }
        for (v, t, m), want in cases.items():
            self.assertEqual(build_stix.pattern_for({"Indicator": v, "IndicatorType": t, "MatchType": m}), want)

    def test_reporters_parsed(self):
        self.assertEqual(build_stix.reporters("Cisco Talos (direct and via CipherCortex); FBI FLASH 20261113-001"),
                         [("Cisco Talos", "direct and via CipherCortex"), ("FBI FLASH 20261113-001", "")])


class StixStabilityTests(unittest.TestCase):
    def build(self, rows_by_list: dict[str, list[str]], today: dt.date, previous: dict) -> tuple[list[dict], dict]:
        tmp = Path(tempfile.mkdtemp())
        header = ",".join(bw.COLUMNS)
        for name, rows in rows_by_list.items():
            (tmp / f"{name}.csv").write_text(header + "\n" + "\n".join(rows) + "\n", encoding="utf-8")
        build_stix.WATCHLISTS, build_stix.ATTRIB_CACHE, build_stix._ATTRIB = tmp, tmp / "attribution.json", None
        return build_stix.build_objects(today, previous)

    def state(self, indicators: dict) -> dict:
        return dict(indicators)

    ROW = "ipv4|exact|8.8.4.4,8.8.4.4,ipv4,exact,,high,reported,,2026-12-01,,2026-12-02,FBI,https://fbi.example/r,ctx"

    def test_unchanged_indicator_keeps_modified_and_valid_until(self):
        _, day1 = self.build({"ArtexIoC_IP": [self.ROW]}, dt.date(2026, 12, 19), {})
        _, day2 = self.build({"ArtexIoC_IP": [self.ROW]}, dt.date(2027, 1, 5), self.state(day1))
        [a], [b] = day1.values(), day2.values()
        self.assertEqual(a["modified"], b["modified"])
        self.assertEqual(a["valid_until"], b["valid_until"])
        self.assertEqual(b["valid_until"], "2027-03-02T00:00:00.000Z")

    def test_removed_indicator_is_revoked(self):
        _, day1 = self.build({"ArtexIoC_IP": [self.ROW]}, dt.date(2026, 12, 19), {})
        objects, day2 = self.build({"ArtexIoC_IP": []}, dt.date(2026, 12, 20), self.state(day1))
        [obj] = [o for o in objects if o["type"] == "indicator"]
        self.assertTrue(obj["revoked"])
        self.assertEqual(obj["pattern"], "[ipv4-addr:value = '8.8.4.4']")
        self.assertEqual(obj["modified"], "2026-12-20T00:00:00.000Z")

    def test_report_url_goes_to_its_own_reporter(self):
        row = "ipv4|exact|8.8.4.4,8.8.4.4,ipv4,exact,,high,reported,,,,2026-12-02,Censys (via CipherCortex); Cisco Talos,https://talos.example/x,c"
        objects, _ = self.build({"ArtexIoC_IP": [row]}, dt.date(2026, 12, 19), {})
        [ind] = [o for o in objects if o["type"] == "indicator"]
        refs = {r["source_name"]: r.get("url") for r in ind["external_references"]}
        self.assertIsNone(refs["Censys"])  # two reporters and no attribution map: the URL is not guessed


class RepositoryTests(unittest.TestCase):
    """Checks on the committed data, so a bad build never reaches Sentinel."""

    def test_watchlists_well_formed(self):
        for name in bw.WATCHLISTS:
            path = ROOT / "watchlists" / f"{name}.csv"
            rows = list(csv.DictReader(io.StringIO(path.read_text(encoding="utf-8"))))
            self.assertTrue(rows, name)
            self.assertEqual(list(rows[0].keys()), bw.COLUMNS, name)
            self.assertLess(path.stat().st_size, bw.MAX_WATCHLIST_BYTES, name)
            keys = [r["Key"] for r in rows]
            self.assertEqual(len(keys), len(set(keys)), f"{name} has a duplicate search key")
            for r in rows:
                self.assertEqual(r["Key"], f"{r['IndicatorType']}|{r['MatchType']}|{r['Indicator'].lower()}")
            for r in rows:
                self.assertIn(r["Confidence"], ("high", "medium", "low"))
                self.assertTrue(r["Sources"], f"{name} {r['Indicator']} has no attribution")
                self.assertNotIn("\n", r["Context"])

    def test_stix_bundle_consistent(self):
        bundle = json.loads((ROOT / "stix" / "artex-iocs.json").read_text(encoding="utf-8"))
        ids = {o["id"] for o in bundle["objects"]}
        self.assertEqual(len(ids), len(bundle["objects"]), "duplicate STIX ids")
        for o in bundle["objects"]:
            for ref in [o.get("created_by_ref"), o.get("source_ref"), o.get("target_ref")]:
                if ref:
                    self.assertIn(ref, ids)
            if o["type"] == "indicator" and not o.get("revoked"):
                reporters = [r for r in o["external_references"] if r.get("external_id", "").startswith("identity--")]
                self.assertTrue(reporters, f"{o['id']} has no reporter")

    def test_taxii_pages_chain(self):
        coll = next((ROOT / "stix" / "taxii2" / "api1" / "collections").glob("*/objects"))
        page, seen = "page-0001.json", 0
        while page:
            env = json.loads((coll / page).read_text(encoding="utf-8"))
            seen += len(env["objects"])
            page = env.get("next") if env["more"] else None
        total = len(json.loads((ROOT / "stix" / "artex-iocs.json").read_text(encoding="utf-8"))["objects"])
        self.assertEqual(seen, total)


class BuildTests(unittest.TestCase):
    def test_refuses_truncated_feed(self):
        texts = {f.key: "" for f in bw.FEEDS}
        texts["aof"] = json.dumps({"user_agents": []})
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(RuntimeError):
                bw.build(texts, TODAY, Path(tmp))

    def test_offline_build_is_stable(self):
        cache = ROOT / ".cache" / "feeds"
        if not (cache / "ciphercortex.data").exists():
            self.skipTest("no cached feeds")
        texts = {f.key: (cache / f"{f.key}.data").read_text(encoding="utf-8") for f in bw.FEEDS}
        with tempfile.TemporaryDirectory() as tmp:
            first, _ = bw.build(texts, TODAY, Path(tmp))
            second, _ = bw.build(texts, TODAY, Path(tmp))
        self.assertEqual(first, second)


if __name__ == "__main__":
    unittest.main()
