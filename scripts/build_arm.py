#!/usr/bin/env python3
"""Generate deploy/azuredeploy.json: an ARM template with every analytic rule, hunting query and an
empty watchlist for each IoC list, built from the YAML in analytic-rules/ and hunting-queries/.

Needs PyYAML (pip install pyyaml). The template is checked in so "Deploy to Azure" works from the README;
CI regenerates it and fails when it is out of date.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "deploy" / "azuredeploy.json"
API = "2025-09-01"
SAVED_SEARCH_API = "2025-07-01"
OPS = {"gt": "GreaterThan", "lt": "LessThan", "eq": "Equal", "ne": "NotEqual"}
WATCHLIST_COLUMNS = ("Key,Indicator,IndicatorType,MatchType,Keyword,Confidence,Category,Port,FirstSeen,LastSeen,"
                     "Added,Sources,Reference,Context")


def iso_duration(value: str) -> str:
    m = re.fullmatch(r"(\d+)([mhd])", value.strip())
    if not m:
        raise ValueError(f"unsupported duration {value!r}")
    n, unit = m.groups()
    return f"P{n}D" if unit == "d" else f"PT{n}{unit.upper()}"


def arm_string(text: str) -> str:
    """ARM evaluates strings that start with '[' as expressions; '[[' escapes it."""
    return "[" + text if text.startswith("[") else text


def rule_resource(rule: dict) -> dict:
    props = {
        "displayName": rule["name"],
        "description": rule["description"].strip(),
        "severity": rule["severity"],
        "enabled": "[parameters('enableRules')]",
        "query": arm_string(rule["query"]),
        "queryFrequency": iso_duration(rule["queryFrequency"]),
        "queryPeriod": iso_duration(rule["queryPeriod"]),
        "triggerOperator": OPS[rule["triggerOperator"]],
        "triggerThreshold": rule["triggerThreshold"],
        "suppressionDuration": rule.get("suppressionDuration", "PT1H"),
        "suppressionEnabled": rule.get("suppressionEnabled", False),
        "tactics": rule.get("tactics", []),
        "techniques": sorted({t.split(".")[0] for t in rule.get("relevantTechniques", [])}),
        "entityMappings": rule.get("entityMappings", []),
        "customDetails": rule.get("customDetails", {}),
        "alertDetailsOverride": rule.get("alertDetailsOverride", {}),
        "eventGroupingSettings": rule.get("eventGroupingSettings", {"aggregationKind": "AlertPerResult"}),
        "incidentConfiguration": rule.get("incidentConfiguration", {"createIncident": True}),
        "templateVersion": rule.get("version", "1.0.0"),
    }
    return {
        "type": "Microsoft.SecurityInsights/alertRules",
        "apiVersion": API,
        "scope": "[format('Microsoft.OperationalInsights/workspaces/{0}', parameters('workspaceName'))]",
        "name": rule["id"],
        "kind": "Scheduled",
        "dependsOn": [f"[resourceId('Microsoft.OperationalInsights/workspaces/providers/Watchlists', parameters('workspaceName'), 'Microsoft.SecurityInsights', '{w}')]"
                      for w in sorted(set(re.findall(r"_GetWatchlist\('(\w+)'\)", rule["query"])))],
        "properties": props,
    }


def hunting_resource(q: dict) -> dict:
    tags = [{"name": "description", "value": q["description"].strip()[:1000]}]
    if q.get("tactics"):
        tags.append({"name": "tactics", "value": ",".join(q["tactics"])})
    if q.get("relevantTechniques"):
        tags.append({"name": "techniques", "value": ",".join(q["relevantTechniques"])})
    return {
        "type": "Microsoft.OperationalInsights/workspaces/savedSearches",
        "apiVersion": SAVED_SEARCH_API,
        "name": f"[format('{{0}}/{{1}}', parameters('workspaceName'), '{q['id']}')]",
        "properties": {
            "category": "Hunting Queries",
            "displayName": q["name"],
            "query": arm_string(q["query"]),
            "version": 2,
            "tags": tags,
        },
    }


def watchlist_resource(alias: str, description: str) -> dict:
    # Created empty (header only); scripts/sync_sentinel.py or the daily workflow fills it.
    return {
        "type": "Microsoft.OperationalInsights/workspaces/providers/Watchlists",
        "apiVersion": API,
        "name": f"[concat(parameters('workspaceName'), '/Microsoft.SecurityInsights/{alias}')]",
        "condition": "[parameters('createWatchlists')]",
        "properties": {
            "displayName": alias,
            "provider": "haveibeenartexed-sentinel",
            "source": f"{alias}.csv",
            "description": f"{description}. Filled daily from https://github.com/jusso-dev/haveibeenartexed-sentinel",
            "itemsSearchKey": "Key",
            "contentType": "text/csv",
            "numberOfLinesToSkip": 0,
            "rawContent": WATCHLIST_COLUMNS + "\r\n",
            "labels": ["ARTEX", "IoC"],
        },
    }


def build() -> dict:
    meta = json.loads((ROOT / "watchlists" / "meta.json").read_text(encoding="utf-8"))
    rules = [yaml.safe_load(p.read_text(encoding="utf-8")) for p in sorted((ROOT / "analytic-rules").glob("*.yaml"))]
    hunts = [yaml.safe_load(p.read_text(encoding="utf-8")) for p in sorted((ROOT / "hunting-queries").glob("*.yaml"))]
    resources = [watchlist_resource(a, w["description"]) for a, w in meta["watchlists"].items()]
    resources += [rule_resource(r) for r in rules]
    resources += [hunting_resource(q) for q in hunts]
    return {
        "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
        "contentVersion": "1.0.0.0",
        "metadata": {"description": "ARTEX IoC analytic rules, hunting queries and watchlists for Microsoft Sentinel. "
                                    "Generated by scripts/build_arm.py; do not edit by hand."},
        "parameters": {
            "workspaceName": {"type": "string", "metadata": {"description": "Log Analytics workspace with Microsoft Sentinel"}},
            "enableRules": {"type": "bool", "defaultValue": True,
                            "metadata": {"description": "Enable the analytic rules on deployment"}},
            "createWatchlists": {"type": "bool", "defaultValue": True,
                                 "metadata": {"description": "Create the empty ArtexIoC_* watchlists. Set false on redeploy "
                                                             "so the filled watchlists are not touched."}},
        },
        "resources": resources,
    }


def main() -> int:
    text = json.dumps(build(), indent=2, ensure_ascii=False) + "\n"
    if "--check" in sys.argv:
        if not OUT.exists() or OUT.read_text(encoding="utf-8") != text:
            print("deploy/azuredeploy.json is out of date: run python3 scripts/build_arm.py", file=sys.stderr)
            return 1
        print("deploy/azuredeploy.json is up to date")
        return 0
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(text, encoding="utf-8")
    print(f"  wrote {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
