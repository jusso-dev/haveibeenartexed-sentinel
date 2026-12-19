# haveibeenartexed-sentinel

[![validate](https://github.com/jusso-dev/haveibeenartexed-sentinel/actions/workflows/validate.yml/badge.svg)](https://github.com/jusso-dev/haveibeenartexed-sentinel/actions/workflows/validate.yml)
![STIX 2.1](https://img.shields.io/badge/STIX-2.1-e5484d)
![TLP:CLEAR](https://img.shields.io/badge/TLP-CLEAR-e5484d)
[![MIT licence](https://img.shields.io/badge/licence-MIT-e5484d)](LICENSE)

Microsoft Sentinel and Defender XDR content that answers one question: **did ARTEX reach us?**

ARTEX is an open-source agentic offensive framework that threat actors use to automate recon,
exploitation and post-exploitation (see the [FBI FLASH](https://www.ic3.gov/csa/2026/261113.pdf) and
[Microsoft's report](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/)).
This repository turns the public ARTEX indicator feeds into Sentinel watchlists, analytic rules,
hunting queries, Defender XDR advanced hunting queries and STIX 2.1. It is updated daily.

It is the Sentinel companion to [ferlosec/haveibeenartexed](https://github.com/ferlosec/haveibeenartexed),
which checks single IPs, logs and servers from the command line.

## What is in it

| Path | What |
|---|---|
| [`watchlists/`](watchlists/) | Seven Sentinel watchlists (CSV), rebuilt daily: `ArtexIoC_IP`, `_Domain`, `_Url`, `_FileHash`, `_UserAgent`, `_Artifact`, `_CVE` |
| [`analytic-rules/`](analytic-rules/) | Eight scheduled analytic rules that alert on matches in firewall, network, endpoint, identity, cloud and web logs |
| [`hunting-queries/`](hunting-queries/) | Five 30-day retro-hunts at every confidence level, and a CVE exposure report |
| [`defender-xdr/`](defender-xdr/) | Advanced hunting queries for the Defender portal that read the lists straight from GitHub, no Sentinel needed |
| [`stix/`](stix/) | STIX 2.1 bundles and a static TAXII 2.1 tree, with the original reporter of every indicator |
| [`deploy/azuredeploy.json`](deploy/azuredeploy.json) | One ARM template: every rule, hunting query and watchlist |
| [`ATTRIBUTION.md`](ATTRIBUTION.md) | Every reporter, what they reported and links to their reports |

Current counts are in [`watchlists/meta.json`](watchlists/meta.json).

## Where the logs come from

The rules look for ARTEX indicators in every log source Sentinel and Defender XDR commonly hold.
`union isfuzzy=true` skips tables your workspace does not have, so every rule runs everywhere.

| Rule | Indicators | Logs searched |
|---|---|---|
| IP in firewall and network logs | addresses and ranges | `CommonSecurityLog` (Palo Alto, Fortinet, Check Point, Cisco and any CEF firewall), Azure Firewall `AZFWNetworkRule`, `AZFWNatRule`, `AZFWThreatIntel`, `AZFWIdpsSignature` |
| IP in Defender XDR | addresses and ranges | `DeviceNetworkEvents`, `DeviceLogonEvents`, `IdentityLogonEvents`, `CloudAppEvents` |
| IP in cloud and identity logs | addresses and ranges | `SigninLogs`, `AADNonInteractiveUserSignInLogs`, `AzureActivity`, `OfficeActivity`, `AWSCloudTrail` |
| Domain or URL | domains (and subdomains), URLs | `DnsEvents`, `AZFWDnsQuery`, `AZFWApplicationRule`, `CommonSecurityLog`, `DeviceNetworkEvents`, `DeviceFileEvents`, `EmailUrlInfo`, `UrlClickEvents` |
| File hash | SHA256, SHA1, MD5 | `DeviceFileEvents`, `DeviceProcessEvents`, `DeviceImageLoadEvents`, `EmailAttachmentInfo`, `AlertEvidence`, `CommonSecurityLog` |
| ARTEX user agent | exact, prefix, suffix, contains and glob patterns | `W3CIISLog`, `AppServiceHTTPLogs`, `AGWAccessLogs`, `CommonSecurityLog`, sign-in logs, `CloudAppEvents`, `AWSCloudTrail` |
| Probe paths, webshells, markers | URI markers, webshell names, ARTEX strings | `W3CIISLog`, `AppServiceHTTPLogs`, `AGWAccessLogs`, `CommonSecurityLog` |
| Endpoint artifacts | dropped files, folders, scheduled tasks, command-line markers | `DeviceFileEvents`, `DeviceProcessEvents`, `DeviceEvents` |

## How noise is kept down

Single indicators go stale and anyone can set a user agent, so:

- Every indicator has a **confidence**: high, medium or low. **Rules alert on high and medium only.**
  The hunting queries show everything.
- A medium confidence address that was **blocked every time** does not alert. Severity goes up to High when a
  high confidence indicator got through, a sign-in succeeded, or a webshell answered.
- **ARTEX console sightings** older than 45 days are low confidence: hosting addresses get reassigned.
- **Generic clients** (`python-requests`, `curl`, stock browser strings) are low confidence, and shared services
  ARTEX abuses (`dnslog.cn`, `webhook.site`) are capped low in [`config/downgrade.csv`](config/downgrade.csv).
- LLM API endpoints that feeds list as ARTEX back ends (`api.anthropic.com`, `api.deepseek.com` and others)
  are dropped by [`config/allowlist.csv`](config/allowlist.csv). Everyone uses them.
- Private, reserved and documentation addresses and ranges wider than /16 are never listed.

## Attribution

Every row names who reported it and where (the `Key` column is the watchlist search key,
`type|match|indicator`, so the same value listed as two types never collides):

```text
Indicator,...,Confidence,...,Sources,Reference
1.12.231.91,...,medium,...,Censys (via CipherCortex); Cisco Talos (direct and via CipherCortex); ...,https://raw.githubusercontent.com/Cisco-Talos/IOCs/main/2026/11/artex-and-beyond.txt
```

`Sources` lists each original reporter and the feed it came through; `Reference` is the report. Alerts carry
both in their custom details. [`watchlists/attribution.json`](watchlists/attribution.json) keeps every
reporter's own report URLs per indicator. In STIX, each reporter is an `identity`, and each indicator lists its
reporters in `external_references`, each with that reporter's report URL. [`ATTRIBUTION.md`](ATTRIBUTION.md) has the full table.

## Install

### 1. Deploy the rules, hunting queries and watchlists

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fjusso-dev%2Fhaveibeenartexed-sentinel%2Fmain%2Fdeploy%2Fazuredeploy.json)

Or with the Azure CLI:

```sh
az deployment group create -g <resource-group> \
  --template-file deploy/azuredeploy.json \
  --parameters workspaceName=<workspace>
```

The template creates empty watchlists. When you redeploy to pick up new rules, pass
`createWatchlists=false` so your filled watchlists are left alone.

### 2. Fill the watchlists, and keep them current

Pick one:

- **Script** (any machine with Python 3.11+ and the Azure CLI, signed in with Microsoft Sentinel Contributor on
  the workspace):

  ```sh
  git pull && python3 scripts/sync_sentinel.py \
    --subscription <id> --resource-group <rg> --workspace <workspace>
  ```

  It deletes rows that left the feeds and uploads new and changed rows. `--dry-run` shows what would change.
  Run it daily from cron, an Automation runbook or a Logic App.
- **GitHub Actions in your fork:** set the repository variables listed in
  [`.github/workflows/sync-sentinel.yml`](.github/workflows/sync-sentinel.yml) and add a federated credential for
  your app registration. It syncs on every update.
- **Manual:** Sentinel > Watchlists > the list > Update watchlist > Bulk update, with the CSV from `watchlists/`.
  Bulk update only adds rows, so delete and recreate the watchlist now and then.

### 3. Optional: Threat Intelligence

To get the indicators into Sentinel's Threat Intelligence (and Microsoft's own TI-matching rules) as well:

- **Upload API:** `python3 scripts/sync_sentinel.py ... --stix --workspace-id <workspace GUID>` uploads
  `stix/artex-iocs.json` through the Sentinel STIX objects upload API (preview).
- **Manual:** Threat intelligence > Import > STIX file, with `stix/artex-iocs-high.json`.

### Defender XDR without Sentinel

Paste a query from [`defender-xdr/`](defender-xdr/) into Advanced hunting. They read the lists from this
repository with `externaldata`, so they are always current. To make one a custom detection rule, set
`lookback = 1h` and run it hourly.

## STIX 2.1 and TAXII

| File | |
|---|---|
| [`stix/artex-iocs.json`](stix/artex-iocs.json) | Every indicator, reporter identities, the ARTEX malware object and `indicates` relationships |
| [`stix/artex-iocs-high.json`](stix/artex-iocs-high.json) | High confidence only, for blocking |
| [`stix/taxii2/`](stix/taxii2/) | A static TAXII 2.1 tree: discovery, API root, collection, manifest and objects in pages of 1,000 |

Indicator ids are stable across runs. `modified` changes only when an indicator changes, and `valid_until`
is fixed by the indicator's last evidence date (90 days for addresses and URLs, 180 for domains). Indicators that leave
the feeds are published with `revoked: true` for 30 days, so incremental consumers remove them too.
Every object is marked TLP:CLEAR and passes the OASIS `stix2-validator`.

The TAXII tree is static files served from GitHub, so there is no `added_after` filtering, no paging by query
string and no authentication: clients read `discovery.json`, then follow the collection's `objects/page-0001.json`
and each page's `next`. Sentinel's TAXII connector needs a live TAXII server; for Sentinel, use the upload API
or the watchlists instead.

Base URL: `https://raw.githubusercontent.com/jusso-dev/haveibeenartexed-sentinel/main/stix/taxii2/discovery.json`

## Indicator feeds

| Feed | Licence | What it adds |
|---|---|---|
| [ThreatDefence agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections) | MIT | curated indicators, the console exposure list, the ARTEX proxy pool |
| [CipherCortex artex-iocs](https://github.com/CipherCortex/artex-iocs) | MIT | the largest aggregation: vendor reports, hashes, paths, markers, CVEs |
| [AOF User-Agent Tracker](https://github.com/SakshamInABox/aof-ua-tracker) | MIT | ARTEX user agents with match patterns |
| [Cisco Talos IOCs](https://github.com/Cisco-Talos/IOCs/blob/main/2026/11/artex-and-beyond.txt) | CC0 | ARTEX infrastructure addresses |
| [FBI FLASH 20261113-001](https://www.ic3.gov/csa/2026/261113.pdf) | public domain | addresses and domains, as transcribed by ferlosec/haveibeenartexed |

ARTEX forks AntiFox and ScopeWeaver are included; other agentic frameworks are not. A feed that returns fewer
rows than expected is rejected and the last good copy is kept, so a broken upstream never empties a watchlist.

To add your own confirmed indicators, add rows to [`config/manual_iocs.csv`](config/manual_iocs.csv).

## Build it yourself

```sh
scripts/update.sh              # download the feeds, rebuild watchlists, STIX and ATTRIBUTION.md, run tests
python3 scripts/build_arm.py   # regenerate the ARM template after editing a rule (needs PyYAML)
dotnet run --project tools/KqlValidator -- .   # check every query against Sentinel table schemas
```

Only the Python standard library is needed for the daily build.

## Validation

On every push, CI:

- checks every query with Microsoft's `Kusto.Language` parser against the real Sentinel and Defender XDR table
  schemas in [`tools/schemas/`](tools/schemas/) (unknown tables, columns, functions and type errors fail),
  on Linux and Windows
- runs Microsoft's [arm-ttk](https://github.com/Azure/arm-ttk) on the ARM template
- validates the STIX bundles with the OASIS validator
- runs the unit tests and checks that generated files are current

## Before you rely on it

- The indicators come from public reporting. A match is a lead to investigate, not proof of compromise.
- Addresses get reassigned. Check the `LastSeen` and `Added` columns, and the report behind the indicator.
- The rules run hourly over the last 70 minutes, so late runs leave no gap; incident grouping merges the overlap.
  After the first sync, run the hunting queries to cover the past 30 days.
- The rules match IPv4 ranges; IPv6 ranges (`cidr6`) are matched by the 30-day IP hunt.

## Licence

MIT, see [LICENSE](LICENSE). Feed data stays under its own licence; see [NOTICE](NOTICE).
