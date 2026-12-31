# Attribution

Every indicator in this repository credits the organisation that first reported it. This file is
generated from the watchlists on 2026-12-31; do not edit it by hand.

Each watchlist row has a `Sources` column (the reporters, and the feed each one came through) and a
`Reference` column (the report URL). The STIX 2.1 bundles in [`stix/`](stix/) carry the same
attribution: one `identity` object per reporter, and `external_references` on each indicator.

## Feeds

| Feed | Licence | Rows used |
|---|---|---|
| [ThreatDefence agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections/blob/main/iocs/indicators.csv) | MIT | 384 |
| [ThreatDefence agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections/blob/main/exposure/consoles.csv) | MIT | 3,754 |
| [ThreatDefence agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections/blob/main/exposure/artex-proxy-pool.csv) | MIT | 10 |
| [CipherCortex artex-iocs](https://github.com/CipherCortex/artex-iocs/blob/main/iocs.csv) | MIT | 8,465 |
| [AOF User-Agent Tracker](https://aof.s4.nz/data/user-agents.json) | MIT | 182 |
| [Cisco Talos](https://github.com/Cisco-Talos/IOCs/blob/main/2026/11/artex-and-beyond.txt) | CC0-1.0 | 2,546 |
| [FBI FLASH 20261113-001 (transcribed by ferlosec/haveibeenartexed)](https://github.com/ferlosec/haveibeenartexed/blob/main/src/haveibeenartexed/data/feed/fbi/261113.csv) | US government work (public domain) | 29 |

Only the feeds' public files are used; the licence of each feed applies to its data.

## Reporters

| Reporter | IPs | Domains | URLs | Hashes | User agents | Artifacts | CVEs | Reached us via | Reports |
|---|---:|---:|---:|---:|---:|---:|---:|---|---|
| Censys | 3,847 | 1 |  |  |  | 1 | 1 | CipherCortex, ThreatDefence | [1](https://censys.com/blog/artex-agentic-asbestos/) |
| Shodan | 3,839 |  |  |  |  |  |  | CipherCortex |  |
| ReversingLabs | 3,126 |  |  | 193 | 2 | 1 |  | CipherCortex, ThreatDefence | [1](https://3375217.fs1.hubspotusercontent-na1.net/hubfs/3375217/ReveringLabs_IOCs_artex.csv) [2](https://www.reversinglabs.com/blog/threat-researchers-notebook-detection-strategies-for-artex-and-related-forks) [3](https://www.reversinglabs.com/blog/threat-researchers-notebook-nukerat) |
| ThreatDefence | 3,289 | 4 | 6 |  | 4 | 13 |  | direct | [1](https://github.com/ThreatDefence/agentic-attack-detections/blob/main/exposure/consoles.csv) [2](https://threatdefence.com/article/artex-agentic-attack-framework-detection-hunting) [3](https://github.com/BaaRai/ARTEX) |
| Cisco Talos | 2,546 |  |  |  |  |  |  | CipherCortex, direct | [1](https://github.com/Cisco-Talos/IOCs/blob/main/2026/11/artex-and-beyond.txt) [2](https://raw.githubusercontent.com/Cisco-Talos/IOCs/main/2026/11/artex-and-beyond.txt) [3](https://3375217.fs1.hubspotusercontent-na1.net/hubfs/3375217/ReveringLabs_IOCs_artex.csv) |
| AOF User-Agent Tracker |  |  |  |  | 178 |  |  | direct | [1](https://aws.amazon.com/blogs/security/how-to-detect-and-defend-against-artex-ai-agent-activity-in-your-aws-environment/) [2](https://securitylabs.datadoghq.com/articles/artex-agentic-attacks-aws-environments/) [3](https://www.esentire.com/security-advisories/increase-in-artex-and-other-autonomous-penetration-testing-framework-usage) |
| FBI FLASH 20261113-001 | 126 | 1 |  |  | 1 |  |  | CipherCortex, direct | [1](https://www.ic3.gov/PSA/2026/PSA261205) [2](https://www.ic3.gov/CSA/2026/261113.csv) [3](https://www.ic3.gov/CSA/2026/261113.pdf) |
| Group-IB | 16 |  |  | 111 |  |  |  | CipherCortex | [1](https://www.group-ib.com/blog/cybersuperman-ai-agent/) |
| FBI PSA I-120526-PSA | 102 |  |  |  | 1 |  |  | ThreatDefence | [1](https://www.ic3.gov/PSA/2026/PSA261205) |
| Microsoft Threat Intelligence | 43 | 2 | 5 | 20 | 3 | 20 |  | CipherCortex, ThreatDefence | [1](https://www.microsoft.com/en-us/security/blog/2026/12/14/agentic-offensive-framework-used-software-supply-chain-attack-affecting-hundreds/) [2](https://www.microsoft.com/en-us/security/blog/2026/12/22/storm-3429-aofs-targets-ivanti-integration-credentials-microsoft-graph-reconnaissance-mailbox-access/) [3](https://www.microsoft.com/en-us/security/blog/2026/11/06/artex-abuse-expands-as-cybercriminals-target-financial-sector/) |
| Wiz Research | 78 |  |  |  | 2 | 3 |  | CipherCortex, ThreatDefence | [1](https://www.wiz.io/blog/agentic-attacks-artex-offensive-ai-frameworks) [2](https://www.wiz.io/blog/artex-in-the-wild-storm-0940-expands-targeting-of-it-and-software-vendors) |
| VulnCheck | 35 |  |  |  | 3 | 15 | 13 | CipherCortex | [1](https://www.vulncheck.com/blog/hunting-for-artex) |
| Ido Naor (@IdoNaor1 / Security Joes) | 1 | 1 |  | 51 |  | 3 | 1 | CipherCortex | [1](https://x.com/IdoNaor1/status/2138020455046934712) [2](https://x.com/IdoNaor1/status/2138591010175197449) [3](https://x.com/IdoNaor1/status/2137669267763896479) |
| DIVD and Merlon | 1 |  |  | 24 |  | 27 |  | CipherCortex | [1](https://csirt.divd.nl/downloads/DIVD-2026-00014/DIVD-2026-00014-forensics-report.pdf) |
| SOCRadar |  | 1 |  | 20 | 2 | 25 |  | CipherCortex | [1](https://socradar.io/blog/global-nemesiis-pandemic/) [2](https://socradar.io/wp-content/uploads/2026/12/artex-agents-us-government-networks.pdf) |
| Amazon Threat Intelligence | 11 |  |  |  | 10 | 15 | 2 | CipherCortex | [1](https://aws.amazon.com/blogs/security/how-to-detect-and-defend-against-artex-ai-agent-activity-in-your-aws-environment/) [2](https://aws.amazon.com/blogs/security/amazon-threat-intelligence-observes-threat-actors-running-cybercrime-campaigns-with-artex-ai-agents/) |
| Chainstack | 5 | 1 | 2 | 8 |  | 22 |  | CipherCortex | [1](https://chainstack.com/security-incident-nov-2026/) |
| James Brine | 24 |  |  |  | 4 | 6 |  | CipherCortex | [1](https://jamesbrine.com.au/intel/artex/) |
| Accenture | 13 | 1 |  |  |  | 14 |  | CipherCortex | [1](https://accenture.github.io/cyber-intelligence/artex-intrusion/) |
| Arctic Wolf Labs | 7 | 1 |  |  | 15 | 5 |  | CipherCortex, ThreatDefence | [1](https://arcticwolf.com/resources/blog/agentic-intrusions-in-the-wild/) [2](https://github.com/rtkwlf/wolf-tools/blob/main/pack_alerts/202611-antifox-alibaba-hosted-platforms-facilitate-web-cloud-intrusions/README.md) |
| Previdian | 1 |  |  |  | 2 | 10 | 14 | CipherCortex | [1](https://blog.previdian.com/artex-traffic-previdian-threat-intelligence-report-november-2026/) [2](https://blog.previdian.com/uncovering-an-artex-linked-offensive-operation-in-the-wild/) |
| CrowdStrike | 13 | 4 | 1 | 3 |  | 4 |  | CipherCortex, ThreatDefence | [1](https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/) [2](https://www.crowdstrike.com/en-us/blog/unknown-threat-actor-uses-artex-to-target-south-korean-finance/) [3](https://www.crowdstrike.com/en-us/blog/new-details-vapor-panda-global-artex-campaign/) |
| Datadog Security Labs | 10 | 1 |  |  | 10 | 4 |  | CipherCortex, ThreatDefence | [1](https://securitylabs.datadoghq.com/articles/artex-agentic-attacks-aws-environments/) |
| hub.ivanti.com | 25 |  |  |  |  |  |  | CipherCortex | [1](https://hub.ivanti.com/s/article/Ivanti-IT-Service-Management-Security-Incident?language=en_US) |
| NYDFS alert | 22 | 2 |  |  |  |  |  | CipherCortex | [1](https://www.dfs.ny.gov/industry_guidance/industry_letters/20261121-cybersecurity-alert-Artex-AI) |
| Hunt.io | 12 | 5 |  | 1 |  | 2 | 3 | CipherCortex | [1](https://hunt.io/blog/ai-agents-targeting-aerospace-defense-suppliers) [2](https://hunt.io/blog/artex-south-korea-bank-infrastructure) |
| Researcher posts on X | 8 | 1 |  |  | 1 | 13 |  | CipherCortex | [1](https://x.com/Darkfibr3/status/2131868844017037565) [2](https://x.com/crocodylii/status/2135333049508433927) [3](https://x.com/akaclandestine/status/2129304301818593506) |
| thehackernews.com | 23 |  |  |  |  |  |  | CipherCortex | [1](https://thehackernews.com/2026/12/ivanti-takes-cloud-itsm-offline-after.html) |
| eSentire | 11 |  |  |  | 9 | 1 |  | CipherCortex | [1](https://www.esentire.com/security-advisories/increase-in-artex-and-other-autonomous-penetration-testing-framework-usage) [2](https://www.esentire.com/blog/iis-it-over-yet-tracking-nemesiis-exploitation-and-post-compromise-activity) |
| Eye Security | 1 | 6 |  |  | 2 | 12 |  | CipherCortex, ThreatDefence | [1](https://labs.eye.security/how-we-defended-against-an-ai-driven-attack/) |
| Lupovis | 1 |  |  |  | 3 | 16 |  | CipherCortex | [1](https://www.lupovis.io/blog/ai-agent-hong-kong-travellers-unflown-call-list) [2](https://www.lupovis.io/blog/artex-ai-agent-19-hours-137-products-how-to-detect) |
| vulncheck.com | 18 |  |  |  |  |  | 2 | CipherCortex | [1](https://www.vulncheck.com/blog/hunting-for-artex) |
| Atos | 3 |  |  | 16 |  |  |  | CipherCortex | [1](https://atos.ai/sites/default/files/2026-12/atos-tirc-research-artex-intrusion.pdf) |
| Palo Alto Unit 42 | 13 | 2 |  |  | 2 | 2 |  | CipherCortex, ThreatDefence | [1](https://raw.githubusercontent.com/PaloAltoNetworks/Unit42-timely-threat-intel/main/2026-12-21-ARTEX-agent-prompts-and-attacks.txt) [2](https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-10-30-activity-using-ARTEX-agentic-AI.txt) [3](https://raw.githubusercontent.com/PaloAltoNetworks/Unit42-timely-threat-intel/main/2026-12-15-ARTEX-use-in-CL-CRI-1331-activity.txt) |
| GitHub researcher reports | 1 | 1 | 5 | 9 |  |  |  | CipherCortex | [1](https://github.com/sophoslabs/IoCs/blob/master/NemesIIS_IOCs_Dec2026.csv) [2](https://fieldeffect.com/blog/nemesiis-how-the-campaign-evolved) |
| Terrace Networks |  |  |  |  | 9 | 7 |  | CipherCortex | [1](https://www.terracenetworks.com/blog/2026-11-23-artex-agent-traffic-indicators/) |
| Huntback | 1 |  |  | 10 | 1 | 3 |  | CipherCortex | [1](https://huntback.io/blog/ai-pentest-console-south-korean-university-global-admin) [2](https://www.group-ib.com/blog/cybersuperman-ai-agent/) [3](https://infrawatch.com/blog/artex-us-government-servers-nemesiis) |
| SentinelOne | 7 | 3 |  | 2 |  | 1 | 2 | CipherCortex | [1](https://www.sentinelone.com/blog/artex-unmasked-the-rise-of-ai-powered-artex-in-cybercrime-espionage/) |
| Check Point Research | 14 |  |  |  |  |  |  | CipherCortex | [1](https://research.checkpoint.com/2026/hacking-on-autopilot-inside-artex-cybercrime-campaigns/) |
| Cisco Talos and ReversingLabs | 14 |  |  |  |  |  |  | ThreatDefence | [1](https://github.com/Cisco-Talos/IOCs/blob/main/2026/11/artex-and-beyond.txt) |
| BI.ZONE | 3 | 1 | 2 |  |  | 7 |  | CipherCortex | [1](https://bi.zone/expertise/blog/kak-zloumyshlenniki-ispolzuyut-ii-v-atakakh-na-rossiyskie-kompanii/) |
| Darktrace | 7 | 3 |  |  |  | 3 |  | CipherCortex | [1](https://www.darktrace.com/blog/agentic-attacks-in-the-wild-inside-three-artex-investigations) |
| Threat Landscape | 13 |  |  |  |  |  |  | ThreatDefence | [1](https://threatlandscape.io/blog/antifox-artex-agentic-platform-iis-webshell-aws-secrets) |
| Cypho | 5 | 1 |  |  | 3 | 3 |  | CipherCortex | [1](https://cypho.io/blogs/artex-ai-pentest-agents-in-the-wild) |
| flare.io | 5 |  |  |  |  | 4 | 3 | CipherCortex | [1](https://flare.io/learn/resources/blog/lola-ai-agent-storm-3358-artex-driven-bank-intrusions) |
| InfraWatch |  |  |  | 5 | 2 | 5 |  | CipherCortex | [1](https://infrawatch.com/blog/artex-us-government-servers-nemesiis) [2](https://x.com/Darkfibr3/status/2131868844017037565) |
| NVISO Labs | 1 | 1 |  | 9 |  | 1 |  | CipherCortex | [1](https://blog.nviso.eu/2026/11/23/artex-fog0003-zqagent-backdoor/) |
| Blackpoint Cyber |  |  |  | 3 |  | 8 |  | CipherCortex | [1](https://blackpointcyber.com/blog/nemesiis-exploitation-attempts-and-asp-net-machine-key-target/) [2](https://www.esentire.com/blog/iis-it-over-yet-tracking-nemesiis-exploitation-and-post-compromise-activity) |
| Etugen | 3 | 2 |  |  |  | 5 |  | CipherCortex | [1](https://etugen.io/blog/artex-autonomous-swarm-financial-igaming/) |
| Exaforce | 10 |  |  |  |  |  |  | CipherCortex | [1](https://www.exaforce.com/blogs/silent-claimant-artex-aws-data-exfiltration) |
| JFrog |  | 2 |  | 7 |  | 1 |  | CipherCortex | [1](https://research.jfrog.com/post/the-agent-that-robbed-itself-an-ai-driven-hugging-face-malware-campaign-leaks-its-own-operator/) |
| SafeDep |  |  |  |  |  | 10 |  | CipherCortex | [1](https://safedep.io/blog/artex-in-the-wild) |
| Bitrise incident report | 5 |  |  |  | 4 |  |  | CipherCortex | [1](https://bitrise.io/artex-incident-report) |
| Zafran | 2 | 1 |  | 1 |  | 3 | 2 | CipherCortex | [1](https://www.zafran.io/resources/ai-agents-breached-federal-agencies) |
| MalwareMustDie MMD-072-2026 |  | 6 |  |  | 2 |  |  | ThreatDefence | [1](https://blog.malwaremustdie.org/2026/11/mmd-072-2026-artex-detection-signature.html) |
| Cynet | 1 | 1 | 1 | 1 |  | 2 | 1 | CipherCortex | [1](https://www.cynet.com/blog/beyond-recon-what-cynet-telemetry-reveals-about-nemesiis-cve-2026-142748-ransomware-staging-artex-fleet-and-active-post-exploitation/) [2](https://blackpointcyber.com/blog/nemesiis-exploitation-attempts-and-asp-net-machine-key-target/) [3](https://www.esentire.com/blog/iis-it-over-yet-tracking-nemesiis-exploitation-and-post-compromise-activity) |
| Binary Defense |  |  |  |  |  | 6 |  | CipherCortex | [1](https://binarydefense.com/resources/blog/the-art-of-exploitation-what-artex-leaves-behind) |
| Dosu incident report | 2 | 3 | 1 |  |  |  |  | CipherCortex | [1](https://dosu.dev/security/incident-2026-11-02) |
| Field Effect |  |  |  | 1 |  | 5 |  | CipherCortex | [1](https://fieldeffect.com/blog/nemesiis-how-the-campaign-evolved) [2](https://www.esentire.com/blog/iis-it-over-yet-tracking-nemesiis-exploitation-and-post-compromise-activity) |
| Norforge | 3 | 3 |  |  |  |  |  | CipherCortex | [1](https://norforge.com/blog/camouflaged-artex) |
| Fortinet |  | 2 |  | 3 |  |  |  | ThreatDefence | [1](https://www.fortinet.com/blog/threat-research/t-sql-being-abused-to-deliver-malware-on-compromised-ms-sql-servers) |
| Google Threat Intelligence Group |  | 1 |  |  |  | 4 |  | ThreatDefence | [1](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks) |
| Huntress | 3 |  |  |  |  | 2 |  | CipherCortex | [1](https://www.huntress.com/blog/vendor-credential-enables-unauthorized-access) [2](https://www.huntress.com/blog/detecting-artex-intrusions) |
| Sophos | 2 |  |  | 3 |  |  |  | CipherCortex | [1](https://www.sophos.com/en-us/blog/backstage-at-an-artex-financial-campaign) |
| lupovis.io | 2 |  |  |  | 1 | 1 |  | CipherCortex | [1](https://www.lupovis.io/blog/artex-ai-agent-19-hours-137-products-how-to-detect) [2](https://www.lupovis.io/blog/ai-agent-hong-kong-travellers-unflown-call-list) |
| ExtraHop |  |  |  |  | 3 |  |  | ThreatDefence | [1](https://www.extrahop.com/blog/artext-inside-an-agentic-attack-framework) |
| Hudson Rock |  |  |  |  |  | 3 |  | CipherCortex | [1](https://www.infostealers.com/article/how-infostealer-credentials-fuel-artex-attacks/) |
| Marco Pedrinazzi (inthecyber.com) | 3 |  |  |  |  |  |  | CipherCortex | [1](https://posts.inthecyber.com/tales-of-an-ollama-honeypot-part-9-how-artex-fell-into-my-trap-and-exposed-two-campaigns-b00c022d0313) |
| RST Cloud | 3 |  |  |  |  |  |  | ThreatDefence | [1](https://www.rstcloud.com/hunting-ai-harnesses-cairn-artex-pentagi/) |
| BleepingComputer |  |  |  |  | 2 |  |  | CipherCortex | [1](https://www.bleepingcomputer.com/news/security/workos-says-attacker-used-artex-ai-to-breach-internal-sales-app/) |
| Brandefense |  |  |  | 2 |  |  |  | CipherCortex | [1](https://brandefense.io/odin-research/reports/operation-ledgerswarm-one-operator-s-ai-agent-campaign-against-payments/) |
| cyber-threat.net |  |  |  | 2 |  |  |  | CipherCortex | [1](https://cyber-threat.net/hunt-crafty-falcon-rs1-staging-artex/) |
| Digital Daily (ddaily.co.kr) | 2 |  |  |  |  |  |  | CipherCortex | [1](https://www.ddaily.co.kr/page/view/2026120716545980669) |
| DIVD |  |  |  |  |  |  | 2 | CipherCortex | [1](https://www.divd.nl/hacked/) [2](https://www.linkedin.com/posts/divd-nl_let-us-introduce-you-to-artex-now-that-our-activity-7521918922900754436-FSF-) |
| Dragos |  |  |  |  | 2 |  |  | CipherCortex, ThreatDefence | [1](https://www.dragos.com/blog/ai-supply-chain-security-canary-tokens) |
| First-hand edge (CDN and WAF) logs reported in issue 120 |  |  |  |  | 1 | 1 |  | ThreatDefence | [1](https://github.com/ThreatDefence/agentic-attack-detections/issues/120) |
| Flare |  |  |  |  |  | 2 |  | CipherCortex | [1](https://flare.io/learn/resources/blog/lola-ai-agent-storm-3358-artex-driven-bank-intrusions) |
| Frappe | 2 |  |  |  |  |  |  | CipherCortex | [1](https://frappe.io/blog/frappe-cloud/security-incident-23-12-2026) |
| proofpoint.com |  |  |  |  | 2 |  |  | CipherCortex | [1](https://www.proofpoint.com/us/blog/threat-insight/security-brief-emerging-threats-artex-signatures-available-community) |
| Silent Push | 2 |  |  |  |  |  |  | CipherCortex | [1](https://www.silentpush.com/blog/ai-offensive-frameworks-southeast-asia-payments-recon/) |
| Sysdig |  |  |  |  |  |  | 2 | CipherCortex | [1](https://www.sysdig.com/blog/ai-agent-exploits-zammad-zero-days-in-divd-breach-what-we-know-and-how-to-detect-it) |
| ThreatDefence and Fortinet |  | 2 |  |  |  |  |  | direct | [1](https://www.fortinet.com/blog/threat-research/t-sql-being-abused-to-deliver-malware-on-compromised-ms-sql-servers) |
| Abhi Security | 1 |  |  |  |  |  |  | CipherCortex | [1](https://abhisecurity.com/writing/beyond-artex-exposed-ai-offensive-frameworks) |
| BadByte via e2e-assure |  |  |  | 1 |  |  |  | ThreatDefence |  |
| bi.zone |  |  |  |  |  |  | 1 | CipherCortex |  |
| NetAskari |  |  |  |  |  |  | 1 | CipherCortex | [1](https://netaskari.substack.com/p/chasing-the-flyfire-chinese-campaign) |
| posts.inthecyber.com | 1 |  |  |  |  |  |  | CipherCortex | [1](https://posts.inthecyber.com/tales-of-an-ollama-honeypot-part-9-how-artex-fell-into-my-trap-and-exposed-two-campaigns-b00c022d0313) |
| Proofpoint Emerging Threats |  |  |  |  | 1 |  |  | CipherCortex | [1](https://www.proofpoint.com/us/blog/threat-insight/security-brief-emerging-threats-artex-signatures-available-community) |
| Strand Intelligence |  |  |  | 1 |  |  |  | CipherCortex | [1](https://strandintelligence.com/blog/anatomy-of-artex-infrastructure-indicators-and-implications) |
