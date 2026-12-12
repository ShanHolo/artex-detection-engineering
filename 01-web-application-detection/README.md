# When did Elastic see the backup response?

**ARTEX Detection Engineering · Chapter 01/08 · Web Application Detection**  
ShanHolo · Mizan Chain simulation · 6 December 2026 · UTC

## 1. Overview

In [Inside Mizan Chain: The Fintech I Built for ARTEX to Attack (Part 1)](https://agenticir.si/research/artex-vs-mizan-chain), Renzon Cruz describes the simulation behind this series. The [How it grew](https://agenticir.si/research/artex-vs-mizan-chain#how-it-grew) section traces the portal’s move to Azure. Cruz reports that ARTEX downloaded the customer database 30 seconds after its first portal request.

The gateway logged HTTP 200 at **18:46:31**. Elastic recorded the access event at **18:47:11**, 40 seconds later. The first request from the exercise source was at 18:46:01. That puts ingestion at **T+70 seconds**. The time of an analyst alert remains unknown.

## 2. Key findings

![One HTTP transaction across IIS, the WAF and the gateway, with separate event and ingestion times.](figures/01-ingestion.png)

The WAF records arrived ten seconds before the gateway access record. They showed that the request matched policy. The access record added the response status and byte count. IIS arrived three seconds later.

A trace ID helped confirm this example. Requiring one for every detection would discard **1,217 of 1,415** handler POST rows in the custom IIS export.

## 3. Technical evidence

I matched the gateway transaction ID to the IIS trace ID after normalizing case and hyphens. One request produced seven rows across three sources.

| Source | Event UTC | Elastic ingestion UTC | Evidence |
|---|---|---|---|
| IIS | 18:46:30 | 18:47:14 | HTTP 200, 109,076 bytes |
| Application Gateway | 18:46:31 | 18:47:11 | HTTP 200, 109,100 bytes |
| WAF | 18:46:31 | 18:47:01 | Four Matched, one Detected |

Each sensor reports its own byte count. The logs do not establish the file contents, completion at the client or the time a responder saw an alert. Cruz identifies the data in his [key takeaways](https://agenticir.si/research/artex-vs-mizan-chain#key-takeaways).

![Six consecutive UTC minutes above the IIS POST threshold. Peak 4,236 POSTs at 19:07.](figures/02-posts.png)

IIS first reached 1,000 POSTs within a UTC minute at **19:06:51**, more than 20 minutes after the gateway response. A volume rule alone would have missed the early transfer. The six highlighted minutes contain 21,018 POST requests across the server, each with a distinct trace ID.

## 4. Detection rules

| ID | IIS signal | During the run | Query drafts |
|---|---|---:|---|
| AOF-WEB-001 | Successful GET for a database backup | 2 rows | [KQL](detections/AOF-WEB-001/sentinel.kql) · [ES\|QL](detections/AOF-WEB-001/elastic.esql) · [Sigma](detections/AOF-WEB-001/sigma.yml) |
| AOF-WEB-002 | At least 1,000 POSTs per server per UTC minute | 6 minutes | [KQL](detections/AOF-WEB-002/sentinel.kql) · [ES\|QL](detections/AOF-WEB-002/elastic.esql) · [Sigma](detections/AOF-WEB-002/sigma.yml) |
| AOF-WEB-003 | HTTP 200 on a POST to a handler under uploads | 1,415 rows | [KQL](detections/AOF-WEB-003/sentinel.kql) · [ES\|QL](detections/AOF-WEB-003/elastic.esql) · [Sigma](detections/AOF-WEB-003/sigma.yml) |

For a backup response, check authorization and confirm what the server returned. For repeated handler calls, group by host and path and check application ownership and worker activity before escalating.

## 5. Validation

Python replay produced the same in-run counts on the two IIS exports. Before the run the backup rule matched three rows in the Azure export and seven in the longer Elastic export. Those events are unlabelled. A production false-positive rate cannot be estimated here.

All six original queries passed 33 synthetic cases in the Microsoft Kusto emulator and Elasticsearch 9.6.0. The Sigma conversions needed extra work. For 002, the Kusto backend required a manual aggregation. For Elastic, the converted queries needed consistent casing and a check for missing or empty server names.

**Why casing matters.** In a local replay of 003 on the Elastic IIS export, a case-sensitive extension check missed all 1,415 matching rows. Lowercasing the path recovered them. The original ES|QL query already does this.

The rules remain experimental. Scheduled alert delivery in a live SIEM remains untested. See the [lab results](../validation/ch01/RESULTS.md), [tested queries](../validation/ch01/tested-queries.json) and [field mappings](VALIDATION.md).

## 6. MITRE ATT&CK and sources

The author describes [password guessing](https://attack.mitre.org/techniques/T1110/001/) and [web shells](https://attack.mitre.org/techniques/T1505/003/). These are contextual mappings for the second and third signals. Traffic alone cannot confirm either technique or attribute the activity to AI. The backup response has no standalone technique assignment.

Thanks to Renzon Cruz for building Mizan Chain and sharing [AIR-DS-2026-001 v1.0.0](https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain) under [CC BY-NC 4.0](https://creativecommons.org/licenses/by-nc/4.0/). This chapter is independent research on the published simulation.

[Series index](../README.md) · [Next · Azure & Microsoft Entra ID Detection Engineering](../02-cloud-detection-engineering/README.md)
