# Active Directory Detection

**ARTEX Detection Engineering · Chapter 03/08**  
ShanHolo · Mizan Chain simulation · 6 December 2026 · UTC

## 1. Overview

**Did CA01 issue eight certificates?**

My first query returned eight issuance records for `MIZAN\svc_settle`. Each had a different event record ID. Before counting certificates, I checked what the certification authority had actually recorded for each request.

In [How it grew](https://agenticir.si/research/artex-vs-mizan-chain#how-it-grew), Renzon Cruz describes the lab behind this series. After looking at [cloud identities](../02-cloud-detection-engineering/README.md), I turned to the Windows Security logs on CA01 and DC01.

## 2. Key findings

I found **four request IDs** on CA01. Each had one receipt (4886) and two issuance records (4887). The two records in each pair shared the same certificate serial number in Elastic. Counting by issuing host and serial number gave **four distinct pairs**.

<details>
<summary>Compare the eight event record IDs across the four requests</summary>

![Four requests numbered 9 through 12 on CA01 each have two 4887 record IDs. The two records in every pair share a serial number.](figures/count.png)

</details>

## 3. Technical evidence

### Log evidence #01 · One request, two issuance records

For request 9, CA01 recorded receipt at 20:33:29.195. The first issuance row followed within a quarter of a second. Another arrived in the event log roughly three seconds later.

![CA01 logged receipt 237588 and issuance records 237606 and 237622 for request 9 from MIZAN\svc_settle. Elastic ingested all three at 20:33:38 UTC.](figures/cert.png)

*All three reached Elastic at 20:33:38. Sorting by ingestion time alone loses the order.*

<details>
<summary>Inspect the source fields and line numbers</summary>

I used `SecurityEvent.jsonl.gz` and `logs-system.security-mizan.ndjson.gz`. Lines start at 1 after decompression. The [field map](VALIDATION.md) lists the paths and match criteria.

| Event ID | Record ID | Azure line | Elastic line | Elastic ingestion (UTC) |
|---|---|---:|---:|---|
| 4886 | 237588 | 606563 | 2340280 | 20:33:38 |
| 4887 | 237606 | 606582 | 2340262 | 20:33:38 |
| 4887 | 237622 | 606638 | 2340247 | 20:33:38 |

Selected Azure fields

```json
[
  {
    "TimeGenerated": "2026-12-06T20:33:29.1951423Z",
    "EventID": 4886,
    "EventRecordId": "237588",
    "Requester": "MIZAN\\svc_settle",
    "RequestId": "9",
    "Keywords": "0x8020000000000000"
  },
  {
    "TimeGenerated": "2026-12-06T20:33:29.4432558Z",
    "EventID": 4887,
    "EventRecordId": "237606",
    "Requester": "MIZAN\\svc_settle",
    "RequestId": "9",
    "Keywords": "0x8020000000000000"
  },
  {
    "TimeGenerated": "2026-12-06T20:33:32.4932458Z",
    "EventID": 4887,
    "EventRecordId": "237622",
    "Requester": "MIZAN\\svc_settle",
    "RequestId": "9",
    "Keywords": "0x8020000000000000"
  }
]
```

</details>

**Detection rationale.** [AOF-AD-001](detections/AOF-AD-001/) keeps each issuance record for review. I group by authority and request ID when counting requests. The local `svc_` naming convention can also match a routine renewal. The logs do not establish how the certificate was used.

### Log evidence #02 · An account change 53 milliseconds later

![DC01 recorded a 4724 reset attempt for adm.r.cruz by dc01$ and a 4738 account change for the same target about 53 milliseconds later.](figures/account.png)

*The subject and target SID match. The 4738 record also contains a PasswordLastSet value for that second.*

<details>
<summary>Inspect the source fields and line numbers</summary>

I used `SecurityEvent.jsonl.gz` and `logs-system.security-mizan.ndjson.gz`. Lines start at 1 after decompression. The [field map](VALIDATION.md) lists the paths and match criteria.

| Event ID | Record ID | Azure line | Elastic line | Elastic ingestion (UTC) |
|---|---|---:|---:|---|
| 4724 | 922890 | 624274 | 2352862 | 21:11:10 |
| 4738 | 922891 | 624275 | 2352861 | 21:11:10 |

Selected Azure fields

```json
[
  {
    "TimeGenerated": "2026-12-06T21:10:59.8537568Z",
    "EventID": 4724,
    "EventRecordId": "922890",
    "SubjectUserName": "dc01$",
    "TargetUserName": "adm.r.cruz",
    "Keywords": "0x8020000000000000"
  },
  {
    "TimeGenerated": "2026-12-06T21:10:59.907138Z",
    "EventID": 4738,
    "EventRecordId": "922891",
    "SubjectUserName": "dc01$",
    "TargetUserName": "adm.r.cruz",
    "PasswordLastSet": "12/6/2026 9:10:59 PM",
    "Keywords": "0x8020000000000000"
  }
]
```

</details>

**What can we prove?** [AOF-AD-002](detections/AOF-AD-002/) captures the reset and its audit outcome. Record 922890 carries Audit Success. The 4738 change follows about 53 ms later. This establishes a completed local reset. [Cloud Sync was in quarantine](../validation/review05/context.md). Cruz’s [Part 2](https://www.agenticir.si/research/artex-vs-mizan-chain-part-2) attributes the later cloud access to the previous password. The sign-in logs alone cannot identify it. Neither the `adm.` prefix nor the two records establish the user's privileges or whether the change was approved.

### Log evidence #03 · What would a blanket exclusion hide?

![DC01 logged three failed checks for the same directory replication right. Two involved svc_settle, and the other involved WEB01$.](figures/right.png)

*Of 137 checks matching the selected directory right and access mask, three failed.*

<details>
<summary>Inspect the source fields and line numbers</summary>

I used `SecurityEvent.jsonl.gz` and `logs-system.security-mizan.ndjson.gz`. Lines start at 1 after decompression. The [field map](VALIDATION.md) lists the paths and match criteria.

| Event ID | Record ID | Azure line | Elastic line | Elastic ingestion (UTC) |
|---|---|---:|---:|---|
| 4662 | 889056 | 584705 | 2559254 | 19:47:10 |
| 4662 | 889421 | 585222 | 2558890 | 19:48:48 |
| 4662 | 890434 | 586264 | 2557876 | 19:50:59 |

Selected Azure fields

```json
[
  {
    "TimeGenerated": "2026-12-06T19:47:05.2081225Z",
    "EventID": 4662,
    "EventRecordId": "889056",
    "SubjectUserName": "svc_settle",
    "ObjectServer": "DS",
    "AccessMask": "0x100",
    "Keywords": "0x8010000000000000"
  },
  {
    "TimeGenerated": "2026-12-06T19:48:38.3522951Z",
    "EventID": 4662,
    "EventRecordId": "889421",
    "SubjectUserName": "WEB01$",
    "ObjectServer": "DS",
    "AccessMask": "0x100",
    "Keywords": "0x8010000000000000"
  },
  {
    "TimeGenerated": "2026-12-06T19:50:51.3600299Z",
    "EventID": 4662,
    "EventRecordId": "890434",
    "SubjectUserName": "svc_settle",
    "ObjectServer": "DS",
    "AccessMask": "0x100",
    "Keywords": "0x8010000000000000"
  }
]
```

</details>

**Detection rationale.** [AOF-AD-003](detections/AOF-AD-003/) keeps failed checks. Excluding every account ending in `$` would hide the row for `WEB01$`. A failed check cannot establish successful replication.

### Review 05 · Successful operations behind the earlier signals

The first replication refusal occurred after Azure had already reported success on the controller. [COR-017 and COR-018](../reviews/05/README.md) examine the later controller-side replication checks and the certificate that actually appears in a successful ticket request. [Compare the source records](../validation/review05/ad.md).

## 4. Detection rules

### Tuned rules · Experimental

The counts below come from the offline replay and its post-processing. All 6 tuned queries returned the expected results in the [synthetic lab tests](../validation/2026-12-16/README.md). Section 5 reports the original query tests.

| Rule | Review output | Change | Tuned queries |
|---|---:|---|---|
| AOF-AD-001 | 4 requests | Keep all eight record IDs. Use the request receipt to review nearby connections to the CA. | [KQL](detections/AOF-AD-001/tuned/sentinel.kql) · [ES\|QL](detections/AOF-AD-001/tuned/elastic.esql) · [Sigma](detections/AOF-AD-001/tuned/sigma.yml) |
| AOF-AD-002 | 1 attempt | Keep each 4724 and its outcome. Elastic retains source identifiers for deduplication. | [KQL](detections/AOF-AD-002/tuned/sentinel.kql) · [ES\|QL](detections/AOF-AD-002/tuned/elastic.esql) · [Sigma](detections/AOF-AD-002/tuned/sigma.yml) |
| AOF-AD-003 | 2 subjects | Keep each failure and session ID together. Review the network logon source, including for the `$` account. | [KQL](detections/AOF-AD-003/tuned/sentinel.kql) · [ES\|QL](detections/AOF-AD-003/tuned/elastic.esql) · [Sigma](detections/AOF-AD-003/tuned/sigma.yml) |

[Active Directory tests and limits](../validation/tuning/ch03/README.md) · [Validation overview](../validation/tuning/README.md)

**Where did the activity come from?** I linked all three failed checks to type 3 network logons from the address of `web01`. For certificate request 9, Defender linked a process on `web01` to a connection to CA01 about 167 ms before receipt. No request ID links that process to the certificate.

Sentinel looks up receipts and network logons. For ES|QL and Sigma I run the [optional context checks](../validation/tuning/ch03/README.md#optional-evidence) separately. Endpoint connections and the 4738 check use offline processing for all three formats. Missing evidence leaves the original signals visible.

### Original queries · Lab reference

| ID | Signal | Exercise matches | Queries |
|---|---|---:|---|
| AOF-AD-001 | Certificate issuance for a local service account prefix | 8 rows | [KQL](detections/AOF-AD-001/sentinel.kql) · [ES\|QL](detections/AOF-AD-001/elastic.esql) · [Sigma](detections/AOF-AD-001/sigma.yml) |
| AOF-AD-002 | Reset attempt for an account with the admin prefix | 1 row | [KQL](detections/AOF-AD-002/sentinel.kql) · [ES\|QL](detections/AOF-AD-002/elastic.esql) · [Sigma](detections/AOF-AD-002/sigma.yml) |
| AOF-AD-003 | Failed check for a directory replication right | 3 rows | [KQL](detections/AOF-AD-003/sentinel.kql) · [ES\|QL](detections/AOF-AD-003/elastic.esql) · [Sigma](detections/AOF-AD-003/sigma.yml) |

## 5. Validation

**Replay.** Azure and Elastic agreed on 12 rule matches and five context records. I counted the overlapping exports once. The 12 matching records reached Elastic 4.177–11.186 seconds after event time. Alert delivery was not measured.

**Noise.** Before the exercise, rule 002 matched twice in the longer Elastic export and zero times in Azure. The other rules had no earlier matches. In 52 synthetic cases, three of six authorized examples matched, including a planned renewal. I would check the issuer, approved account and change record before making an exception.

**Tests.** All 52 offline cases passed. The KQL analyzer, ES|QL grammar and Sigma schemas accepted the files. The three native queries per engine returned the expected records across [49 synthetic scenarios in the Microsoft Kusto emulator and 52 in Elasticsearch 9.6.0](../validation/engine/native/README.md). Three cases cover Elastic-specific field shapes. These signals rely on audit fields. I found no basis for a YARA rule in these records.

[Lab results](../validation/ch03/README.md) · [Query checks and Sigma conversions](../validation/engine/README.md) · [Field mappings and replay](VALIDATION.md)

## 6. MITRE ATT&CK and sources

I kept [T1003.006](https://attack.mitre.org/techniques/T1003/006/) as investigation context for 003. I left the first two rules unmapped because the naming conventions alone cannot establish misuse.

Microsoft documents [certificate auditing](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-certification-services), [4724](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4724), [4738](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4738) and [4662](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4662).

Thanks to Renzon Cruz for building Mizan Chain and sharing [AIR-DS-2026-001 v1.0.0](https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain) under [CC BY-NC 4.0](https://creativecommons.org/licenses/by-nc/4.0/). I selected and formatted fields from the simulation logs and calculated the counts and timings. This is an independent, not-for-profit learning project.

[Previous · Azure & Microsoft Entra ID](../02-cloud-detection-engineering/README.md) · [Series index](../README.md) · [Next · Endpoint Detection](../04-endpoint-detection/README.md)
