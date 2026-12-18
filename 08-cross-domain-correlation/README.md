# Cross-Domain Correlation

**ARTEX Detection Engineering · Chapter 08/08**<br>
ShanHolo · Mizan Chain simulation · 6–7 December 2026 · UTC

## 1. Overview

**What would a search at 19:45 have missed?**

At 19:45 UTC, Elastic had received a service principal sign-in. Azure had already recorded a successful VM operation under the same identity. The second record reached Elastic at 19:49:39.

I revisited the [cloud activity](../02-cloud-detection-engineering/README.md) and the [customer portal](../01-web-application-detection/README.md) from Renzon Cruz’s [Mizan Chain simulation](https://agenticir.si/research/artex-vs-mizan-chain#how-it-grew). This time I checked when the records on both sides of each match were available.

## 2. Key findings

I found **22 five-minute intervals** with a successful service principal sign-in followed by a successful Azure VM Run Command operation. All 22 involved the same principal.

At the close of each interval, **none** had enough records in Elastic to form a match. Rechecking those same intervals five minutes later recovered 18. After ten minutes all 22 were observable. Only 10 contained all their evidence at that point. All 22 were complete at the fifteen-minute check.

<details>
<summary>Compare the three replay checkpoints</summary>

![At the end of each original five-minute interval, zero of 22 groups were available. Five minutes later 18 were available and ten minutes later all 22 were available.](figures/delay.png)

</details>

## 3. Technical evidence

### Log evidence #01 · Four sign-ins, one VM operation

![MizanPay-Deploy had four successful sign-ins in the 19:40 to 19:45 interval. A successful Run Command on WEB01 at 19:44:09.490 reached Elastic at 19:49:39 UTC.](figures/entra.png)

*The earliest matching sign-in and the VM operation share a tenant and principal object ID. Four sign-ins qualified in that interval.*

<details>
<summary>Inspect the source fields and line numbers</summary>

Azure uses `TimeGenerated` and Elastic uses `@timestamp`. I compared times to the millisecond. Ingestion uses Elastic `event.ingested`. Line numbers start at 1 after decompression.

I matched `AADTenantId` and `ServicePrincipalId` to the tenant and caller object ID in `AzureActivity.Claims_d`. I used the object ID rather than the application display name. [Elastic equivalents](VALIDATION.md) use the same normalized keys.

| File | Line | Event UTC | Ingested UTC |
|---|---:|---|---|
| `AADServicePrincipalSignInLogs.jsonl.gz` | 57 | 19:42:02.011 | — |
| `AzureActivity.jsonl.gz` | 4691 | 19:44:09.490 | — |
| `logs-azure.signinlogs-mizan.ndjson.gz` | 2379 | 19:42:02.011 | 19:44:05 |
| `logs-azure.activitylogs-mizan.ndjson.gz` | 2229 | 19:44:09.490 | 19:49:39 |

</details>

**Detection rationale.** [AOF-COR-001](detections/AOF-COR-001/) groups by tenant, principal object ID and fixed five-minute UTC interval. The first sign-in must precede the last successful operation. A pair a second apart can fall on opposite sides of a boundary and be missed.

**What can we prove?** The identity links the two sources. The records cannot establish which sign-in authorized the operation, what ran inside the VM or whether it was approved.

### Log evidence #02 · The same web request on both sides

![The IIS GET and WAF Detected event share a transaction ID. IIS recorded the event one second earlier, but the WAF event reached Elastic 13 seconds before IIS.](figures/trace.png)

*The WAF record arrived first. Both records were available by 18:47:14, before the two-minute interval closed.*

<details>
<summary>Inspect the source fields and line numbers</summary>

Azure uses `TimeGenerated` and Elastic uses `@timestamp`. I compared times to the millisecond. Ingestion uses Elastic `event.ingested`. Line numbers start at 1 after decompression.

I compared `AGWFirewallLogs.TransactionId` with `MizanIIS_CL.TraceId` after removing hyphens and lowercasing. The Elastic streams both supply `mizan.trace_id`. The WAF time can fall on either side of the IIS time.

| File | Line | Event UTC | Ingested UTC |
|---|---:|---|---|
| `AGWFirewallLogs.jsonl.gz` | 340 | 18:46:31.000 | — |
| `MizanIIS_CL.jsonl.gz` | 6138 | 18:46:30.000 | — |
| `logs-azure.application_gateway-mizan.ndjson.gz` | 137277 | 18:46:31.000 | 18:47:01 |
| `logs-iis.access-mizan.ndjson.gz` | 32960 | 18:46:30.000 | 18:47:14 |

</details>

**What caught my attention?** I counted 3,008 eligible WAF rows in Azure and 3,013 in Elastic. The five extra rows repeated trace and event-second combinations already present. Both exports gave the same two matches. The cause of the repeated rows remains open.

**Detection rationale.** [AOF-COR-002](detections/AOF-COR-002/) pairs a WAF detection with a successful IIS GET for a SQL backup using a normalized trace ID and the same two-minute UTC interval. Either event may arrive first. [Chapter 01](../01-web-application-detection/README.md) retains the broader IIS rule for requests without a trace.

## 4. Detection rules

[Review 01](../reviews/01/README.md) adds COR-003 through COR-007 with endpoint evidence. [Review 02](../reviews/02/README.md) adds COR-008 and COR-009 for Kubernetes node processes and managed identity activity. The two original rules below keep their own validation results.

### Tuned rules · Experimental

The counts below come from the offline replay and its post-processing. All 4 tuned queries returned the expected results in the [synthetic lab tests](../validation/2026-12-16/README.md). Section 5 reports the original query tests.

| Rule | Review output | Change | Tuned queries |
|---|---:|---|---|
| AOF-COR-001 | 22 groups | Keep the VM and correlation ID for each of the 134 later success records. Compare process start times with the first sign-in. | [KQL](detections/AOF-COR-001/tuned/sentinel.kql) · [ES\|QL](detections/AOF-COR-001/tuned/elastic.esql) · [Sigma](detections/AOF-COR-001/tuned/sigma.yml) |
| AOF-COR-002 | 2 trace groups | Keep both orders of WAF and IIS events and count distinct WAF trace-seconds alongside raw rows. | [KQL](detections/AOF-COR-002/tuned/sentinel.kql) · [ES\|QL](detections/AOF-COR-002/tuned/elastic.esql) · [Sigma](detections/AOF-COR-002/tuned/sigma.yml) |

**COR-002 correction.** On 23 separate synthetic cases, the previous tuned ES|QL query returned 15 groups instead of seven. Classifying each row as eligible WAF or IIS evidence before grouping kept all seven expected groups and removed the eight extras. The two-minute UTC window and trace key are unchanged.

**When did the process start?** Of 134 Azure success records that followed a sign-in, 122 had a process start after that sign-in. In the other 12, the process had already started or shared the same timestamp. The sign-in alone cannot establish what authorized the command. The [optional VM check](../validation/tuning/ch08/README.md#vm-process-timing) keeps all 22 groups.

[Correlation tests and arrival times](../validation/tuning/ch08/README.md) · [Validation overview](../validation/tuning/README.md)

### Original queries · Lab reference

| ID | Signal | Exercise matches | Queries |
|---|---|---:|---|
| AOF-COR-001 | Entra service principal sign-in followed by an Azure VM operation | 22 identity intervals | [KQL](detections/AOF-COR-001/sentinel.kql) · [ES\|QL](detections/AOF-COR-001/elastic.esql) · [Sigma](detections/AOF-COR-001/sigma.yml) |
| AOF-COR-002 | WAF detection and HTTP 200 on a SQL backup GET | 2 trace groups | [KQL](detections/AOF-COR-002/sentinel.kql) · [ES\|QL](detections/AOF-COR-002/elastic.esql) · [Sigma](detections/AOF-COR-002/sigma.yml) |

## 5. Validation

**Timing.** I replayed every eligible pair using `event.ingested`. The first qualifying pair for each identity group became visible **112–413 seconds after interval close**. The last group first qualified at 00:11:53 UTC on 7 December. The final contributing record arrived at 00:16:43 UTC. Both web matches were available before their intervals closed.

**Noise.** Earlier logs contained no matching identity intervals. The web rule matched once in Azure and twice in the longer Elastic export. Two of six synthetic authorized scenarios matched, an approved deployment and a legitimate file transfer. The earlier traffic lacks benign labels.

**Tests.** All 48 offline cases passed. The KQL analyzer, ES|QL grammar and Sigma schemas accepted the files. The Sigma converters have different correlation limits and require the documented normalization and post-processing pipeline. The original queries returned the expected groups across [48 synthetic scenarios in each engine](../validation/engine/native/README.md). The tuned Python replay adds ten controls for the optional strict rolling comparison and reproduces 134 fixed-bucket versus 182 rolling-window operations in both exports. Scheduled alert delivery remains untested. A YARA rule would not express these relationships across log sources.

[Lab results](../validation/ch08/README.md) · [Timing replay](../validation/ch08/availability.json) · [Query checks and Sigma conversions](../validation/engine/README.md) · [Field mappings and replay](VALIDATION.md)

## 6. MITRE ATT&CK and sources

[Cloud Administration Command, T1651](https://attack.mitre.org/techniques/T1651/) describes the VM operation. It does not establish misuse of the identity. I left the WAF and IIS association unmapped.

Microsoft documents the [service principal sign-in](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadserviceprincipalsigninlogs) and [Azure activity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/azureactivity) fields.

Thanks to Renzon Cruz for building Mizan Chain and sharing [AIR-DS-2026-001 v1.0.0](https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain) under [CC BY-NC 4.0](https://creativecommons.org/licenses/by-nc/4.0/). I selected and formatted fields from the simulation logs and calculated the counts and timings. This is an independent, not-for-profit learning project.

[Previous · Malware & Forensic Research](../07-malware-forensic-research/README.md) · [Series index](../README.md) · [Cross-Chapter Detection Reviews](../reviews/README.md) · [Validation](../validation/ch08/README.md)
