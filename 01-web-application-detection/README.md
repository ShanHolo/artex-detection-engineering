# When did Elastic see the backup response?

**ARTEX Detection Engineering · Chapter 01/08 · Web Application Detection**  
ShanHolo · Mizan Chain simulation · 6 December 2026 · UTC

## 1. Overview

At 18:47:05 UTC, Elastic had already received five firewall records for one request. Could I tell whether the web server had returned the backup?

In [Inside Mizan Chain: The Fintech I Built for ARTEX to Attack (Part 1)](https://agenticir.si/research/artex-vs-mizan-chain), Renzon Cruz describes the simulation behind this series. I traced one request to the portal he describes in [How it grew](https://agenticir.si/research/artex-vs-mizan-chain#how-it-grew) across IIS, Application Gateway and its web application firewall (WAF).

## 2. Key findings

The WAF recorded four matches and one detection. The first record showing HTTP 200 reached Elastic at **18:47:11**, ten seconds after the WAF entries and 70 seconds after the first portal request from the exercise source. The IIS record followed three seconds later.

<details>
<summary>Compare event and ingestion times across all three sources</summary>

![One HTTP transaction across IIS, the WAF and the gateway, with separate event and ingestion times.](figures/01-ingestion.png)

</details>

## 3. Technical evidence

### Log evidence #01 · Database backup retrieval

IIS recorded a GET for a SQL backup on `web01.corp.mizanchain.com` at 18:46:30. One request produced seven records across three sources.

![IIS returned HTTP 200 and recorded 109,076 bytes for /backups/mizanpay_db_2026-11-30.sql. Elastic ingested the WAF records at 18:47:01, gateway access at 18:47:11 and IIS at 18:47:14 UTC.](figures/03-iis-backup.png)

*The upper section shows a W3CIISLog row. The lower section groups the seven Elastic records by source. I matched the trace ID from the custom IIS log to the gateway transaction ID.*

<details>
<summary>Inspect the source fields and line numbers</summary>

The Azure files are in `Azure Logs/law-mizan-soc/`. `W3CIISLog` supplies the rule fields. `MizanIIS_CL` supplies the trace ID. I normalized case and hyphens before matching it to `TransactionId` in the gateway access row and WAF lines 339–343.

The Elastic exports are in `ELK Logs/ELASTIC-LIVE-20261207/events/`. See `logs-iis.access-mizan.ndjson.gz` line 32960 and `logs-azure.application_gateway-mizan.ndjson.gz` lines 137273–137278. Line numbers start at 1 after decompression. The JSON below shows selected fields.

**`W3CIISLog.jsonl.gz` · line 6147**

```json
{
  "TimeGenerated": "2026-12-06T18:46:30Z",
  "Computer": "web01.corp.mizanchain.com",
  "csMethod": "GET",
  "csUriStem": "/backups/mizanpay_db_2026-11-30.sql",
  "scStatus": "200",
  "scBytes": 109076
}
```

**`MizanIIS_CL.jsonl.gz` · line 6138**

```json
{
  "TimeGenerated": "2026-12-06T18:46:30Z",
  "Computer": "web01.corp.mizanchain.com",
  "Method": "GET",
  "UriStem": "/backups/mizanpay_db_2026-11-30.sql",
  "Status": 200,
  "BytesSent": 109076,
  "TraceId": "3c4ac5a4982e39679e7569b795c2031c"
}
```

**`AGWAccessLogs.jsonl.gz` · line 213**

```json
{
  "TimeGenerated": "2026-12-06T18:46:31Z",
  "TransactionId": "3c4ac5a4982e39679e7569b795c2031c",
  "HttpStatus": 200,
  "SentBytes": 109100,
  "WafMode": "Detection"
}
```

**`AGWFirewallLogs.jsonl.gz` · line 340**

```json
{
  "TimeGenerated": "2026-12-06T18:46:31Z",
  "TransactionId": "3c4ac5a4982e39679e7569b795c2031c",
  "Action": "Detected"
}
```

</details>

**What caught my attention?** The five WAF records told me which rules matched. I needed the access logs to see how the server responded. IIS recorded **109,076 bytes** and the gateway recorded **109,100**.

**Detection rationale.** [AOF-WEB-001](detections/AOF-WEB-001/) matches the IIS method, path and status. It needs neither a WAF match nor a trace ID. The trace helped verify this request, but requiring one across all rules would discard 1,217 of 1,415 handler POST rows in the custom IIS export.

**What can we prove?** The server returned a successful response. The logs alone cannot establish the file contents or whether the client received the entire file. Cruz describes the data in his [key takeaways](https://agenticir.si/research/artex-vs-mizan-chain#key-takeaways).

IIS first reached 1,000 POSTs within a UTC minute at **19:06:51**. A volume rule alone would have missed the earlier GET. The six minutes above the threshold contain 21,018 POST requests across the server, each with a distinct trace ID.

<details>
<summary>See the six minutes above the POST threshold</summary>

![Six consecutive UTC minutes above the IIS POST threshold. Peak 4,236 POSTs at 19:07.](figures/02-posts.png)

</details>

### Review 05 · Did the client receive the backup?

The [second look at both downloads](../validation/review05/web.md) matched two GETs across IIS and the gateway. The client copy in [Cruz’s Part 2](https://www.agenticir.si/research/artex-vs-mizan-chain-part-2) measured 108,825 bytes and contained 400 customer rows. The same SQL backup also arrived through Azure Blob Storage. I count the 400 rows once. WEB-001 still reports an HTTP response. Confirming the contents required the saved file.

## 4. Detection rules

### Tuned rules · Experimental

The counts below come from the offline replay and its post-processing. All 6 tuned queries returned the expected results in the [synthetic lab tests](../validation/2026-12-16/README.md). Section 5 reports the original query tests.

| Rule | Review output | Change | Tuned queries |
|---|---:|---|---|
| AOF-WEB-001 | 2 responses | Separate full and partial status codes and include the server, site, source and response bytes. | [KQL](detections/AOF-WEB-001/tuned/sentinel.kql) · [ES\|QL](detections/AOF-WEB-001/tuned/elastic.esql) · [Sigma](detections/AOF-WEB-001/tuned/sigma.yml) |
| AOF-WEB-002 | 6 server-minutes | Keep the threshold per server. Show time bounds and examples of paths and sources. | [KQL](detections/AOF-WEB-002/tuned/sentinel.kql) · [ES\|QL](detections/AOF-WEB-002/tuned/elastic.esql) · [Sigma](detections/AOF-WEB-002/tuned/sigma.yml) |
| AOF-WEB-003 | 25 summaries | Keep all 1,415 requests. Check each group for prior IIS file writes and accepted upload hashes by server, site and full path. | [KQL](detections/AOF-WEB-003/tuned/sentinel.kql) · [ES\|QL](detections/AOF-WEB-003/tuned/elastic.esql) · [Sigma](detections/AOF-WEB-003/tuned/sigma.yml) |

**Which version handled the POST?** All four paths had earlier file creation events. The portal accepted five different SHA-256 values for `g.ashx` during the exercise. The [optional evidence step](../validation/tuning/ch01/README.md#prior-file-evidence) checks only records earlier than each group's first POST. A path match cannot tell us which version ran or link an individual request to a shell. [Chapter 04 evidence](../04-endpoint-detection/README.md#log-evidence-02--five-hashes-behind-one-path)

[IIS tests and limits](../validation/tuning/ch01/README.md) · [Validation overview](../validation/tuning/README.md)

### Original queries · Lab reference

| ID | IIS signal | Exercise matches | Queries |
|---|---|---:|---|
| AOF-WEB-001 | Successful GET for a database backup | 2 rows | [KQL](detections/AOF-WEB-001/sentinel.kql) · [ES\|QL](detections/AOF-WEB-001/elastic.esql) · [Sigma](detections/AOF-WEB-001/sigma.yml) |
| AOF-WEB-002 | At least 1,000 POSTs per server per UTC minute | 6 minutes | [KQL](detections/AOF-WEB-002/sentinel.kql) · [ES\|QL](detections/AOF-WEB-002/elastic.esql) · [Sigma](detections/AOF-WEB-002/sigma.yml) |
| AOF-WEB-003 | HTTP 200 on a POST to a handler under uploads | 1,415 rows | [KQL](detections/AOF-WEB-003/sentinel.kql) · [ES\|QL](detections/AOF-WEB-003/elastic.esql) · [Sigma](detections/AOF-WEB-003/sigma.yml) |

For a backup response, check authorization and confirm what the server returned. For repeated handler calls, group by host and path and check application ownership and worker activity before escalating.

## 5. Validation

**Timing.** I replayed this request using `event.ingested` as the cutoff. Elastic had received five records by 18:47:05, six by 18:47:12 and all seven by 18:47:14. The IIS record arrived **44 seconds** after the event. Alert delivery time remains unknown.

**Before the exercise.** The two IIS exports agreed on the exercise counts. Before the run, the backup rule matched three Azure rows and seven in the longer Elastic export. The exports overlap and lack benign labels. These counts cannot establish a false-positive rate or justify an allowlist.

**Lab tests.** All six original queries passed 33 synthetic cases in the Microsoft Kusto emulator and Elasticsearch 9.6.0. The Sigma conversions needed extra work. For 002, the Kusto backend required a manual aggregation. For Elastic, the converted queries needed consistent casing and a check for missing or empty server names.

**Why casing matters.** In a local replay of 003 on the Elastic IIS export, a case-sensitive extension check missed all 1,415 matching rows. Lowercasing the path recovered them. The original ES|QL query already does this.

The rules remain experimental. Scheduled alert delivery in a live SIEM remains untested. See the [lab results](../validation/ch01/RESULTS.md), [tested queries](../validation/ch01/tested-queries.json) and [field mappings](VALIDATION.md).

## 6. MITRE ATT&CK and sources

The author describes [password guessing](https://attack.mitre.org/techniques/T1110/001/) and [web shells](https://attack.mitre.org/techniques/T1505/003/). These are contextual mappings for the second and third signals. Traffic alone cannot confirm either technique or attribute the activity to AI. The backup response has no standalone technique assignment.

Thanks to Renzon Cruz for building Mizan Chain and sharing [AIR-DS-2026-001 v1.0.0](https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain) under [CC BY-NC 4.0](https://creativecommons.org/licenses/by-nc/4.0/). I selected and formatted fields from the simulation logs for the evidence figures. This chapter is independent research on the published simulation.

[Series index](../README.md) · [Next · Azure & Microsoft Entra ID Detection Engineering](../02-cloud-detection-engineering/README.md)
