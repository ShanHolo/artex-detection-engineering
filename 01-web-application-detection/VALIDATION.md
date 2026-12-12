# Validation notes for chapter 01

**Scope.** AIR-DS-2026-001 v1.0.0, final simulation MC-20261206-01. The comparison uses UTC event seconds from 2026-12-06 18:46:01 through 2026-12-07 00:05:03 inclusive. The replay separates earlier and later records. Data outside the interval may include preparation and other tests.

## Reproduce the local checks

Use Python 3.10 or later with PyYAML 6. Run from this chapter directory. The first command only tests synthetic examples. The second additionally reads the six compressed log exports from an authorized local copy and verifies their SHA-256 values against the supplied manifests. The script prints aggregate JSON and never extracts archives to disk.

```sh
python3 replay.py
python3 replay.py "/path/to/AIR-DS-2026-001"
```

[Recorded output](replay-results.json) uses the rule order 001, 002, 003 for each count array. Each minute entry contains UTC minute, count and the timestamp of the thousandth event. The trace section lists one-based Azure row numbers and Elastic times for the selected transaction. The trace reconstruction is a separate historical check, not a time filter in the detection rules.

### Data sources

- Azure Logs / law-mizan-soc contains W3CIISLog, MizanIIS_CL, AGWAccessLogs and AGWFirewallLogs as JSONL gzip exports. The Azure Logs SHA256SUMS file supplies their checksums.
- ELK Logs / ELASTIC-LIVE-20261207 contains the manifest and the iis.access and azure.application_gateway event streams. The replay reads the NDJSON gzip files under events.
- Use W3CIISLog or iis.access for the rules. They describe overlapping events and must be counted separately. MizanIIS_CL contributes the trace ID for corroboration. Do not combine WAF matches with HTTP requests.

## What was checked

| Check | Result | Scope |
|---|---|---|
| Input integrity | 6 of 6 SHA-256 values matched | Supplied local manifests |
| Selection checks | 26 synthetic cases per representation | 18 single-event cases and 8 count scenarios |
| Predicate values | Consistent across the three files for each rule | Selected operators and constants extracted with Python |
| Sigma schemas | 4 documents passed | 3 event definitions and 1 correlation in 3 YAML files |
| Replay | Same in-run counts on both exports | Independent of native query compilers |
| Original queries | 6 of 6 passed | Kusto emulator and Elasticsearch 9.6.0, 33 synthetic cases per engine |
| Sigma to Kusto | 001 and 003 passed with mappings | 002 required manual aggregation |
| Sigma to Elastic | 3 of 3 passed after normalization | Mixed case and missing or empty server names affected the initial results |
| SOC latency | Unknown | Ingestion is observable. No alert linked to this request was established. |

The script parses a limited set of predicates from these drafts and evaluates a common Python model. It does not implement a KQL, ES|QL or Sigma engine. Local checks cannot establish runtime compatibility, scheduling behavior or production precision.

The Sigma documents were also checked using JSON Schema Draft 2020-12 with format checks against the [base rule](https://github.com/SigmaHQ/sigma-specification/blob/ba9251aa834b11a70dbf80836b453dba99c5159e/json-schema/sigma-detection-rule-schema.json) and [correlation](https://github.com/SigmaHQ/sigma-specification/blob/ba9251aa834b11a70dbf80836b453dba99c5159e/json-schema/sigma-correlation-rules-schema.json) schemas at the linked revision. The separate schema check is not part of replay.py.

## Field mapping

Use one environment and one portal per query scope. Keep one row per original IIS request. The dataset uses a single IIS server. Do not use the reverse proxy IP as the server identity.

| Logical field | KQL / W3CIISLog | Elastic / iis.access | Sigma input |
|---|---|---|---|
| Event time | TimeGenerated | @timestamp | Backend timestamp |
| Server | Computer | host.name | Computer |
| Request method | csMethod | http.request.method | cs-method |
| Path without query | csUriStem | url.path | cs-uri-stem |
| Response code | scStatus as string | http.response.status_code as integer | sc-status as integer |
| UTC minute | bin(TimeGenerated, 1m) | DATE_TRUNC(1 minute, @timestamp) | MinuteUTC, derived before correlation |

For Sigma, convert numeric status codes to strings when targeting W3CIISLog. Map server aliases consistently and require a nonempty host for 002. Ensure case-insensitive method and path matching in each backend. Verify keyword or wildcard mappings in Elastic. Scope to the intended IIS source and portal before aggregation.

## Interpreting each result

| ID | Before, Azure / Elastic | During, Azure / Elastic | After, Azure / Elastic | Unit |
|---|---:|---:|---:|---|
| 001 | 3 / 7 | 2 / 2 | 0 / 0 | IIS rows |
| 002 | 0 / 0 | 6 / 6 | 0 / 0 | Server-minute groups |
| 003 | 0 / 0 | 1,415 / 1,415 | 0 / 0 | IIS rows |

The Azure IIS export has 37,430 rows from 6 Dec 02:19:40 through 7 Dec 07:50:39. The Elastic IIS export has 42,193 rows from 5 Dec 00:19:01 through 7 Dec 12:13:13. The earlier intervals differ. Counts alone cannot identify a benign user or establish a false-positive rate.

### AOF-WEB-001 · Backup response

A GET with status 200 or 206, a backups path segment and a supported backup suffix. A 206 response may be partial. Check authorization, actual response size and asset ownership. Scheduled transfers, restore exercises and custom HTTP 200 error pages can match. The replay correlates one response across the WAF, gateway and IIS using a normalized transaction ID. It does not add their byte counts.

### AOF-WEB-002 · POST volume

At least 1,000 POSTs per server in a fixed UTC minute. This exploratory setting was selected on one simulation. The highest out-of-window minute was four in each export. Stress tests and busy APIs could exceed the threshold. Compare the same service at comparable hours before enabling production alerts.

The first qualifying minute runs from 19:06:00 up to 19:07:00 UTC, exclusive. It reached 1,000 at 19:06:51 by event time. Fixed and sliding windows differ. The synthetic checks include 600 events on each side of a minute boundary, 500 per host on two hosts, missing keys and exact threshold boundaries. A duplicated source row counts twice if the input pipeline duplicates it. Check ingestion uniqueness upstream.

Sigma 002 includes the base event and the correlation in a single document stream. Never enable the base event as an independent alert. Populate MinuteUTC with the full UTC date and minute. Preserve both keys and the count operator when converting. If a target cannot implement this correlation, keep that conversion pending. Require one result per server-minute even if the engine emits repeated matches.

### AOF-WEB-003 · Handler response

A POST with HTTP 200 for an ASP.NET handler in an uploads directory. An approved application may serve these legitimately. Verify the deployment inventory and correlate with process evidence before inferring execution. Group repeated alerts by site, server and path while retaining event counts. The 1,415 matching rows do not count distinct web shells. MizanIIS_CL had a populated trace field on only 198 such rows.

## Engine tests and next steps

The [laboratory report](../validation/ch01/RESULTS.md) separates the results for each query from the results for the converted Sigma rules. The [test suite](../validation/ch01/README.md) used 13,224 synthetic rows. The original six queries passed. The [tested variants](../validation/ch01/tested-queries.json) include the extra handling needed for Sigma. No live SIEM rules were deployed.

### Checks before deployment

1. Check field types on both SIEMs and use the same event-time boundaries, restricting the source to the lab site. Replay the synthetic cases and compare the first event, totals and group keys with the JSON output. ES|QL output is capped at 10,000 rows per query. Partition wider checks so no results are truncated.
2. Convert each Sigma document set using the target processing pipeline. Run the converted queries on the same fixtures. Record backend versions, field mappings and any differences. Reject a conversion that drops a filter or correlation.
3. For scheduled tests, evaluate every minute with an initial five-minute lookback and deduplicate overlapping results by event identity or complete server-minute. Measure late arrivals and adjust. The schedule is a test proposal, not a measured SLA.
4. Assess site-specific benign samples, compare with existing alerts and record actual alert creation and delivery times. Do not infer agent identity from these signals.

**YARA assessment.** No stable file or memory signature follows from HTTP status, paths or request rates alone. No YARA rule is included. This chapter did not open memory dumps or forensic images.

[Microsoft W3CIISLog](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/w3ciislog) · [Elastic date functions](https://www.elastic.co/docs/reference/query-languages/esql/functions-operators/date-time-functions) · [Sigma correlations](https://sigmahq.io/sigma-specification/specification/sigma-correlation-rules-specification.html)
