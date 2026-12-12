# Chapter 02 · Evidence and field mappings

[Read the chapter](README.md) · [Native engine results](../validation/ch02/RESULTS.md) · [Reproduce the checks](../validation/ch02/README.md)

## Scope and clocks

I used event time from **2026-12-06 18:46:01 UTC inclusive** to **2026-12-07 00:05:04 UTC exclusive**. This includes the full final second of 00:05:03. The Python [replay](replay.py) checks the four compressed files against the supplied SHA-256 manifests before reading them. The [aggregate output](replay-results.json) contains no identities.

| Export | Entire file | Exercise |
|---|---:|---:|
| AzureActivity | 6,866 | 2,344 |
| Elastic Azure activity logs | 7,922 | 2,344 |
| AuditLogs | 1,774 | 272 |
| Elastic Azure audit logs | 1,737 | 272 |

Azure and Elastic represent overlapping views. I compared the matching events, preserving duplicate counts. For activity records I used the UTC millisecond, lowercased operation, normalized outcome, correlation ID, subscription and resource ID. For audit records I used the UTC millisecond, operation, outcome and original audit ID. For 002 I also compared each subscription, UTC minute, failure count and distinct VM count. Both exports agreed on every in-window match.

## First observations

All times below are on 6 December 2026 in UTC. The first possible match for 002 is the second distinct VM failure in its minute. The query returns the minute boundary. Neither timestamp measures alert delivery.

| Time | Rule | What the records establish |
|---|---|---|
| 18:48:13.903 | 003 | First of 28 successful storage operations. The totals were 19 `listAccountSas`, 8 `listServiceSas` and 1 `listKeys`. |
| 19:44:09.490 | 001 | First successful Run Command action. The start for this request was at 19:43:37.270. |
| 20:57:24.587 | 002 | First qualifying minute. The nine qualifying groups contained 63 failures. The 21:20 group covered eight VMs. |
| 20:59:48.279 | 005 | First application credential management event. One create and two updates matched in total. |
| 23:01:36.679 | 004 | First permanent assignment notice. Its direct grant appeared at 23:00:19. |

**Run Command.** The state counts were 649 starts, 346 accepts, 344 successes and 304 failures. There were 649 distinct correlation IDs. The replay verifies that each successful request has a matching start in event order. Elastic ingestion delay across all 1,643 records was 534.635 seconds at the median and 987.279 seconds at the 95th percentile, using nearest rank. Elastic ingested 49 of the records after the exercise closed. The separate request still open at close had a failure event at 01:17:18.863 UTC on 7 December.

**Role assignment.** The [pairing check](role_pairs.py) separately examines successful Global Administrator grants to users. It compares tenant, target user and role template IDs after GUID normalization. It accepts a pair only when there is one of each record, the event IDs differ and the notice does not precede the grant. It leaves ambiguous combinations unpaired. The [two pairs](role-pairs.json) match across exports. I truncated timestamps to UTC seconds before subtracting them for the diagram. All four dots in each row use the direct grant as time zero.

## Context outside the exercise

Counts use each export's available history. The files cover different periods. These are comparison windows without benign labels, so they cannot establish a false positive rate.

| Rule | Azure before | Elastic before | Both during, per export | Azure after | Elastic after |
|---|---:|---:|---:|---:|---:|
| 001 | 475 | 597 | 344 | 0 | 0 |
| 002 (groups) | 0 | 1 | 9 | 0 | 0 |
| 003 | 43 | 51 | 28 | 12 | 17 |
| 004 | 1 | 1 | 2 | 0 | 0 |
| 005 | 4 | 4 | 3 | 0 | 2 |

## Field mapping

| Meaning | Microsoft Sentinel | Elastic |
|---|---|---|
| Activity source | `AzureActivity` | `logs-azure.activitylogs-*` |
| Entra source | `AuditLogs` | `logs-azure.auditlogs-*` |
| Event time | `TimeGenerated` | `@timestamp` |
| Ingestion time | Not used | `event.ingested` |
| Operation | `OperationNameValue` or `OperationName` | `event.action` |
| Outcome | `ActivityStatusValue` or `Result` | `event.outcome` |
| VM grouping | `SubscriptionId` and `_ResourceId` | `azure.subscription_id` and `azure.resource.id` |
| Activity correlation | `CorrelationId` | `azure.correlation_id` |
| Raw activity state | `ActivityStatusValue` | `azure.activitylogs.result_type` |
| Original Entra event | `Id` | `azure.auditlogs.Id` |

## Tuning and limits

- **001** selects the VM `runCommand/action` operation. The distinct `runCommand/write` operation falls outside this rule. Check approved VM automation and guest telemetry.
- **002** counts distinct normalized resources within each subscription and fixed UTC minute. Two failures across a minute boundary can fall into separate groups. Two callers in the same subscription can contribute to one group. Compare maintenance schedules and inspect callers before escalation.
- **003** records successful management operations. Review expected tooling and responsible identities. A matching record cannot establish that anyone subsequently used the returned material.
- **004** relies on the outside-PIM notice. A missing or delayed notice affects coverage. Review the direct grant separately and record the role, recipient and approval.
- **005** trims surrounding spaces and preserves the en dash in the two operation names. Other punctuation or localized labels need separate tests. Check planned certificate rotations.

For a historical replay, apply the event-time filter before aggregation. Scope each search to a bounded time range. The ES|QL examples cap output at 10,000 rows. Monitor truncation and split larger searches at complete minute boundaries. During scheduled use, overlap searches to accommodate late arrivals and deduplicate by stable event ID or subscription and minute. A late failure can change a group count.

[AzureActivity reference](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/azureactivity) · [AuditLogs reference](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs) · [Elastic Azure activity logs](https://www.elastic.co/docs/reference/integrations/azure/activitylogs) · [Sigma correlations](https://sigmahq.io/sigma-specification/specification/sigma-correlation-rules-specification.html)
