# Chapter 08 · Correlation checks

[Chapter](README.md) · [Replay](replay.py) · [Recorded results](replay-results.json) · [Synthetic cases](../validation/ch08/tests.py)

## Scope and reproduction

Run with Python 3.10 or later from this directory. The script uses the standard library and verifies all eight compressed inputs against the supplied SHA-256 manifests. It reads only log exports. The default output contains aggregate results and times.

```sh
python3 replay.py "/path/to/AIR-DS-2026-001" > reproduced.json
diff -u replay-results.json reproduced.json
```

An optional `--examples FILE` writes selected lab identifiers and one-based source lines to a private file. Review it before sharing.

I filtered event time to `[2026-12-06T18:46:01Z, 2026-12-07T00:05:04Z)` **before** grouping. For historical comparisons, apply the same UTC bounds to both inputs of the native searches. I used Azure `TimeGenerated` and Elastic `@timestamp` at millisecond precision. The sign-in clock is `TimeGenerated`, which can differ from `CreatedDateTime`. I split the earlier and later records into separate sets. I did not join across those boundaries.

## What matched

| Rule | Export | Earlier inputs A / B | Earlier groups | Exercise inputs A / B | Exercise groups |
|---|---|---:|---:|---:|---:|
| 001 | Azure | 53 / 475 | 0 | 130 / 344 | 22 |
| 001 | Elastic | 84 / 597 | 0 | 130 / 344 | 22 |
| 002 | Azure | 7 / 1 | 1 | 3,008 / 2 | 2 |
| 002 | Elastic | 14 / 2 | 2 | 3,013 / 2 | 2 |

A and B are the eligible rows for each side, including those without a counterpart. I compared the complete set of **matching** keys, UTC buckets, input counts per group, earliest A and latest B. Both exports agreed for every exercise group. Both sides contain the same 3,008 distinct WAF traces and the same set of trace and UTC-second combinations. Elastic contains five additional rows on combinations already present. The reason for the repetition is unknown. None changed the matching groups. The exports overlap, so adding them would double count.

Earlier data covers different periods and may contain tests. It cannot establish a production false-positive rate. The [synthetic controls](../validation/ch08/tests-results.json) show why approved deployments and file transfers deserve review before introducing exceptions.

## 001 · Service principal and VM activity

- A is a successful service principal sign-in. In Azure use `AADServicePrincipalSignInLogs` with `ResultType` equal to `0`. In Elastic use `azure.signinlogs` with category `ServicePrincipalSignInLogs` and a successful outcome.
- B is a successful VM Run Command operation. In Azure use `AzureActivity`, `OperationNameValue` and `ActivityStatusValue`. In Elastic use `azure.activitylogs`, `event.action` and `event.outcome`.
- Azure A supplies `AADTenantId` and `ServicePrincipalId`. Parse B's `Claims_d` and read `tenantid` and `objectidentifier` under `http://schemas.microsoft.com/identity/claims/`. The workspace `TenantId`, application ID and display name are unsuitable join keys here.
- Elastic uses `azure.tenant_id` on both sides. A supplies `azure.signinlogs.properties.service_principal_id`. B supplies `azure.activitylogs.identity.claims.http://schemas_microsoft_com/identity/claims/objectidentifier`. The replay verifies the tenant against the corresponding activity claim.
- Lowercase the two IDs and reject missing values. Group by tenant, principal object ID and a fixed five-minute UTC bucket. Require the earliest A to precede the latest B strictly. This proves that at least one ordered pair exists. The counts include every qualifying input in the matched bucket, even when some events cannot form a pair.

All 22 groups share one principal. The first interval contains four sign-ins and one operation. This supports an identity-level association. It cannot identify which sign-in authorized an action, prove intent or establish activity inside the VM. For the first interval, see `AADServicePrincipalSignInLogs.jsonl.gz` line 57, `AzureActivity.jsonl.gz` line 4691, `logs-azure.signinlogs-mizan.ndjson.gz` line 2379 and `logs-azure.activitylogs-mizan.ndjson.gz` line 2229.

## 002 · WAF and IIS

- A is `AGWFirewallLogs.Action` equal to `Detected`, or `event.action` equal to `Detected` in Elastic `azure.application_gateway`. A policy match alone is insufficient.
- B is an IIS GET with HTTP 200 on a path containing `/backups/` and ending in `.sql`. Use `Method`, `Status` and `UriStem` from `MizanIIS_CL`, or `http.request.method`, `http.response.status_code` and `url.path` from `iis.access`.
- In Azure compare `TransactionId` with the custom IIS `TraceId`. In Elastic both inputs carry `mizan.trace_id`. Remove hyphens, lowercase and require exactly 32 hexadecimal characters. Require both sources in the same fixed two-minute UTC bucket, in either order. The ordinary W3CIISLog export lacks the trace field.

Two distinct traces matched. One pair arrived in reverse order. A match establishes a shared request and a server response. It cannot establish file contents or full client receipt. For the first trace, see `AGWFirewallLogs.jsonl.gz` line 340, `MizanIIS_CL.jsonl.gz` line 6138, `logs-azure.application_gateway-mizan.ndjson.gz` line 137277 and `logs-iis.access-mizan.ndjson.gz` line 32960.

## When could the correlation first be observed?

For every valid pair within a group, I took the later of its two `event.ingested` times. The earliest of those values is the first point when both sides of any valid pair had arrived. The final group totals or extrema can still change. The replay reports extrema timing separately.

| Rule | First observed group | First pair available | Groups first available after bucket close |
|---|---|---|---:|
| 001 | 19:40–19:45 UTC | 19:49:39 UTC | 22 / 22 |
| 002 | 18:46–18:48 UTC | 18:47:14 UTC | 0 / 2 |

For 001, availability lagged bucket close by 112–413 seconds. Four groups took more than five additional minutes. The final group first became available at 00:11:53 UTC on 7 December, after the exercise. Neither export measures alert delivery. A scheduled job should revisit past buckets according to observed delays and update results by the grouping keys. The fixed intervals are experimental choices. A pair straddling a boundary will be missed even when separated by only a second.

## Query and Sigma scope

The counts above come from a Python replay. The [native lab tests](../validation/2026-12-16/README.md) compare synthetic results from the tuned queries. For COR-002, check the full aggregation as well as the initial filter. The earlier ES|QL filter selected the expected events in isolation, but the complete query admitted additional groups. ES|QL expects suitable keyword, numeric and date mappings across both input streams. The output cap is 10,000 groups. The Sigma documents use canonical field names. A deployment pipeline must map the two sources, normalize the fields and derive the UTC bucket **before** correlation.

| Rule | Derived group fields | Correlation contract |
|---|---|---|
| 001 | `TenantKey`, `PrincipalKey`, `Bucket5m` | `temporal_ordered` with strict event order |
| 002 | `TraceKey`, `Bucket2m` | `temporal` in either order |

Require support for both log sources, reject invalid identifiers upstream and deduplicate by the full group key. A rolling time span alone can cross UTC boundaries. A backend that accepts timestamp ties in ordered correlations requires a strict final comparison. Validate these semantics locally before enabling alerts.

Source material from Renzon Cruz, [AIR-DS-2026-001 v1.0.0](https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain), [CC BY-NC 4.0](https://creativecommons.org/licenses/by-nc/4.0/). I grouped the simulation records and calculated arrival times.
