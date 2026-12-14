# Azure activity · Review context and exact VM counts

[Chapter 02](../../../02-cloud-detection-engineering/README.md) · [Aggregate results](results.json) · [Offline test](tests.py)

The tuned variants keep the original activity filters. No identity, resource or scheduled task is excluded by default. I compared the published chapter counts with a Python replay of each export. A row is a review candidate. The same record may appear in both exports.

| Rule | Before, Azure / Elastic | Exercise, each export | After, Azure / Elastic |
|---|---:|---:|---:|
| [001 · VM operation](../../../02-cloud-detection-engineering/detections/AOF-CLD-001/tuned/) | 475 / 597 | 344 rows | 0 / 0 |
| [002 · VM failures](../../../02-cloud-detection-engineering/detections/AOF-CLD-002/tuned/) | 0 / 1 | 9 groups | 0 / 0 |
| [003 · Storage operation](../../../02-cloud-detection-engineering/detections/AOF-CLD-003/tuned/) | 43 / 51 | 28 rows | 12 / 17 |

## Review decisions

**001.** A single tenant and caller object pair accounted for 344 successful operations across 11 VMs. All 344 had unique source keys. For overlapping searches, retain one result per nonempty `ReviewKey` within that source and rule. Replaying all 344 rows twice with that policy retained 344. Azure uses the normalized event data ID. Elastic uses the original index and document ID. A missing key stays eligible for review. Reindexing can change a document key. Preserve separate event IDs even when the correlation ID repeats. The [Elastic schedule fragment](../../../02-cloud-detection-engineering/detections/AOF-CLD-001/tuned/elastic-schedule.json) sets a five-minute cadence and a 23-minute total window. Configure this outside the query so historical replay remains possible. See the [delay comparison](../README.md#late-arrivals).

**002.** The nine subscription-minute groups contained 63 failure rows. The largest group covered eight distinct VM resource IDs. First group by subscription, fixed UTC minute and normalized resource, then count those VM groups. Repeated failures on one VM contribute to `FailureRows` once per record. Keep the whole minute when rerunning a search. Use the subscription and minute as an update key because late events can change the totals. `KnownCallerRows` counts rows with both identity fields. `CallerExamples` samples one known identity per VM and collapses repeats. Samples can differ between engines and do not enumerate all callers. All 63 rows had both fields. Caller changes never split a group.

**003.** Three storage resources and three tenant and caller object pairs appeared across 19 `listAccountSas`, eight `listServiceSas` and one `listKeys` events. The 28 source keys were distinct. Review each operation separately against approved work. A successful response alone cannot establish later use. The output excludes response bodies and raw identity claims.

## Evidence and limits

The exercise window is `[2026-12-06T18:46:01Z, 2026-12-07T00:05:04Z)`. I split periods before grouping. Matched rows including all contributing failures agreed between exports at millisecond precision on time, action, normalized outcome, subscription, resource, correlation, tenant and caller object ID, preserving multiplicity. Coverage outside the exercise differs. The earlier traffic has no reliable benign labels.

I ran 26 synthetic scenarios in both schemas. Three of six authorized controls matched, one per rule. The tests include mixed callers, missing keys, repeated reads, a minute boundary, operation variants and an adjacent write operation. An additional Elastic check keeps equal document IDs in different indices separate. These checks illustrate where approved activity can match. They cannot estimate production false-positive rates.

Sigma preserves the selections. Its field list requests source columns. Derive the identity and review keys in the destination pipeline. For 002, trim and lowercase subscription and VM identifiers, drop empty ones and derive `MinuteUTC` from event time before the distinct count. The caller sample and contributing-row count require enrichment. In Elastic, map scalar keyword fields, preserve the caller object ID path and ensure `event.ingested` is mapped. Split large searches into complete intervals if the 10,000-result cap is reached.

## Reproduce

From the repository root with Python 3.11 or later, the first command runs synthetic cases only. The second verifies SHA-256 for AzureActivity and the Elastic activity export, checks all period counts against the published base report and produces [results.json](results.json). Supply the local root for Renzon Cruz’s [AIR-DS-2026-001 v1.0.0](https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain), shared under [CC BY-NC 4.0](https://creativecommons.org/licenses/by-nc/4.0/).

```sh
python3 validation/tuning/ch02-azure/tests.py
python3 validation/tuning/ch02-azure/tests.py --dataset "$DATASET"
```

This script models predicates and grouping. It does not execute the query files, run an alert scheduler or validate Sigma conversions.
