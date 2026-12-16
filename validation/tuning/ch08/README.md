# Chapter 08 · Correlation tuning

[Chapter](../../../08-cross-domain-correlation/README.md) · [Original field mappings](../../../08-cross-domain-correlation/VALIDATION.md) · [Recorded results](results.json)

## 001 · Count only operations after a sign-in

[Sentinel](../../../08-cross-domain-correlation/detections/AOF-COR-001/tuned/sentinel.kql) · [Elastic](../../../08-cross-domain-correlation/detections/AOF-COR-001/tuned/elastic.esql) · [Sigma](../../../08-cross-domain-correlation/detections/AOF-COR-001/tuned/sigma.yml)

Both exports retained the same 22 groups. `RunRows` counts all 174 successful operation records in those groups. `RunsAfterSignIn` counts 134 strictly later than the earliest matching sign-in in each bucket. The other 40 fall at or before that sign-in. Multiple sign-ins never multiply a run row. The association does not establish which credential use authorized an operation.

The fixed five-minute UTC buckets remain the primary rule. A separate research comparison matched each operation once when the same tenant and principal had a sign-in with a strict event-time difference of more than zero and less than five minutes. It found 182 of the 344 eligible operations in each export. This includes the 134 in the primary rule and 48 additional associations across bucket boundaries. This comparison is not an additional alert and does not change the primary rule output. Its synthetic controls cover an exact tie, the excluded five-minute boundary, repeated sign-ins, and tenant/principal isolation.

### VM process timing

In this rule, “after sign-in” refers to the Azure **success record**. I checked the process start separately. All 134 later records across 22 groups had distinct operation references and one candidate Sysmon process each. Of these, **122 processes started after the first sign-in** in their group. The other **12 started at or before it** at millisecond precision. Neither result identifies the sign-in that authorized the operation.

KQL and ES|QL return `LinkableRows` and `OperationRefs`. Count a row only when it follows the first sign-in and has both IDs. Keep each distinct pair as the full resource ID and correlation ID, trimmed, lowercased and separated by a vertical bar. Skip references containing that delimiter in either input. For Sigma, derive these fields from the individual run records after the strict ordering check. Missing IDs leave the primary match intact. A row count can exceed the number of references if an operation repeats.

I reused the [VM pairing checks](../ch02-azure/README.md#optional-vm-context) on the exercise cohort. The [helper](../../../08-cross-domain-correlation/detections/AOF-COR-001/tuned/context.py) checks the resource and correlation pair, tenant, caller, outcome and event-time bounds. It skips ambiguous keys and preserves unpaired groups. A process event carries no shared Azure operation ID. Treat this as timing evidence for review.

From the repository root, export the tuned groups as JSON Lines with UTC timestamps and the query's column names. Use a private working directory for the two local exports.

```sh
python3 validation/tuning/ch02-azure/guest_context.py --dataset "$DATASET" > "$WORK/guest.jsonl"
python3 08-cross-domain-correlation/detections/AOF-COR-001/tuned/context.py --guest "$WORK/guest.jsonl" < "$WORK/groups.jsonl"
```

### When did each group become complete?

For each five-minute UTC bucket, the model included Elastic rows with `event.ingested` at or before each cutoff. It recomputed the entire bucket and replaced the result keyed by rule, tenant, principal object ID and bucket start. A result is complete here when all primary counts and timestamps equal the final replay. Optional process evidence is assessed separately.

| Time after close | Keys | New | Revisited | Changed | Complete | Runs after sign-in |
|---|---:|---:|---:|---:|---:|---:|
| At close | 0 | 0 | 0 | 0 | 0 | 0 |
| 5 min | 18 | 18 | 0 | 0 | 1 | 47 |
| 10 min | 22 | 4 | 18 | 17 | 10 | 118 |
| 15 min | 22 | 0 | 22 | 12 | 22 | 134 |

At ten minutes, all 22 keys existed but 12 still lacked evidence. The last eligible input for each group arrived 279–878 seconds after its bucket closed. Three groups received more data after the exercise ended. The final input arrived at 00:16:43 UTC on 7 December 2026.

**Proposed control.** Revisit closed buckets and replace each keyed result. Notify once on first appearance, then attach updated evidence. Retrieve the whole original bucket on every pass. A five-minute bucket checked 15 minutes after close requires at least 20 minutes of event history. Measure delays locally before picking a schedule. The queries return groups. The scheduler and persistent upsert store are separate deployment responsibilities.

**Output time contract.** The Sentinel query emits `TimeGenerated = LastRun` and retains `LastRun` and every existing evidence column. This gives scheduled results a deterministic event-time anchor without changing the grouping key.

## 002 · Count WAF evidence by trace and UTC second

[Sentinel](../../../08-cross-domain-correlation/detections/AOF-COR-002/tuned/sentinel.kql) · [Elastic](../../../08-cross-domain-correlation/detections/AOF-COR-002/tuned/elastic.esql) · [Sigma](../../../08-cross-domain-correlation/detections/AOF-COR-002/tuned/sigma.yml)

**16 December regression.** In the [synthetic test](../../2026-12-16/README.md#cor-002-regression), the previous ES|QL query returned a third group and counted a WAF action that did not qualify. The revised query assigns each row to WAF, IIS or neither before aggregation. It returned the two expected groups and passed [23 additional cases](../native/README.md#cor-002-regression-controls).

Each export contained 3,008 distinct trace-second combinations. Elastic supplied 3,013 eligible WAF rows and Azure supplied 3,008. The tuned queries retain `WafRows` alongside `WafSeconds`. Both sources still produced two groups, one in each event order. Neither match contained a repeated WAF second. Both groups were complete at bucket close.

**Proposed control.** Upsert by rule, normalized trace and two-minute UTC bucket. Preserve raw counts because different policy events can share a second. Treat this as a measure of repeated evidence. An authorized transfer can still match.

**Output time contract.** The Sentinel query emits `TimeGenerated` as the later of `FirstWaf` and `LastIIS`, while retaining both timestamps and every existing evidence column.

## Reproduce the checks

Run from this directory using Python 3.11+ and the repository's original Chapter 08 fixtures and readers.

```sh
python3 tests.py
python3 tests.py --dataset "/path/to/AIR-DS-2026-001" > reproduced.json
diff -u results.json reproduced.json
```

The first command exercises 54 scenarios against both export formats, ten strict rolling-window controls, 15 VM context checks and a separate arrival-boundary check with a key still missing at ten minutes. Each rule matched one of three designed benign controls. Approved maintenance and an approved archive check still require context. These controls cannot establish a production false-positive rate. Review ownership, scope and approved times before any exception.

The optional replay verifies eight chapter input hashes and the Sysmon export, filters by event time from 18:46:01 UTC on 6 December 2026 through 00:05:04 UTC on 7 December, end exclusive, and checks original group coverage. Earlier records yielded zero groups for 001 and one Azure versus two Elastic groups for 002. They lack benign labels.

**Limits.** The replay models query semantics in Python. Native engine checks are separate. ES|QL 001 requires `INLINE STATS`. Sigma needs normalized keys and fixed UTC buckets supplied by the pipeline, strict millisecond ordering and the later-run count downstream for 001, and WAF trace-second consolidation upstream for 002. Sigma correlation does not emit the Sentinel `TimeGenerated` contract, perform persistent upserts, or simulate late arrivals. Fixed buckets can miss events straddling a boundary; the optional rolling comparison measures that difference but is not enabled as an alert.
