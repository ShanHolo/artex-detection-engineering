# Chapter 02 · Azure & Microsoft Entra ID detection test results

[Chapter](../../02-cloud-detection-engineering/README.md) · [Test instructions](README.md) · [GitHub Actions job](https://github.com/ShanHolo/artex-detection-engineering/actions/runs/48977880618/job/150643467515) · [Observed results](observed.json)

On 12 December 2026 the lab ran **52 synthetic cases** on the Microsoft Kusto emulator and Elasticsearch 9.6.0. All **10 original queries** and **10 final Sigma-derived variants** returned exactly the expected events or groups. Six additional conversion checks showed where using field names alone lost matches.

## Results by rule

These numbers are rows returned on the synthetic fixtures. For 002, each row represents a subscription and UTC minute with its distinct VM count. The other rules return events.

| Rule | Expected | Native KQL | Native ES\|QL | Sigma → Kusto, mapped | Sigma → Elastic, mapped | Final Kusto / Elastic |
|---|---:|---:|---:|---:|---:|---:|
| 001 | 3 | 3 | 3 | 3 | 1 | 3 / 3 |
| 002 | 7 | 7 | 7 | Unsupported | 1 | 7 / 7 |
| 003 | 3 | 3 | 3 | 3 | 1 | 3 / 3 |
| 004 | 3 | 3 | 3 | 3 | 1 | 3 / 3 |
| 005 | 4 | 4 | 4 | 1 | 1 | 4 / 4 |

The harness compared event ID multisets, or subscription, minute and distinct resource count for 002. Merely returning the right number of rows would not pass. The 75 rows comprise 18 individual activity cases, 19 individual Entra cases and 38 activity records in 15 correlation scenarios. Cases cover mixed case, missing values, status aliases, wrong sources, near matches, repeated VMs, split subscriptions and a minute boundary.

## What changed after conversion

**Kusto.** The mapped selections worked for 001, 003 and 004. The Kusto backend reported `Backend does not support correlation rules.` for 002. I converted the failure selection and added the distinct VM aggregation by hand. For 005, trimming operation names recovered the three missing synthetic events.

**Elastic.** Field mapping alone lost matches for all five rules. I lowercased the operation and outcome before evaluating the converted predicate and trimmed the operation for 005. For 002, I normalized subscription and resource IDs and excluded empty or missing values. Both converted 002 variants used a derived `MinuteUTC` field supplied by the fixtures.

**Counting VMs.** The native queries calculate the minute from event time and use two aggregation stages for an exact resource count. The converted Elastic query uses `COUNT_DISTINCT`. It agreed on these small cases. Use the native query when an exact count is required.

The [26 executed variants](tested-queries.json) comprise 11 Kusto and 15 Elastic checks. The job treats differences in the six unadjusted diagnostic conversions as informational. Any query error, native mismatch or mismatch in a final variant fails the job. The converted predicates in [converted.json](converted.json) need the documented mappings and adaptations.

## Checks against the exercise

The [local replay](../../02-cloud-detection-engineering/replay-results.json) compared the two exports in Python. It matched 344 success events, 63 failures in nine groups, 28 storage events, two PIM notices and three application events in each view. [Role reconciliation](../../02-cloud-detection-engineering/role-pairs.json) independently found two pairs. All four source digests matched their manifests.

Only synthetic fixtures went to the native engines. The local replay checks the equivalent conditions on the exercise exports. Neither test establishes how a managed Sentinel or Elastic detection will be scheduled, how long alert delivery will take or how often a production analyst will see false positives.

## Versions and provenance

- [Pinned lab workflow](https://github.com/ShanHolo/artex-detection-engineering/blob/593d18fc1be9da5d999f916be4482cba113bda75/.github/workflows/ch02-native.yml) · Ubuntu 24.04 · Python 3.12.3 · 84 seconds of job time.
- Microsoft Kusto emulator image digest `sha256:b6942a9cc485b9ef3bc2605b6b377c70ce15370ab7fcad8d792ca61ebbf4c7ed`.
- Elasticsearch 9.6.0 image digest `sha256:af6b869f3145a0f58406a780a6a212e50f54ab52f7eee94b402790d45858cb17`.
- Six Sigma documents passed [SigmaHQ schema validation](https://github.com/SigmaHQ/sigma-specification/tree/ba9251aa834b11a70dbf80836b453dba99c5159e) with JSON Schema Draft 2020-12 and format checking. Five are selections and one is a `value_count` correlation. The [converter](convert.py) used pySigma 1.1.0, pySigma-backend-kusto 1.0.1 and pySigma-backend-elasticsearch 2.0.3.
