# Chapter 01 validation results

12 December 2026 · Private lab · [Tested revision](https://github.com/ShanHolo/artex-detection-engineering/tree/aa2f7e40b1346a1bd52eb0e17262e86fa54bef5c)

**All six original queries passed.** The three KQL queries ran on the Microsoft Kusto emulator. The three ES|QL queries ran on Elasticsearch 9.6.0. Sigma conversions require extra work for both targets. No changes were made to the original rules on main.

## Results by rule

| Test on synthetic inputs | 001 · Backup GET | 002 · POST volume | 003 · Handler POST |
|---|---:|---:|---:|
| Expected | 5 events | 7 groups | 3 events |
| Original KQL | 5 passed | 7 passed | 3 passed |
| Original ES\|QL | 5 passed | 7 passed | 3 passed |
| Sigma to Kusto with field mappings | 5 passed | Unsupported | 3 passed |
| Sigma to Kusto with manual aggregation | — | 7 passed | — |
| Sigma to ES\|QL with field mappings only | 3 · missed 2 | 8 · missed 1, added 2 | 1 · missed 2 |
| Sigma to ES\|QL with normalization | 5 passed | 7 passed | 3 passed |

[Exact queries tested](tested-queries.json) · [Test code and fixtures](native.py) · [Raw conversion output](converted.json)

## What needs to change before using the conversions

**Kusto.** The chosen pySigma backend returned `NotImplementedError: Backend does not support correlation rules.` for 002. The manual variant takes the converted POST selection, rejects empty computer names and counts rows by server and a precomputed UTC minute. For a table without that derived field, the [original KQL](../../01-web-application-detection/detections/AOF-WEB-002/sentinel.kql) computes the minute directly. Both variants passed. Only 001 and 003 were converted end to end using the field and type mappings.

**Elastic.** Uppercase the method and lowercase the path before evaluating converted predicates. The plain mapped conversion failed on mixed case for 001 and 003. For 002 the mapped conversion missed a lowercase POST group and included groups for an empty host and a missing host. Require a nonempty host and supply the full date and UTC minute as `MinuteUTC` for the tested Sigma aggregation. The original ES|QL computes its own minute and already handles these cases.

**Why case matters here.** In an independent local, case-sensitive evaluation of 003 on the Elastic IIS export, all 1,415 matching rows had the expected directory text but differed in extension case. Without lowercasing the path, the model found zero matches. The normalized model recovered 1,415. Only synthetic rows were used in GitHub Actions.

For 001 and 003 a separate ES|QL variant kept `_id` and returned distinct IDs for every matching fixture. This check does not exercise scheduled alert deduplication.

## Evidence

- [Run 1 · Kusto and initial Elastic setup](https://github.com/ShanHolo/artex-detection-engineering/actions/runs/48976000113/job/150637480715). All six Kusto checks passed. The job failed when the Elasticsearch index did not acknowledge shard allocation. No ES|QL verdict came from that attempt.
- [Run 2 · Elasticsearch 9.6.0](https://github.com/ShanHolo/artex-detection-engineering/actions/runs/48976269570/job/150638348914). A separate temporary data volume resolved the setup issue. Eight ES|QL comparisons passed and three unnormalized Sigma comparisons showed differences. The job intentionally reports those differences without failing the adapted checks.
- Total measured job time was 184 seconds across the two jobs. The workflow was limited to this private test branch and these specific pushes.

## What was tested

- The six input checksums matched the supplied manifests. Replaying the chapter locally produced a byte-for-byte match with the committed JSON. The Azure and Elastic IIS exports contained 37,430 and 42,193 rows respectively. The selected columns had the expected types on every row.
- All four Sigma documents passed their JSON schemas. pySigma 1.1.0, pySigma-backend-kusto 1.0.1 and pySigma-backend-elasticsearch 2.0.3 produced the [saved output](converted.json) using [explicit field and type mappings](convert.py). Query conversion ran locally with ATT&CK enrichment disabled. These findings are version specific.
- Each native engine received the same 13,224 synthetic rows representing 22 event examples and 11 volume scenarios. The checks compare the identities of matching events and the full set of server, minute and count tuples. They include mixed case, missing values, 999/1,000/1,001 POSTs, two hosts, and a minute boundary. [Test harness](native.py)
- The expected results are five events for 001, seven server-minute groups for 002 and three events for 003. These are fixture results. The separate local replay on the simulation yielded 2 rows, 6 groups and 1,415 rows respectively.

## Limits

These tests verify query behavior in disposable engines. No live Sentinel workspace, Elastic Security scheduler or production alert pipeline was used. Deployment permissions, ingestion delays, duplicate alerts across overlapping runs and production false-positive rates remain unverified. These results do not establish that the rules are ready for deployment.

<details>
<summary>Individual job results (synthetic cases)</summary>

```text
PASS kql original AOF-WEB-001 rows 5
PASS kql sigma-mapped AOF-WEB-001 rows 5
PASS kql original AOF-WEB-002 rows 7
PASS kql manual-correlation AOF-WEB-002 rows 7
PASS kql original AOF-WEB-003 rows 3
PASS kql sigma-mapped AOF-WEB-003 rows 3
PASS esql original AOF-WEB-001 rows 5
DIFF esql sigma-mapped AOF-WEB-001 rows 3 missing ['test-02', 'test-19'] extra []
PASS esql id-preserved AOF-WEB-001 rows 5
PASS esql sigma-normalized AOF-WEB-001 rows 5
PASS esql original AOF-WEB-002 rows 7
DIFF esql sigma-mapped AOF-WEB-002 rows 8 missing [('case', '2026-02-09T10:00', 1000)] extra [('', '2026-02-06T10:00', 1000), (None, '2026-02-07T10:00', 1000)]
PASS esql sigma-normalized AOF-WEB-002 rows 7
PASS esql original AOF-WEB-003 rows 3
DIFF esql sigma-mapped AOF-WEB-003 rows 1 missing ['test-11', 'test-20'] extra []
PASS esql id-preserved AOF-WEB-003 rows 3
PASS esql sigma-normalized AOF-WEB-003 rows 3
```

</details>
