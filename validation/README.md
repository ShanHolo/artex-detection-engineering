# Detection validation

[Series index](../README.md) · [Tuning results](tuning/README.md) · [Reproduce the checks](#reproduce-the-checks)

Each of the **13 detections** in chapters 01–04 has an original version and an experimental version in `tuned/`. Each version includes a KQL query, an ES|QL query and a Sigma file. Use the results for the version you plan to test.

| Test | Original queries | Tuned queries |
|---|---|---|
| Python replay of the Mizan Chain logs | 13 detections | [13 detections](tuning/README.md#what-changed) |
| KQL on the Microsoft Kusto emulator | 13/13 passed | [Pending](tuning/native/README.md) |
| ES\|QL on Elasticsearch 9.6.0 | 13/13 passed | [Pending](tuning/native/README.md) |
| Scheduled alert delivery in a live SIEM | Untested | Untested |

The original engine tests used **synthetic inputs**. See the runs for [chapter 01](ch01/RESULTS.md), [chapter 02](ch02/RESULTS.md) and [chapters 03–04](engine/native/README.md). The Python replay compares Azure and Elastic exports of the same exercise. Adding their counts would double-count the evidence.

## Results by rule

Select a rule to open its tuned files or a result to see how I checked it. All 13 tuned KQL queries passed [type checks](tuning/kql-results.json) and all 13 tuned ES|QL queries passed [syntax checks](tuning/esql-results.json).

| Rule | Tuned replay result | Sigma conversion¹ |
|---|---|---|
| [AOF-WEB-001](../01-web-application-detection/detections/AOF-WEB-001/tuned/) | [2 HTTP 200 responses for backup requests](tuning/ch01/README.md) | Both |
| [AOF-WEB-002](../01-web-application-detection/detections/AOF-WEB-002/tuned/) | [21,018 POST requests across 6 server-minutes](tuning/ch01/README.md) | ES\|QL only |
| [AOF-WEB-003](../01-web-application-detection/detections/AOF-WEB-003/tuned/) | [1,415 handler requests grouped into 25 summaries](tuning/ch01/README.md) | Both |
| [AOF-CLD-001](../02-cloud-detection-engineering/detections/AOF-CLD-001/tuned/) | [344 successful operations across 11 VMs](tuning/ch02-azure/README.md) | Both |
| [AOF-CLD-002](../02-cloud-detection-engineering/detections/AOF-CLD-002/tuned/) | [63 failed VM operations in 9 subscription-minute groups](tuning/ch02-azure/README.md) | ES\|QL only |
| [AOF-CLD-003](../02-cloud-detection-engineering/detections/AOF-CLD-003/tuned/) | [28 operations across 3 storage resources](tuning/ch02-azure/README.md) | Both |
| [AOF-CLD-004](../02-cloud-detection-engineering/detections/AOF-CLD-004/tuned/) | [2 provisional grants paired with 2 notices after enrichment](tuning/ch02-identity/README.md) | Both |
| [AOF-CLD-005](../02-cloud-detection-engineering/detections/AOF-CLD-005/tuned/) | [3 changes across 2 application objects](tuning/ch02-identity/README.md) | Both |
| [AOF-AD-001](../03-active-directory-detection/detections/AOF-AD-001/tuned/) | [8 certificate issuance records for 4 requests](tuning/ch03/README.md) | Both |
| [AOF-AD-002](../03-active-directory-detection/detections/AOF-AD-002/tuned/) | [1 password reset attempt](tuning/ch03/README.md) | Both |
| [AOF-AD-003](../03-active-directory-detection/detections/AOF-AD-003/tuned/) | [3 failed access checks involving 2 subjects](tuning/ch03/README.md) | Both |
| [AOF-COR-001](../04-cross-domain-correlation/detections/AOF-COR-001/tuned/) | [134 VM operations after sign-in across 22 intervals](tuning/ch04/README.md) | Neither |
| [AOF-COR-002](../04-cross-domain-correlation/detections/AOF-COR-002/tuned/) | [2 matching WAF and IIS trace groups](tuning/ch04/README.md) | ES\|QL only |

¹ All [20 tuned Sigma documents](tuning/sigma-results.json) passed schema and parsing checks. The stock converters generated output for 9 of 13 files in Kusto and 12 of 13 in ES|QL. “Neither” means the hand-written queries are available but the converters could not translate that rule. Check field mappings, grouping and enrichment before assuming equivalent results.

## What can still go wrong?

**Late events can change a result.** In the [COR-001 replay](tuning/ch04/README.md#when-did-each-group-become-complete), all 22 groups were visible ten minutes after their intervals closed. Only 10 had all their evidence.

| Time after interval close | Groups visible | Groups complete |
|---|---:|---:|
| At close | 0 | 0 |
| 5 minutes | 18 | 1 |
| 10 minutes | 22 | 10 |
| 15 minutes | 22 | 22 |

I grouped records by event time and used Elastic ingestion time to model when they became available. Actual search visibility and alert delivery still need a live test.

**Authorized activity can match.** Four of seven [benign IIS examples](tuning/ch01/README.md#reproduce) matched. The lab lacks a representative labeled sample of routine traffic, so the false-positive rate is unknown. No allowlists are enabled.

## Reproduce the checks

From the repository root, use Python 3.11+ with PyYAML 6. This offline command checks the 39 tuned files against the saved reports and runs the synthetic tests. It needs no dataset.

```sh
python3 -B validation/tuning/check.py
```

To repeat the replay, add `--dataset` followed by the path to the extracted [AIR-DS-2026-001 v1.0.0 dataset](../README.md#dataset-and-attribution) by Renzon Cruz. See the [full instructions](tuning/README.md#reproduce) and [native test plan](tuning/native/README.md).

If you find a mismatch, please share the rule ID, version, engine and a minimal synthetic example with the expected and observed results. Keep raw logs and credentials out of public issues.
