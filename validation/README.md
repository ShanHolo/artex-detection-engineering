# Detection validation

[Series index](../README.md) · [Tuning results](tuning/README.md) · [Reproduce the checks](#reproduce-the-checks)

There are **23 detections** across five published chapters and one review. [Chapter 04](#chapter-04--endpoint-detection) adds five endpoint detections with one experimental version each.

## Current lab results

[16 December update and per-rule results](2026-12-16/README.md) · [Verify the saved responses](2026-12-16/check.py) · [Sigma mappings](2026-12-16/mappings/README.md)

All 23 KQL and 23 ES|QL queries matched their synthetic test plans after the COR-002 correction. This covers the 13 tuned versions, five endpoint detections and five ordered correlations in Review 01. The replay counts below measure activity in the exercise. The lab tests use separate synthetic inputs.

## Cross-Chapter Detection Review 01

[Five experimental correlations](../reviews/01/README.md) use the [normalized evidence stream](review/README.md#input-contract). Their [offline checks](review/README.md) and [native test plan](review/native/README.md) are separate from the original chapter results.

## Chapters 01–03 and 08

Each of the **13 original detections** in chapters 01–03 and 08 has an original version and an experimental version in `tuned/`. Each version includes a KQL query, an ES|QL query and a Sigma file. Use the results for the version you plan to test.

| Test | Original queries | Tuned queries |
|---|---|---|
| Python replay of the Mizan Chain logs | 13 detections | [13 detections](tuning/README.md#what-changed) |
| KQL on the Microsoft Kusto emulator | 13/13 passed | [13/13 passed](2026-12-16/README.md) |
| ES\|QL on Elasticsearch 9.6.0 | 13/13 passed | [13/13 passed](2026-12-16/README.md) |
| Scheduled alert delivery in a live SIEM | Untested | Untested |

The original engine tests used **synthetic inputs**. See the runs for [chapter 01](ch01/RESULTS.md), [chapter 02](ch02/RESULTS.md) and [chapters 03 and 08](engine/native/README.md). The Python replay compares Azure and Elastic exports of the same exercise. Adding their counts would double-count the evidence.

### Results by rule

Select a rule to open its tuned files or a result to see how I checked it. All 13 tuned KQL queries passed [type checks](tuning/kql-results.json) and all 13 tuned ES|QL queries passed [syntax checks](tuning/esql-results.json).

| Rule | Tuned replay result | Sigma conversion¹ |
|---|---|---|
| [AOF-WEB-001](../01-web-application-detection/detections/AOF-WEB-001/tuned/) | [2 HTTP 200 responses for backup requests](tuning/ch01/README.md) | Both |
| [AOF-WEB-002](../01-web-application-detection/detections/AOF-WEB-002/tuned/) | [21,018 POST requests across 6 server-minutes](tuning/ch01/README.md) | ES\|QL only |
| [AOF-WEB-003](../01-web-application-detection/detections/AOF-WEB-003/tuned/) | [1,415 requests in 25 summaries with earlier file writes](tuning/ch01/README.md) | Both |
| [AOF-CLD-001](../02-cloud-detection-engineering/detections/AOF-CLD-001/tuned/) | [344 successful operations across 11 VMs with process context](tuning/ch02-azure/README.md) | Both |
| [AOF-CLD-002](../02-cloud-detection-engineering/detections/AOF-CLD-002/tuned/) | [63 failures in 9 groups, plus 2 separate VM reviews](tuning/ch02-azure/README.md) | ES\|QL only |
| [AOF-CLD-003](../02-cloud-detection-engineering/detections/AOF-CLD-003/tuned/) | [28 operations across 3 storage resources](tuning/ch02-azure/README.md) | Both |
| [AOF-CLD-004](../02-cloud-detection-engineering/detections/AOF-CLD-004/tuned/) | [2 provisional grants paired with 2 notices after enrichment](tuning/ch02-identity/README.md) | Both |
| [AOF-CLD-005](../02-cloud-detection-engineering/detections/AOF-CLD-005/tuned/) | [3 changes across 2 application objects](tuning/ch02-identity/README.md) | Both |
| [AOF-AD-001](../03-active-directory-detection/detections/AOF-AD-001/tuned/) | [8 issuance records, 4 requests and 1 candidate connection](tuning/ch03/README.md) | Both |
| [AOF-AD-002](../03-active-directory-detection/detections/AOF-AD-002/tuned/) | [1 password reset attempt](tuning/ch03/README.md) | Both |
| [AOF-AD-003](../03-active-directory-detection/detections/AOF-AD-003/tuned/) | [3 failed checks across 2 subjects with a known logon source](tuning/ch03/README.md) | Both |
| [AOF-COR-001](../08-cross-domain-correlation/detections/AOF-COR-001/tuned/) | [134 later successes across 22 intervals, 122 later process starts](tuning/ch08/README.md) | Neither |
| [AOF-COR-002](../08-cross-domain-correlation/detections/AOF-COR-002/tuned/) | [2 matching WAF and IIS trace groups](tuning/ch08/README.md) | ES\|QL only |

¹ All [20 tuned Sigma documents](tuning/sigma-results.json) passed schema and parsing checks. The stock converters generated output for 9 of 13 files in Kusto and 12 of 13 in ES|QL. “Neither” means the hand-written queries are available but the converters could not translate that rule. Check field mappings, grouping and enrichment before assuming equivalent results.

## Chapter 04 · Endpoint Detection

[Reproduce the endpoint checks](ch04/README.md) · [Mappings](../04-endpoint-detection/VALIDATION.md) · [Native lab plan](ch04/native/README.md)

All five rules passed the [offline checks](ch04/engine/README.md). Both engines returned the expected synthetic results for [all five rules](ch04/native/README.md). Live scheduling remains untested. The table shows matching rows from two views of the same exercise.

| Rule | Signal | Defender | Elastic | Sigma conversion |
|---|---|---:|---:|---|
| [AOF-END-001](../04-endpoint-detection/detections/AOF-END-001/) | IIS file creation | 16 | 23 | Both |
| [AOF-END-002](../04-endpoint-detection/detections/AOF-END-002/) | Shell started by IIS | 22 | 190 | Both |
| [AOF-END-003](../04-endpoint-detection/detections/AOF-END-003/) | Executable under uploads | 40 | 40 | Both |
| [AOF-END-004](../04-endpoint-detection/detections/AOF-END-004/) | [VM extension and command shell](ch04/guest.md) | 32 | 346 | Both |
| [AOF-END-005](../04-endpoint-detection/detections/AOF-END-005/) | [Linux service account hunt](ch04/linux.md) | 7,796 | 9,495 | Neither |

All five Sigma documents passed schema and parsing checks. The two stock converters rejected the case-sensitive comparisons for END-005.

## What can still go wrong?

**Late events can change a result.** In the [COR-001 replay](tuning/ch08/README.md#when-did-each-group-become-complete), all 22 groups were visible ten minutes after their intervals closed. Only 10 had all their evidence.

| Time after interval close | Groups visible | Groups complete |
|---|---:|---:|
| At close | 0 | 0 |
| 5 minutes | 18 | 1 |
| 10 minutes | 22 | 10 |
| 15 minutes | 22 | 22 |

I grouped records by event time and used Elastic ingestion time to model when they became available. Actual search visibility and alert delivery still need a live test.

**Authorized activity can match.** Four of seven [benign IIS examples](tuning/ch01/README.md#reproduce) matched. The lab lacks a representative labeled sample of routine traffic, so the false-positive rate is unknown. No allowlists are enabled.

## Reproduce the checks

From the repository root, use Python 3.11+ with PyYAML 6. The first command checks the 39 tuned files for chapters 01–03 and 08. The second checks the 15 endpoint files. The third checks the 15 review files and their correlation logic. The fourth compares saved engine responses with the expected rows and fields. All four run offline without the dataset.

```sh
python3 -B validation/tuning/check.py
python3 -B validation/ch04/check.py
python3 -B validation/review/check.py
python3 -B validation/2026-12-16/check.py
```

To repeat the replay, add `--dataset` followed by the path to the extracted [AIR-DS-2026-001 v1.0.0 dataset](../README.md#dataset-and-attribution) by Renzon Cruz. See the [full instructions](tuning/README.md#reproduce) and [native test plan](tuning/native/README.md).

If you find a mismatch, please share the rule ID, version, engine and a minimal synthetic example with the expected and observed results. Keep raw logs and credentials out of public issues.
