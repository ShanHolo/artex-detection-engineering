# Detection validation

[Series index](../README.md) · [Tuning results](tuning/README.md) · [Reproduce the checks](#reproduce-the-checks)

The eight chapters and five reviews contain **45 detections** and [ten YARA signatures](ch07/yara.md). The total includes **three experimental correlations** from Review 05. The replay counts below measure activity in the Mizan Chain exercise. The native tests use synthetic inputs.

## Cross-Chapter Detection Review 05 · Published

[Why I reopened the investigation](../reviews/05/README.md) · [Replay and controls](review05/README.md) · [Native results](review05/native/README.md) · [Sigma conversion](review05/engine/sigma.md)

| Rule | Unit | Offline replay |
|---|---|---:|
| [AOF-COR-017](../reviews/05/AOF-COR-017/) | VM operation overlapping local replication rights access | 2 operations |
| [AOF-COR-018](../reviews/05/AOF-COR-018/) | Certificate request linked to a successful Kerberos ticket | 1 of 4 requests |
| [AOF-COR-019](../reviews/05/AOF-COR-019/) | Added secret linked to successful sign-ins with that credential | 1 of 2 additions |

These three correlations use the [normalized evidence contract](review05/README.md#input-contract). Both engines returned exactly eight groups per rule on 208 synthetic rows. The table above counts matches in the original exercise.

## Current lab results

Across five runs, **45 KQL and 45 ES|QL queries** returned the expected records in their synthetic test plans. The latest run tested the three Review 05 additions.

| Date | Coverage | Kusto | Elasticsearch | Results |
|---|---|---:|---:|---|
| 22 December 2026 | Three Review 05 correlations | 3/3 | 3/3 | [Native results](review05/native/README.md) · [Verify](review05/native/verify_results.py) |
| 18 December 2026 | Three forensic detections and four Review 04 correlations | 7/7 | 7/7 | [Native results](ch07/native/README.md) · [Verify](ch07/native/verify_results.py) |
| 18 December 2026 | Three network detections and three Review 03 correlations | 6/6 | 6/6 | [Native results](ch06/native/README.md) · [Verify](ch06/native/verify_results.py) |
| 18 December 2026 | Four Kubernetes detections and two Review 02 correlations | 6/6 | 6/6 | [Native results](ch05/native/README.md) · [Verify](ch05/native/verify_results.py) |
| 16 December 2026 | Thirteen tuned rules, five endpoint detections and five Review 01 correlations | 23/23 | 23/23 | [Results after the COR-002 correction](2026-12-16/README.md) · [Verify](2026-12-16/check.py) |

See the [earlier Sigma mappings](2026-12-16/mappings/README.md) and [chapter 05 and Review 02 checks](ch05/engine/README.md) for conversion support and required adaptations.

## Chapter 07 · Malware & Forensic Research

[Chapter 07](../07-malware-forensic-research/README.md) checks [normalized file and socket observations](ch07/README.md#input-contract). The [offline replay](ch07/results.json) selected 30 of 1,241 observations.

| Rule | Signal | Replay | Stock Sigma conversion |
|---|---|---:|---|
| [AOF-FOR-001](../07-malware-forensic-research/detections/AOF-FOR-001/) | ASP.NET directive at an ASHX or ASPX upload path | 15 paths | Both |
| [AOF-FOR-002](../07-malware-forensic-research/detections/AOF-FOR-002/) | Windows PE in uploads, regardless of extension | 14 paths | Both |
| [AOF-FOR-003](../07-malware-forensic-research/detections/AOF-FOR-003/) | Python script under temporary storage with a wildcard listener | 1 socket | Both |

The [YARA file checks](ch07/yara.md) covered 1,223 uploads, 289 unlabeled Windows reference files and 52 synthetic controls. Both scanners matched the same 18 upload paths, representing 12 distinct hashes.

## Cross-Chapter Detection Review 04

[Review 04](../reviews/04/README.md) uses [38 verified facts across 20 candidate keys](review04/README.md#input-contract). The two transfers in COR-013 overlap with COR-014.

| Rule | Signal | Complete groups | Stock Sigma conversion |
|---|---|---:|---|
| [AOF-COR-013](../reviews/04/AOF-COR-013/) | HTTP transfer, IIS worker write and execution | 2 | ES\|QL only, extra checks required |
| [AOF-COR-014](../reviews/04/AOF-COR-014/) | NTFS close and first process start of that version | 8 | ES\|QL only, extra checks required |
| [AOF-COR-015](../reviews/04/AOF-COR-015/) | Shell, Python and accepted connection | 1 | ES\|QL only, extra checks required |
| [AOF-COR-016](../reviews/04/AOF-COR-016/) | Initial upload, changed version and snapshot match | 2 | ES\|QL only, extra checks required |

The [Sigma checks](ch07/engine/README.md) cover query generation. Use the supplied KQL for these four correlations. Apply the documented checks for identity, order, completeness and timing on every backend.

## Chapter 06 · Network Detection

[Chapter 06](../06-network-detection/README.md) uses [normalized Zeek HTTP transactions](ch06/README.md#input-contract). The [replay](ch06/results.json) selected 1,419 distinct requests. See [the packet checks](ch06/packet-checks.md) for the observation points and the gaps between captures.

| Rule | Signal | Replay | Stock Sigma conversion |
|---|---|---:|---|
| [AOF-NET-001](../06-network-detection/detections/AOF-NET-001/) | POST to an upload handler with HTTP 200 | 1,413 | Both |
| [AOF-NET-002](../06-network-detection/detections/AOF-NET-002/) | External HTTP archive request using a literal IPv4 Host | 3 | Both |
| [AOF-NET-003](../06-network-detection/detections/AOF-NET-003/) | Internal request for Python source on a high HTTP port | 3 | Both |

## Cross-Chapter Detection Review 03

[Review 03](../reviews/03/README.md) uses [source-specific identity and timing checks](review03/README.md#input-contract). These groups add context to earlier events. The nine Secret reads without a paired client capture remain in K8S-001.

| Rule | Signal | Replay | Stock Sigma conversion |
|---|---|---|---|
| [AOF-COR-010](../reviews/03/AOF-COR-010/) | Process, replication RPC and failed right check | 1 failed check | ES\|QL only, extra checks required |
| [AOF-COR-011](../reviews/03/AOF-COR-011/) | Process, certificate RPC, receipt and first issuance | 1 CA request | ES\|QL only, extra checks required |
| [AOF-COR-012](../reviews/03/AOF-COR-012/) | Service-account Secret read within a paired TLS connection | 47 reads | ES\|QL only, extra checks required |

The [Sigma converter checks](ch06/engine/README.md) cover query generation. Use the supplied KQL for these three correlations and enforce group completeness, uniqueness and order for all backends.

## Chapter 05 · Kubernetes Detection

[Chapter 05](../05-kubernetes-detection/README.md) uses [normalized Kubernetes audit responses](ch05/README.md#input-contract). Its [replay](ch05/results.json) returned 90 distinct requests.

| Rule | Signal | Replay | Stock Sigma conversion |
|---|---|---:|---|
| [AOF-K8S-001](../05-kubernetes-detection/detections/AOF-K8S-001/) | Successful service account Secret request | 56 | Both |
| [AOF-K8S-002](../05-kubernetes-detection/detections/AOF-K8S-002/) | Forbidden service account Secret request | 24 | Both |
| [AOF-K8S-003](../05-kubernetes-detection/detections/AOF-K8S-003/) | Cluster-wide Secret list | 6 | Both |
| [AOF-K8S-004](../05-kubernetes-detection/detections/AOF-K8S-004/) | Pod create with a direct Secret volume mount | 4 | Both |

## Cross-Chapter Detection Review 02

[Review 02](../reviews/02/README.md) uses [normalized host and cloud evidence](review02/README.md#input-contract). The four Pod groups refer to the same four creates as K8S-004. The vault request is a separate observation.

| Rule | Signal | Replay | Stock Sigma conversion |
|---|---|---|---|
| [AOF-COR-008](../reviews/02/AOF-COR-008/) | Pod create, binding and mount process start | 4 Pod UIDs | ES\|QL only, extra checks required |
| [AOF-COR-009](../reviews/02/AOF-COR-009/) | Node identity sign-in followed by a forbidden SecretList | 1 vault request | Neither |

Both correlations require [identity, uniqueness and timing checks](review02/README.md#checks-and-boundaries) outside the YAML. A stock conversion only indicates that the backend emitted query text.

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

From the repository root, use Python 3.11+ with PyYAML 6 and SQLite JSON functions. Follow the [Review 05 procedure](review05/README.md#reproduce-the-checks) to repeat the normalization and conversion tests. The first two commands below verify its synthetic examples and saved engine results. The last two cover Chapter 07, Review 04, YARA and the earlier offline checks.

```sh
python3 -B validation/review05/check.py | diff -u validation/review05/synthetic.json -
python3 -B validation/review05/native/verify_results.py
python3 -B validation/ch07/check.py
python3 -B validation/ch07/native/verify_results.py
```

For the forensic replay, follow the [disk and socket procedure](ch07/README.md), [Review 04 checks](review04/README.md) and [YARA instructions](ch07/yara.md). To repeat the earlier log replays, set `DATASET` to the extracted [AIR-DS-2026-001 v1.0.0 dataset](../README.md#dataset-and-attribution) by Renzon Cruz.

```sh
python3 -B validation/ch06/check.py --dataset "$DATASET"
python3 -B validation/ch05/check.py --dataset "$DATASET"
```

[Chapter 06 and Review 03 instructions](ch06/README.md#reproduce) · [Chapter 05 and Review 02 instructions](ch05/README.md#reproduce-the-chapter-and-review) · [Earlier tuning checks](tuning/README.md#reproduce) · [Earlier native test plan](tuning/native/README.md)

If you find a mismatch, please share the rule ID, version, engine and a minimal synthetic example with the expected and observed results. Keep raw logs and credentials out of public issues.
