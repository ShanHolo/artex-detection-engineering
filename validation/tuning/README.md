# Detection tuning · Chapters 01–03 and 08

[Series index](../../README.md) · [Native lab plan](native/README.md) · [Validation checklist](CHECKLIST.md)

I kept each of the 13 original detections as a reference and added an experimental version in its `tuned/` folder. Choose one version per signal. Running both as alerts would count the same evidence twice.

## Endpoint evidence for six existing detections

Six existing rules now retain the context needed to review file versions, VM execution and Windows sessions. The original detections remain available. The five published chapters contain 18 detections. [Review 01](../../reviews/01/README.md) adds five correlations, bringing the total to **23 detection rules**.

| Rule | Optional review in the lab |
|---|---|
| [WEB-003](ch01/README.md#prior-file-evidence) | All 25 groups had earlier file writes. Three had more than one candidate file hash. |
| [CLD-001](ch02-azure/README.md#optional-vm-context) | All 344 successful operations had one matching process start in the VM’s time interval. |
| [CLD-002](ch02-azure/README.md#optional-vm-context) | The nine alert groups remain unchanged. A separate check on the full activity stream found two accepted, failed operations with a process start. |
| [AD-001](ch03/README.md#optional-evidence) | All four requests had one receipt. One had a nearby connection to the CA. |
| [AD-003](ch03/README.md#optional-evidence) | All three failed checks matched network logons from the same source address. |
| [COR-001](ch08/README.md#vm-process-timing) | Of the 134 later successes, 122 processes started after the first sign-in. The other 12 started at or before it. |

The primary queries still work without endpoint feeds. Each chapter explains which review fields the queries return directly and which require local processing. These checks use the same lab data as chapter 04. They do not measure production alert delivery.

## What changed

| Chapter | Reference results | Tuned review output | Validation |
|---|---|---|---|
| [01 · IIS](../../01-web-application-detection/README.md#4-detection-rules) | 2 backup responses, 6 busy minutes and 1,415 handler requests | The responses and busy minutes remain visible. The 1,415 requests form 25 summaries keyed by server, site, path and UTC interval. | [30 scenarios and 5 context checks](ch01/README.md) |
| [02 · Azure](../../02-cloud-detection-engineering/README.md#4-detection-rules) | 344 VM operations, 9 failure groups, 28 storage events | Stable source keys, exact VM counts, caller context and three storage operation classes | [26 scenarios and 17 context checks](ch02-azure/README.md) |
| [02 · Entra ID](../../02-cloud-detection-engineering/README.md#4-detection-rules) | 2 permanent role notices and 3 application changes | 2 provisional grants matched to 2 notices in the reference model. 3 changes across 2 application objects. | [19 event cases and 16 pairing cases](ch02-identity/README.md) |
| [03 · Active Directory](../../03-active-directory-detection/README.md#4-detection-rules) | 8 issuance records, 1 reset attempt, 3 failed directory checks | 4 requests, 1 attempt, 2 subject groups. All 12 audit records accounted for. | [56 scenarios](ch03/README.md) |
| [08 · Correlation](../../08-cross-domain-correlation/README.md#4-detection-rules) | 22 identity intervals and 2 WAF/IIS traces | 134 of 174 VM operations strictly followed the first sign-in within the same interval. A separate five-minute rolling comparison found 48 more associations. Both trace groups remain visible. | [54 scenarios, 15 context checks, 10 rolling controls and a late-arrival check](ch08/README.md) |

These figures come from Python models of the rules on Azure and Elastic exports of the same exercise. I counted each source separately. The interval starts at 18:46:01 UTC on 6 December 2026 and ends just before 00:05:04 UTC on 7 December. The models verify input hashes and retain aggregate measurements only.

## Late arrivals

**CLD-001.** I simulated a five-minute schedule with 300 whole-second starting offsets. Each run at T uses event time in [T − window, T) and Elastic ingestion through T. The simulation continues beyond the exercise. I treated each index and document ID pair as a single review item.

| Total window | Unique operations across schedules | Rows read across schedules |
|---|---:|---:|
| 5 min | 0–20 | 0–20 |
| 20 min | 340–344 | 749–773 |
| 21 min | 342–344 | 815–841 |
| 22 min | 344 | 883–917 |
| 23 min | 344 | 950–986 |
| 25 min | 344 | 1,093–1,117 |

The [Elastic schedule example](../../02-cloud-detection-engineering/detections/AOF-CLD-001/tuned/elastic-schedule.json) uses **23 minutes total** with a five-minute interval and 18 minutes of additional look-back. It is a settings fragment for this lab. Use the existing ES|QL query with its original event clock. Measure delays independently in Sentinel.

With ingestion as the availability time, the aligned 22-minute run read 899 rows and the 23-minute run read 966. Both covered 344 distinct documents. I then tested an extra delay between ingestion and availability for search.

| Simulated extra delay | Schedules recovering all 344 at 22 min | At 23 min |
|---|---:|---:|
| 0 s | 300/300 | 300/300 |
| 10 s | 295/300 | 300/300 |
| 30 s | 275/300 | 300/300 |
| 60 s | 197/300 | 300/300 |

The extra delay is hypothetical. The model tests a timing margin and the additional reads it costs. It cannot measure indexing speed, actual search visibility or alert delivery. See the [12 controls and replay](schedule.py), [results](schedule-results.json) and [Elastic rule settings](https://www.elastic.co/docs/api/kibana/operation/operation-createrule).

**COR-001.** One qualifying pair makes a group visible. Later input can change its count. Five, ten and fifteen minutes after the close of each UTC bucket, 18, 22 and 22 groups were visible. Only 1, 10 and 22 were complete at those times. Update the same tenant, principal and interval key after each pass. The [model](ch08/tests.py) tests this in memory. A deployment needs persistent state, confirmation of ingestion behavior and an alert delivery test.

## Portability and limits

| Check | Result | Scope |
|---|---|---|
| [KQL](kql-results.json) | 13/13 | The Kusto language service accepted all queries and confirmed a datetime `TimeGenerated` in each output. |
| [ES\|QL](esql-results.json) | 13/13 | Parsed against the Elasticsearch 9.6.0 grammar. The separate engine test used the synthetic mappings. |
| [Sigma](sigma-results.json) | 20/20 documents across 13 files | Schema, references, unique IDs and pySigma parsing |
| [Synthetic lab](native/README.md) | 26/26 passed | [Observed results](../2026-12-16/README.md) include a separate retest of the corrected COR-002 ES|QL query. |

[Scheduled Sentinel rules](https://learn.microsoft.com/en-us/azure/sentinel/create-analytics-rules) use the output event clock for the lookback. AD-001 and AD-003 use the last event in each group. COR-001 uses the last VM operation. COR-002 uses the later of the two projected times. All grouping keys and individual time fields are preserved. In [Elastic](https://www.elastic.co/docs/solutions/security/detect-and-alert/esql), WEB-001 and AD-002 return both `_index` and `_id` to identify a repeated read of the same document.

The default Sigma backends emitted output for 9 of 13 files in Kusto and 12 of 13 in ES|QL. Kusto could not convert WEB-002, CLD-002 or either COR file. The ES|QL converter could not translate COR-001. Use the hand-written queries and the field mappings in each chapter. Even successful conversions need review. The grouped outputs, late updates and role pairing can require separate processing.

Authorized synthetic activity still matches several rules. Keep the matching evidence available for review. The lab has no representative labeled benign baseline. These figures measure review volume and timing. They cannot establish production precision or the effect of an allowlist. No exclusions are enabled.

## Reproduce

From the repository root, use Python 3.11+ with PyYAML 6. The first command checks the 39 hashes and synthetic cases offline. The second also verifies all stored replay results against the extracted exercise.

```sh
python3 -B validation/tuning/check.py
python3 -B validation/tuning/check.py --dataset "/path/to/air-ds-2026-001-artex-mizan-chain"
```

To regenerate the language reports use the [pinned packages and Sigma schemas](../engine/README.md#reproduce-the-checks) and [Java 21 grammar cache](../engine/esql/README.md). Run from the repository root. Set the two directory variables first.

```sh
NODE_PATH="$PWD/validation/engine/kql/node_modules" node validation/tuning/verify-kql.cjs
python3 validation/tuning/verify-esql.py --offline --cache "$ESQL_CACHE"
python3 validation/tuning/verify-sigma.py "$SIGMA_SCHEMAS"
```

Dataset by Renzon Cruz · [AIR-DS-2026-001 v1.0.0](https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain) · [CC BY-NC 4.0](https://creativecommons.org/licenses/by-nc/4.0/). I grouped the records, compared the exports and modeled repeated searches.
