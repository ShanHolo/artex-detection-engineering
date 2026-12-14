# Detection tuning · Chapters 01–04

[Series index](../../README.md) · [Native lab plan](native/README.md) · [Validation checklist](CHECKLIST.md)

I kept each of the 13 original detections as a reference and added an experimental version in its `tuned/` folder. Choose one version per signal. Running both as alerts would count the same evidence twice.

## What changed

| Chapter | Reference results | Tuned review output | Validation |
|---|---|---|---|
| [01 · IIS](../../01-web-application-detection/README.md#4-detection-rules) | 2 backup responses, 6 busy minutes and 1,415 handler requests | The responses and busy minutes remain visible. The 1,415 requests form 25 summaries. | [27 scenarios](ch01/README.md) |
| [02 · Azure](../../02-cloud-detection-engineering/README.md#4-detection-rules) | 344 VM operations, 9 failure groups, 28 storage events | Stable source keys, exact VM counts, caller context and three storage operation classes | [26 scenarios](ch02-azure/README.md) |
| [02 · Entra ID](../../02-cloud-detection-engineering/README.md#4-detection-rules) | 2 permanent role notices and 3 application changes | 2 provisional grants matched to 2 notices in the reference model. 3 changes across 2 application objects. | [18 event cases and 16 pairing cases](ch02-identity/README.md) |
| [03 · Active Directory](../../03-active-directory-detection/README.md#4-detection-rules) | 8 issuance records, 1 reset attempt, 3 failed directory checks | 4 requests, 1 attempt, 2 subject groups. All 12 audit records accounted for. | [34 scenarios](ch03/README.md) |
| [04 · Correlation](../../04-cross-domain-correlation/README.md#4-detection-rules) | 22 identity intervals and 2 WAF/IIS traces | 134 of 174 VM operations strictly followed the first sign-in within the same interval. Both trace groups remain visible. | [54 scenarios and a late-arrival check](ch04/README.md) |

These figures come from Python models of the rules on Azure and Elastic exports of the same exercise. I counted each source separately. The interval starts at 18:46:01 UTC on 6 December 2026 and ends just before 00:05:04 UTC on 7 December. The models verify input hashes and retain aggregate measurements only.

## Late arrivals

**CLD-001.** I simulated a five-minute schedule with 300 whole-second starting offsets. Each run at T uses event time in [T − window, T) and Elastic ingestion through T. The simulation continues beyond the exercise. I treated each index and document ID pair as a single review item.

| Total window | Unique operations across schedules | Rows read across schedules |
|---|---:|---:|
| 5 min | 0–20 | 0–20 |
| 20 min | 340–344 | 749–773 |
| 21 min | 342–344 | 815–841 |
| 22 min | 344 | 883–917 |
| 25 min | 344 | 1,093–1,117 |

In the aligned 22-minute run, 899 observations resolved to 344 documents and 555 repeat observations. The 22 minutes include the five-minute cadence. This is a lab result for one Elastic stream. Recompute the window with local ingestion measurements. Check the [simulation and nine controls](schedule.py) and [full results](schedule-results.json).

**COR-001.** One qualifying pair makes a group visible. Later input can change its count. Five, ten and fifteen minutes after the close of each UTC bucket, 18, 22 and 22 groups were visible. Only 1, 10 and 22 were complete at those times. Update the same tenant, principal and interval key after each pass. The [model](ch04/tests.py) tests this in memory. A deployment needs persistent state, confirmation of ingestion behavior and an alert delivery test.

## Portability and limits

| Check | Result | Scope |
|---|---|---|
| [KQL](kql-results.json) | 13/13 | Parsed and analyzed against typed empty tables with the Kusto language service |
| [ES\|QL](esql-results.json) | 13/13 | Parsed against the Elasticsearch 9.6.0 grammar. Field mappings and runtime types need a cluster. |
| [Sigma](sigma-results.json) | 20/20 documents across 13 files | Schema, references, unique IDs and pySigma parsing |
| [Synthetic lab](native/README.md) | 26 queries prepared | Hashes and expected-output checks passed. Native execution of this revision is pending. |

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
