# Native results · Chapter 07 and Review 04

**18 December 2026 · All 14 executions passed.** Kusto and Elasticsearch each returned the same 12 forensic observations and 23 complete evidence groups. The comparison checked field values, UTC timestamps, scoped identities, source records and duplicate counts. Row order did not matter.

[Plan](plan.json) · [Observed rows](observed.json) · [Runner](run.py) · [Offline comparison](verify_results.py) · [Static and Sigma checks](../engine/README.md)

| Rule | Expected | Kusto | Elasticsearch |
|---|---:|---:|---:|
| FOR-001 | 4 | 4 | 4 |
| FOR-002 | 4 | 4 | 4 |
| FOR-003 | 4 | 4 | 4 |
| COR-013 | 6 | 6 | 6 |
| COR-014 | 5 | 5 | 5 |
| COR-015 | 6 | 6 | 6 |
| COR-016 | 6 | 6 | 6 |

## What the engines tested

The three forensic queries shared 54 synthetic observations. The four correlations shared 259 synthetic evidence rows covering 93 cases. Tests included missing identifiers, duplicate events, conflicting stages, tied or reversed timestamps and spans exactly at the limit. Each rule deliberately matched one authorized case. The result comparator rejected 152 altered outputs.

The [forensic reference tests](../tests.md) and [grouping checks](../../review04/test_review.md) compare local models separately. The [289 unlabelled WEB01 files](../reference.md) belong to the YARA checks. Neither engine received case files or raw logs. These runs begin after normalization and do not validate live case alerts, scheduling, delivery or a false-positive rate.

## Environment

The engines ran in separate Linux x86-64 guests with loopback networking only.

- Microsoft Kusto Emulator 1.0.9844.12291, build `2026.12.14.0641-2650-0b58667-master`, ran the KQL with typed `datatable` inputs in `NetDefaultDB`.
- Elasticsearch 9.6.0, build `652adcbb4f0ec11fa3948fb0a1a1192149dcc5cf`, used explicit mappings. The runner replaced each ES|QL source pattern with a dedicated fixture alias and checked the index and document IDs for forensic results.

## Verify the saved runs

From the repository root, use Python 3.11+ to rebuild the plan and compare the saved rows offline. The verifier checks 24 input hashes and reconstructs the exact statements sent to each engine.

```sh
python3 -B validation/ch07/native/run.py --dry-run | diff -u validation/ch07/native/plan.json -
python3 -B validation/ch07/native/verify_results.py
```

## Run the queries independently

Use fresh disposable instances. The [local client](../../engine/native/local_lab.py) connects to Kusto on port 8080 and Elasticsearch on port 9200. Elasticsearch requires an empty 9.6.0 cluster named `artex-synthetic-0304`. Run each command in its corresponding lab. Dispose of the instances afterward, including the two fixture indices created by the Elasticsearch run.

```sh
python3 -B validation/ch07/native/run.py --engine kql --confirm-disposable
python3 -B validation/ch07/native/run.py --engine esql --confirm-disposable
```
