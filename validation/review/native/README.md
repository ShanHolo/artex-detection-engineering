# Native lab results for COR-003 through COR-007

In the [16 December tests](../../2026-12-16/README.md), all five rules returned the expected groups in both the Microsoft Kusto emulator and Elasticsearch 9.6.0.

| Synthetic batch | Cases across five rules | Input rows | Groups per rule in each engine |
|---|---:|---:|---:|
| Published plan | 60 | 209 | 2 |
| Additional controls | 231 | 933 | 18 |

Each additional suite had 14 positive cases. Some contained more than one valid group. The commands below reproduce the published plan only.

The [plan](plan.json) lists **expected** outputs. The dry run builds both input formats offline. It needs Python 3.11+ and the standard library. Run from the repository root.

```sh
python3 -B validation/review/native/run.py --dry-run | diff -u validation/review/native/plan.json -
```

The [runner](run.py) checks the ten query hashes against the [static checks](../engine/results.json). It generates 209 synthetic rows across 12 cases per rule using the [event contract](../common.py). Each rule should return two groups. One ends a millisecond before the time limit and includes an exact duplicate. The other models authorized activity with the same sequence. The remaining cases cover the excluded boundary, a tie, reversed times, missing or conflicting stages, record reuse, split identities and an empty record ID.

The comparator checks all three group keys, every stage clock, the final UTC time and the exact set of source record IDs. The plan expresses times in Unix milliseconds. The dry run tests native array and serialized JSON representations and rejects eight kinds of altered output per rule. It runs without a dataset and does not execute a query.

## Optional engine runs

Use the [disposable lab setup](../../engine/native/README.md#optional-native-checks). Run only the matching command on an isolated runner with a fresh instance. Kusto requires acceptance of the emulator license. Elasticsearch 9.6.0 must be empty and named `artex-synthetic-0304`.

```sh
python3 -B validation/review/native/run.py --engine kql --confirm-disposable
python3 -B validation/review/native/run.py --engine esql --confirm-disposable
```

The [loopback adapter](../../engine/native/local_lab.py) uses ports 8080 and 9200. Kusto receives an in-memory `ArtexEvidence_CL` table with `EventMs` as long and six string fields. For `artex-evidence-*`, use the strict mapping in the plan with `EventMs` as long and six keyword fields. The Elastic lab creates one synthetic index and substitutes its unique alias for the source wildcard. It leaves the query pipeline intact. Discard the lab after testing. No index is deleted by the runner.

These checks cover normalized events. Raw log joins, Sigma conversion, scheduling and alert delivery require separate tests.
