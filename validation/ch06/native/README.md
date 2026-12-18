# Native results · Chapter 06 and Review 03

**18 December 2026 · All 12 executions passed.** The six KQL and six ES|QL queries returned the labeled rows for each rule. I compared the field values, timestamps, identifiers, source records and multiplicity. The engines agreed on all 31 expected results apiece.

[Plan](plan.json) · [Observed rows](observed.json) · [Runner](run.py) · [Offline comparison](verify_results.py) · [Static and Sigma checks](../engine/README.md)

| Rule | Shared synthetic input | Expected | Kusto | Elasticsearch |
|---|---|---:|---:|---:|
| NET-001 | 57 HTTP records | 4 | 4 | 4 |
| NET-002 | Same batch | 5 | 5 | 5 |
| NET-003 | Same batch | 5 | 5 | 5 |
| COR-010 | 187 evidence records | 6 | 6 | 6 |
| COR-011 | Same batch | 6 | 6 | 6 |
| COR-012 | Same batch | 5 | 5 | 5 |

The 244 input records are synthetic. Each rule deliberately includes one match labeled as authorized. This illustrates why an analyst needs context. It gives no estimate of real-world precision. The checks cover split identities, missing fields, wrong methods, duplicates, conflicting stages, tied timestamps, reversed clocks and exact time boundaries. A separate comparator test rejected 142 modified outputs.

## Environment

| Component | Configuration |
|---|---|
| Kusto | Microsoft Kusto Emulator 1.0.9844.12291 · `2026.12.14.0641-2650-0b58667-master` · NetDefaultDB |
| Elasticsearch | 9.6.0 · build `652adcbb4f0ec11fa3948fb0a1a1192149dcc5cf` · single disposable node |
| Isolation | Separate Linux x86-64 QEMU guests with loopback only. No raw logs were loaded. Both guests shut down after the tests. |

For Kusto I prefixed the source queries with typed `datatable` fixtures. For Elastic I mapped the fields explicitly, changed only the source pattern to the dedicated fixture alias and checked the temporary index IDs. The guest allowed 210 seconds for HTTP responses under software emulation. The stored verifier reconstructs each statement and checks its SHA-256, all 21 source hashes and the exact records independent of order.

The native tests start after normalization. [Network evidence](../README.md) and [cross-source matching](../../review03/README.md) use the local exports in a separate replay. Sigma was schema-checked and evaluated with the documented mapping. The stock Kusto converter cannot generate these three temporal correlations. Live connectors, scheduled executions and alert delivery were outside this test.

## Verify the saved runs

Use Python 3.11+ from a trusted checkout. Both commands work offline.

```sh
python3 -B validation/ch06/native/run.py --dry-run | diff -u validation/ch06/native/plan.json -
python3 -B validation/ch06/native/verify_results.py
```

## Optional independent execution

Use only fresh isolated instances. [The shared client](../../engine/native/local_lab.py) connects to loopback. Kusto uses TCP/8080. Elasticsearch uses TCP/9200 and requires an empty 9.6.0 cluster named `artex-synthetic-0304`. The test creates two fixture indices and leaves them in the disposable cluster. Use the command for each prepared lab and dispose of the guest afterward.

```sh
python3 -B validation/ch06/native/run.py --engine kql --confirm-disposable
python3 -B validation/ch06/native/run.py --engine esql --confirm-disposable
```
