# Review 05 · Native query results

**22 December 2026** · [Observed rows and builds](observed.json) · [Plan](plan.json) · [Offline verifier](verify_results.py) · [Sigma comparison](../engine/sigma.md)

I ran the three reviewed queries against the same [208 synthetic rows](../fixtures.json) in two disposable virtual machines. Both machines had only loopback networking. Each received the same 15 files with verified hashes. No case logs entered either machine.

| Rule | Expected groups | Kusto | Elasticsearch | Extra or missing groups in either engine |
|---|---:|---:|---:|---:|
| COR-017 · VM operation and replication | 8 | 8 | 8 | 0 |
| COR-018 · Certificate and ticket | 8 | 8 | 8 | 0 |
| COR-019 · Credential and sign-in | 8 | 8 | 8 | 0 |

I used Microsoft Kusto Emulator `1.0.9844.12291` and Elasticsearch `9.6.0`. The [capture](observed.json) records the build identifiers, plan digest, input hashes, statement hashes and actual rows. I verified the full output of each query, including the final UTC time, event times for each stage and the underlying record IDs. The 31 negative controls in the plan test the comparator.

## What the stock converters returned

The [additional checks](probe.py) compared all seven selectors on each engine, including duplicate input rows. The expected records matched in both engines. The Kusto converter did not produce temporal correlations. The three stock ES|QL correlations returned 13, 12 and 12 groups. Across all three rules there were 16 extra groups and three missed groups. These counts describe the synthetic edge cases only.

The ES|QL checks bound the source to the lab alias and derived `@timestamp` from `EventMs`. That preserves the converter’s fixed buckets. The [Review 05 adapter](../engine/render.py) instead checks elapsed time for each complete key, enforces stage order and rejects conflicting records. The table above refers to these reviewed queries.

## Inspect without connecting

Run from the repository root with Python 3.11 or newer.

```sh
python3 -B validation/review05/native/run.py --dry-run | diff -u validation/review05/native/plan.json -
python3 -B validation/review05/native/verify_results.py
```

The [plan](plan.json) records input and query hashes, a strict mapping and expected results. Each expected group starts with an independently labelled scope, device and link. The runner resolves each labelled stage to its fixture record and UTC time. It compares all projected columns, including distinct source IDs and repeated output rows. The order of rows and source IDs is immaterial.

## Run in disposable labs

Review the [runner](run.py), plan and [loopback adapter](../../engine/native/local_lab.py) first. Use a separate isolated instance for each command. The runner checks the exact plan before contacting either engine. The optional `--probe` includes the stock Sigma checks. The captured run raised the HTTP timeout to 210 seconds for Elasticsearch under emulation. The standard adapter uses 60 seconds.

- Kusto Emulator listens on 127.0.0.1 port 8080. It uses typed in-memory tables in `NetDefaultDB`.
- Elasticsearch 9.6.0 listens on 127.0.0.1 port 9200. It must start with an empty cluster named `artex-synthetic-0304`. The adapter creates one disposable index. For the three reviewed queries, only the query source changes to the fixture alias.

```sh
python3 -B validation/review05/native/run.py --engine kql --confirm-disposable --probe
python3 -B validation/review05/native/run.py --engine esql --confirm-disposable --probe
```

Save each JSON response. Record the engine builds, plan hash and unique Elastic alias before discarding the lab. Each new alias changes the corresponding statement hashes. Compare the returned groups and source IDs independently of row order. These cases start after evidence normalization. Test source bindings, scheduling, ingestion delays and alert delivery separately.
