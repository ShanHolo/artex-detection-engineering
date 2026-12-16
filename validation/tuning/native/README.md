# Tuned rules · Native lab tests

All 13 KQL and 13 ES|QL queries matched the [16 December lab expectations](../../2026-12-16/README.md) after the [COR-002 correction](#cor-002-regression-controls).

The [offline plan](plan.json) covers all 13 KQL and 13 ES|QL queries. It records **expected** outputs. No dataset, live service or credentials are required to prepare it.

From the repository root with Python 3.11+ and the standard library, run the following checks.

```sh
python3 validation/tuning/native/run.py --dry-run
python3 validation/tuning/native/check.py
python3 validation/engine/native/check_guards.py
```

The runner verifies [query hashes](queries.json) and prepares a shared [synthetic batch](fixtures.py) for each engine. The offline self-test checks the fixture builders and rejects a simulated missing result in each of 26 comparisons. It also rejects merged IIS sites and a missing or incorrect value for each checked column in the first projected row. Set comparisons ignore order and reject duplicate or unexpected references. These checks do not execute the queries.

## Optional engine execution

On this isolated Elasticsearch test node I set `cluster.deprecation_indexing.enabled=false` at startup. Otherwise Elastic created a deprecation data stream, and the empty-cluster guard correctly stopped the test. Keep that guard enabled and use a separate disposable instance for each run.

Use the [guarded local lab](../../engine/native/README.md#optional-native-checks) on a fresh isolated runner. Use the Microsoft Kusto emulator on loopback port 8080 after accepting its license, or a completely empty, disposable Elasticsearch 9.6.0 cluster named `artex-synthetic-0304` on loopback port 9200. Run only the matching command once the service is ready.

```sh
python3 validation/tuning/native/run.py --engine kql --confirm-disposable
python3 validation/tuning/native/run.py --engine esql --confirm-disposable
```

Kusto receives in-memory tables. Elastic receives synthetic documents in six new indices via unique aliases. The existing lab adapter refuses nonempty clusters and external URLs. Discard the disposable instance after each run. The runner never deletes indices.

The live comparison checks exact row multiplicity and selected columns, including the 999/1,000 POST boundary, eight-example caps, incomplete grouping keys, caller and role context, strict time order and WAF counts by second. For CLD-004, Elastic should return one additional direct-grant candidate for downstream template verification. The tests do not cover every output column, downstream reconciliation, Sigma translations or alert scheduling.

WEB-003 must return separate groups for two IIS sites sharing a host, path and five-minute bucket. KQL checks `TimeGenerated` against the expected `LastEvent` for AD-001 and AD-003, `LastRun` for COR-001 and the later of `FirstWaf` and `LastIIS` for COR-002 in both event orders. For WEB-001 and AD-002, ES|QL must return the fixture index and exact bulk document ID in `_index` and `_id`.

### Chapter 04 context in the existing rules

The fixtures check lowercase WEB-003 evidence keys and blank host/site keys when either identity is missing. CLD-001 and CLD-002 must retain the exact VM and correlation references. COR-001 must retain only the two operations after the sign-in, excluding an earlier operation and a tie.

For AD-001, the batch includes a receipt for a different request alongside the matching receipt. KQL checks the receipt state and ES|QL checks the lower time bound. For AD-003, three type 3 logons share the same controller. Only one matches both the SID and session ID. KQL must return its source address for exactly two failed checks. Both engines must keep rows with incomplete identities and count zero usable session keys for those rows.

The plan covers the query outputs used for enrichment. The separate chapter replays check the optional endpoint lookups.

## COR-002 regression controls

The [focused ES|QL test](cor002_controls.py) uses 25 WAF events and 22 IIS requests across 23 scenarios. Seven should match. The previous query returned 15 groups on Elasticsearch 9.6.0. Classifying each event before aggregation preserved all seven expected groups and removed eight extras. The checks cover WAF actions, HTTP status, method, path, trace IDs, duplicate events and the two-minute UTC boundary.

Run the fixture and comparator checks offline. The output lists expected groups and all case names.

```sh
python3 -B validation/tuning/native/cor002_controls.py --dry-run
```

For the full query, use a **separate empty disposable cluster** with the settings above. The comparator checks every output column and rejects missing, duplicate and unexpected groups.

```sh
python3 -B validation/tuning/native/cor002_controls.py --engine esql --confirm-disposable
```
