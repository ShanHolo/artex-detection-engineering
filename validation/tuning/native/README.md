# Tuned rules · Native lab preflight

The [offline plan](plan.json) covers all 13 KQL and 13 ES|QL queries. It records **expected** outputs. No dataset, live service or credentials are required to prepare it.

From the repository root with Python 3.11+ and the standard library, run the following checks.

```sh
python3 validation/tuning/native/run.py --dry-run
python3 validation/tuning/native/check.py
python3 validation/engine/native/check_guards.py
```

The runner verifies [query hashes](queries.json) and prepares a shared [synthetic batch](fixtures.py) for each engine. The offline self-test checks the fixture builders and rejects a simulated missing result in each of 26 comparisons. It also rejects merged IIS sites, incorrect timestamps and altered document metadata. These checks do not execute the queries.

## Optional engine execution

Use the [guarded local lab](../../engine/native/README.md#optional-native-checks) on a fresh isolated runner. Use the Microsoft Kusto emulator on loopback port 8080 after accepting its license, or a completely empty, disposable Elasticsearch 9.6.0 cluster named `artex-synthetic-0304` on loopback port 9200. Run only the matching command once the service is ready.

```sh
python3 validation/tuning/native/run.py --engine kql --confirm-disposable
python3 validation/tuning/native/run.py --engine esql --confirm-disposable
```

Kusto receives in-memory tables. Elastic receives synthetic documents in six new indices via unique aliases. The existing lab adapter refuses nonempty clusters and external URLs. Discard the disposable instance after each run. The runner never deletes indices.

The live comparison checks exact row multiplicity and selected columns, including the 999/1,000 POST boundary, eight-example caps, incomplete grouping keys, caller and role context, strict time order and WAF counts by second. For CLD-004, Elastic should return one additional direct-grant candidate for downstream template verification. The tests do not cover every output column, downstream reconciliation, Sigma translations or alert scheduling.

WEB-003 must return separate groups for two IIS sites sharing a host, path and five-minute bucket. KQL checks `TimeGenerated` against the expected `LastEvent` for AD-001 and AD-003, `LastRun` for COR-001 and the later of `FirstWaf` and `LastIIS` for COR-002 in both event orders. For WEB-001 and AD-002, ES|QL must return the fixture index and exact bulk document ID in `_index` and `_id`.
