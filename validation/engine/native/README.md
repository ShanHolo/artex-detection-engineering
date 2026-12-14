# Chapters 03 and 04 · Native engine results

**All ten native queries passed on 14 December 2026.** The [GitHub Actions job](https://github.com/ShanHolo/artex-detection-engineering/actions/runs/49253101794/job/151527869762) compared the results of the five KQL queries in the Microsoft Kusto emulator and the five ES|QL queries in Elasticsearch 9.6.0 with the [expected results](plan.json).

| Rule | Kusto matches | Elastic matches | Compared |
|---|---:|---:|---|
| AOF-AD-001 | 4 | 4 | Record IDs |
| AOF-AD-002 | 5 | 5 | Record IDs |
| AOF-AD-003 | 4 | 5 | Record IDs, including an Elastic-only scalar mask case |
| AOF-COR-001 | 12 | 12 | Identity keys, interval, event times and row counts |
| AOF-COR-002 | 13 | 13 | Trace key, interval, event times and row counts |

The table shows matches on **synthetic inputs**. Chapter 03 used 49 scenarios in Kusto and 52 in Elastic. The three extra cases check scalar, empty and multi-value masks in Elastic. Chapter 04 used the same 48 scenarios in both engines. Results on the simulation logs are reported separately in [chapter 03](../../../03-active-directory-detection/VALIDATION.md) and [chapter 04](../../../04-cross-domain-correlation/VALIDATION.md).

[Observed results and image digests](observed.json) · [Tested revision](https://github.com/ShanHolo/artex-detection-engineering/tree/679ba458b112a3e7f450c87fbb6cad4ca6293f4b) · [Workflow](https://github.com/ShanHolo/artex-detection-engineering/blob/679ba458b112a3e7f450c87fbb6cad4ca6293f4b/.github/workflows/ch03-04-native.yml) · [Query hashes](queries.json)

The checks covered the hand-written queries. Sigma pipeline compatibility and scheduled alert delivery require separate validation. The synthetic rows come from the [chapter 03](../../ch03/tests.py) and [chapter 04](../../ch04/tests.py) fixtures. The runner never reads the original exports.

## Offline checks

From the repository root, use Python 3.11 or later. These steps require only the standard library.

```sh
python3 validation/engine/native/run.py --dry-run
python3 validation/engine/native/check_guards.py
```

The plan checks all ten [query hashes](queries.json), builds the five Kusto input tables and five Elastic mappings, and computes expected results for 97 Kusto and 100 Elastic scenarios. Three array-shape cases apply only to Elastic. The second command uses mocks to verify seven refusal conditions without contacting any service.

## Optional native checks

Use a fresh, isolated computer or CI runner with no real data, integrations or shared clients. Start just the disposable service you intend to test and wait until it is ready. Both adapters use fixed IPv4 loopback endpoints. No external URL, remote cluster or credentials are supported.

- **Kusto.** Use the [Microsoft emulator](https://learn.microsoft.com/azure/data-explorer/kusto-emulator-install) after accepting its license. Expose port 8080 only on loopback. The runner uses the query endpoint in NetDefaultDB and prepends in-memory datatable declarations to the unchanged queries.
- **Elasticsearch.** Use a disposable single node running 9.6.0, with cluster name `artex-synthetic-0304` and port 9200 reachable only on loopback. The runner expects HTTP in an isolated lab. It refuses to start on any existing indices, aliases or data streams, including hidden ones. It creates five randomly named indices with scoped aliases and sends create-only bulk requests. Each query is read unchanged from disk. Discard the whole disposable instance after each run, even on failure. The runner never deletes indices or changes cluster settings.

Run only the command corresponding to the ready instance.

```sh
python3 validation/engine/native/run.py --engine kql --confirm-disposable
python3 validation/engine/native/run.py --engine esql --confirm-disposable
```

The runner compares exact chapter 03 record IDs. For chapter 04 it compares normalized group keys, UTC buckets, both event timestamps and both row counts. The fixtures start ten minutes apart to keep each case independent. These checks cover native queries. They do not measure scheduling or validate Sigma conversions.
