# Chapter 01 native query checks

[View the results](RESULTS.md) · [Browse the tested queries](tested-queries.json)

This test suite checks the rules at `aa2f7e40b1346a1bd52eb0e17262e86fa54bef5c` without editing the original chapter or deploying detections. No source logs, credentials or cloud subscriptions are used. The samples are fictional.

The 18 individual and 8 grouped examples in the chapter are reused by reading literals with Python's AST, independently of the replay's predicate model. Four event checks and three volume scenarios extend the suite to 33 cases (13,224 synthetic rows). Successful queries must return exactly the expected event hosts and each matching server, minute and count. Expected totals are 5, 7 and 3. These totals describe the fixtures only.

## Conversion

The reviewed inputs were converted separately using pySigma 1.1.0, pySigma-backend-kusto 1.0.1 and pySigma-backend-elasticsearch 2.0.3. Use an isolated environment and these versions only for these trusted inputs. Run `python3 validation/ch01/convert.py` from the repository root to reproduce `converted.json`. Enrichment is disabled during conversion. The native checks read the recorded conversion and use only the Python standard library.

## Run the synthetic queries

Use Python 3.11 or later and fresh, disposable Docker containers. Each engine can run separately. Run the corresponding command from the repository root.

| Engine | Local setup | Command |
| --- | --- | --- |
| Kusto emulator | Follow the [recorded Kusto workflow](https://github.com/ShanHolo/artex-detection-engineering/blob/51dd65be067c08ebdce0183e58137a31daf3fa2c/.github/workflows/ch01-native.yml). Review and accept Microsoft's emulator terms before starting the container. The adapter connects to `127.0.0.1:8080`. | `python3 -u validation/ch01/native.py kql` |
| Elasticsearch 9.6.0 | Follow the [successful Elasticsearch workflow](https://github.com/ShanHolo/artex-detection-engineering/blob/bfde5ecf5a20b16bae55ff52717b5f5ec8f241fa/.github/workflows/ch01-native.yml), including its temporary data volume. The adapter connects to `127.0.0.1:9200` and requires an instance without existing IIS data. | `python3 -u validation/ch01/native.py esql` |

Bind the services to loopback and remove the containers after the checks. The Kusto adapter supplies an in-memory table. The Elastic adapter creates a synthetic index and alias in the disposable instance.

## Query variants

- **original** runs the chapter queries verbatim with a synthetic W3CIISLog table in the Microsoft Kusto emulator and an alias matching the chapter index pattern in Elasticsearch.
- **sigma-mapped** measures the converted rules with mapped fields and IIS status types. The Kusto backend emits predicates. The harness selects the intended source table. Differences for unnormalized Elastic inputs are reported explicitly and do not determine the success of the adapted run.
- **manual-correlation** groups the converted POST predicate by server and a precomputed UTC minute. This is a separate manual implementation. The Kusto backend cannot convert the event count correlation.
- **sigma-normalized** adds case normalization and drops missing host keys before the converted ES|QL predicate or aggregation. The fixture supplies MinuteUTC.
- **id-preserved** checks an optional variant returning Elastic document IDs for the two non-aggregating queries.

The runner uses disposable engines without connecting to a deployed SIEM. Successful execution cannot measure delivery latency, scheduling, deduplication between runs or production false-positive rates. Compare the `PASS`, `DIFF` and `ERROR` lines with the [expected results](RESULTS.md). The unnormalized Elastic conversion differences are diagnostic. A mismatch in an original or adapted query, or any query error, fails the run.
