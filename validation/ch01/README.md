# Chapter 01 native query checks

[View the results](RESULTS.md) · [Browse the tested queries](tested-queries.json)

This test suite checks the rules at `aa2f7e40b1346a1bd52eb0e17262e86fa54bef5c` without editing the original chapter or deploying detections. No source logs, credentials or cloud subscriptions are used. The samples are fictional.

The 18 individual and 8 grouped examples in the chapter are reused by reading literals with Python's AST, independently of the replay's predicate model. Four event checks and three volume scenarios extend the suite to 33 cases (13,224 synthetic rows). Successful queries must return exactly the expected event hosts and each matching server, minute and count. Expected totals are 5, 7 and 3. These totals describe the fixtures only.

## Conversion

The reviewed inputs were converted separately using pySigma 1.1.0, pySigma-backend-kusto 1.0.1 and pySigma-backend-elasticsearch 2.0.3. Use an isolated environment and these versions only for these trusted inputs. Run `python3 validation/ch01/convert.py` from the repository root to reproduce `converted.json`. Enrichment is disabled during conversion. The CI job tests this recorded output with the target engines. It has no need to download Python dependencies.

- **original** runs the chapter queries verbatim with a synthetic W3CIISLog table in the Microsoft Kusto emulator and an alias matching the chapter index pattern in Elasticsearch.
- **sigma-mapped** measures the converted rules with mapped fields and IIS status types. The Kusto backend emits predicates. The harness selects the intended source table. Differences for unnormalized Elastic inputs are reported explicitly and do not determine the success of the adapted run.
- **manual-correlation** groups the converted POST predicate by server and a precomputed UTC minute. This is a separate manual implementation. The Kusto backend cannot convert the event count correlation.
- **sigma-normalized** adds case normalization and drops missing host keys before the converted ES|QL predicate or aggregation. The fixture supplies MinuteUTC.
- **id-preserved** checks an optional variant returning Elastic document IDs for the two non-aggregating queries.

The runner uses disposable engines bound only to loopback, without connecting to a deployed SIEM. Successful execution cannot measure delivery latency, scheduling, deduplication between runs or production false-positive rates. Read the PASS, DIFF and ERROR lines in the job log for each result.
