# Chapter 04 · Static rule checks

Each report records the SHA-256 of every tested rule file. The checks run locally without exercise logs, service credentials or a running SIEM.

| Report | What the verifier checks |
|---|---|
| [KQL](kql-results.json) | Each query must return the same column names and types, including `TimeGenerated` as a datetime, with [two input schemas](verify-kql.cjs). |
| [ES\|QL](esql-results.json) | The Elasticsearch 9.6.0 grammar accepts the query and rejects a malformed filter. Both `METADATA` and `KEEP` must include `_index` and `_id`. |
| [Sigma](sigma-results.json) | The verifier checks duplicate keys, schemas, UUIDs and pySigma parsing, then tries the stock Kusto and ES\|QL converters. |

**KQL.** All five queries passed on typed empty tables with `Timestamp` and the optional process identifiers. They also passed with `TimeGenerated` alone as the event clock and without `InitiatingProcessUniqueId` or `ProcessUniqueId`.

**Sigma.** Both converters produced output for END-001 through END-004. Verify source filters, full path mappings and Windows case handling before use. Both rejected `|cased` in [END-005](../../../04-endpoint-detection/detections/AOF-END-005/sigma.yml). Preserve case-sensitive comparisons on Linux using the hand-written queries and verify the effective account mapping.

See the [native lab results](../native/README.md) for the hand-written queries. Validate local field mappings and scheduled delivery separately.

## Reproduce

From the repository root, use Python 3.11+, Node.js 20+ and Java 21. Prepare the [pinned Python and Node packages](../../engine/README.md#reproduce-the-checks). Set `SIGMA_SCHEMAS` to the folder containing both [SigmaHQ schema files](https://github.com/SigmaHQ/sigma-specification/tree/ba9251aa834b11a70dbf80836b453dba99c5159e) and `ESQL_CACHE` to the [prepared grammar cache](../../engine/esql/README.md#reproduce).

```sh
NODE_PATH="$PWD/validation/engine/kql/node_modules" \
  python3 -B validation/ch04/engine/verify.py \
  --schemas "$SIGMA_SCHEMAS" --esql-cache "$ESQL_CACHE"
```

The [verifier](verify.py) compares the computed reports with the three saved files. Use `--java /path/to/java` for a specific Java 21 runtime. After reviewing rule changes, add `--write` to refresh only these three reports.
