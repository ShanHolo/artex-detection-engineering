# COR-003 to COR-007 · Offline language checks

[Results and SHA-256 digests](results.json) · [Verifier](verify.py) · [Evidence contract](../common.py)

| Format | Checks | Result |
|---|---|---|
| KQL | [Kusto type analysis](verify-kql.cjs) on an empty typed table. The output must include strings for Scope, Device and LinkId and a datetime for TimeGenerated. | 5 of 5 passed |
| ES\|QL | Elasticsearch 9.6.0 grammar with an invalid filter as a negative control. | 5 of 5 passed |
| Sigma | Pinned schemas, unique YAML keys and UUIDs, pySigma parsing, source, selector order, grouping and timespan against the [catalog](../catalog.py). | 17 stage selectors and 5 correlations passed |

The stock pySigma Kusto and ES|QL backends both reported all five ordered correlations as unsupported. Use the hand-written queries on the normalized evidence stream. A Sigma deployment needs a compatible correlation backend and separate checks for strictly increasing timestamps, the exclusive time boundary, event identity and duplicate delivery.

The [native lab tests](../native/README.md) cover the hand-written queries on synthetic inputs. Local field mappings and alert delivery still need testing.

## Reproduce

From the repository root, use Python 3.11+, Node.js 20+ and Java 21. Prepare the [pinned packages and SigmaHQ schemas](../../engine/README.md#reproduce-the-checks) and the [ES|QL grammar cache](../../engine/esql/README.md#reproduce). Set `SIGMA_SCHEMAS` and `ESQL_CACHE` to those local directories.

```sh
NODE_PATH="$PWD/validation/engine/kql/node_modules" \
  python3 -B validation/review/engine/verify.py \
  --schemas "$SIGMA_SCHEMAS" --esql-cache "$ESQL_CACHE"
```

The verifier compares all 15 file hashes and check results with the stored report. Pass `--java /path/to/java` to select a Java 21 runtime. After reviewing changes, use `--write` to refresh only `results.json`.
