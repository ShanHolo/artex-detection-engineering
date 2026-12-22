# Review 05 · Sigma validation and conversion

[Saved converter output](sigma-results.json) · [Offline verifier](verify_sigma.py) · [Native results](../native/README.md) · [Review 05](../README.md)

All seven selectors and three temporal correlations passed their respective [SigmaHQ schemas](https://github.com/SigmaHQ/sigma-specification/tree/ba9251aa834b11a70dbf80836b453dba99c5159e/json-schema) and pySigma parsing. The verifier checked the references in each collection and found no UUID collision among the ten documents or with the 109 IDs in the other 55 Sigma files.

## Stock backend results

| Rule | Kusto 1.0.1 | Elasticsearch 2.0.3 | Selector hits in the 208-row fixture |
|---|---|---|---|
| COR-017 | 3 predicates, correlation unsupported | 3 selectors and 1 ES\|QL correlation | command 31, process 30, replication 27 |
| COR-018 | 2 predicates, correlation unsupported | 2 selectors and 1 ES\|QL correlation | issued 29, ticket 25 |
| COR-019 | 2 predicates, correlation unsupported | 2 selectors and 1 ES\|QL correlation | added 29, used 25 |

The report captures the actual converter strings and Kusto exceptions without a processing pipeline. I converted each supporting detection separately as well. The verifier checks the exact predicate shape and models the comparison operators in Python. Both sets of predicates selected the same input positions as the normalized reference on these rows, including repeated deliveries. Kusto emits case-insensitive equality. Keep stage and stream values in canonical lowercase. Map the Elastic source and keyword fields before use.

## Where the generated correlations differ

The stock ES|QL queries count distinct stage labels in fixed UTC buckets. I modeled that grouping on the [synthetic rows](../fixtures.json) assuming one source, scalar keyword fields, `@timestamp` equal to `EventMs` and exact small distinct counts. I then ran those queries against Elasticsearch 9.6.0 with the fixture alias and event clock bound. The [observed groups](../native/observed.json) matched the model, including the individual extra and missing keys.

| Rule | Expected groups | Observed ES\|QL groups | Shared | Extra | Missed |
|---|---:|---:|---:|---:|---:|
| COR-017 | 8 | 13 | 7 | 6 | 1 |
| COR-018 | 8 | 12 | 7 | 5 | 1 |
| COR-019 | 8 | 12 | 7 | 5 | 1 |

The `under` example lasts one millisecond less than the allowed span but crosses a bucket boundary. Each stock grouping misses it. All three groupings accept reversed stages, a missing or reused record ID, a conflicting row and an extra row. COR-017 also accepts an out-of-order process. These are deliberately constructed tests. The counts do not estimate operational error rates.

Use the [strict renderer](render.py) for the Review 05 contract. It supplements the Sigma selections with the project’s grouping, identity, ordering and strict elapsed-time checks. It only accepts the three reviewed profiles on normalized ARTEX evidence. It treats the declared stage list as ordered, collapses identical records and requires a distinct source ID per stage. The first and last stages must be less than 120 seconds apart for COR-017 and less than one hour apart for COR-018 and COR-019. These extra constraints belong to the project. Sigma `temporal` alone does not impose them.

The [six rendered queries](rendered.json) matched the reviewed KQL and ES|QL files byte for byte. [Negative controls](test_render.py) rejected 42 variants covering changed selectors, unexpected directives, different group keys and windows, reordered stages and duplicate keys. Kusto Language Service 12.4.1 checked the result types. The Elasticsearch 9.6.0 grammar accepted the three ES|QL queries. [Saved language checks](languages.json) include malformed controls. Both engines then returned all 24 expected groups with the reviewed queries.

## Reproduce the checks

Use a fresh Python 3.12 environment. The two schema files come from the same SigmaHQ commit as the earlier reviews. The verifier checks both hashes before use. From the repository root, prepare the dependencies once.

```sh
WORK=$(mktemp -d)
python3 -m venv "$WORK/venv"
"$WORK/venv/bin/python" -m pip install --only-binary=:all: \
  'pysigma==1.1.0' 'pysigma-backend-kusto==1.0.1' \
  'pysigma-backend-elasticsearch==2.0.3' 'PyYAML==6.0.5' 'jsonschema==4.26.0'
REV=ba9251aa834b11a70dbf80836b453dba99c5159e
for FILE in sigma-detection-rule-schema.json sigma-correlation-rules-schema.json
do
  curl -fsSL "https://raw.githubusercontent.com/SigmaHQ/sigma-specification/$REV/json-schema/$FILE" -o "$WORK/$FILE"
done
```

The check itself only needs local files. It disables network calls and points ATT&CK enrichment to an empty local collection.

```sh
"$WORK/venv/bin/python" -B validation/review05/engine/verify_sigma.py --schemas "$WORK"
```

The default run compares the regenerated report with the saved JSON. Use `--write` to replace the report after reviewing changes.

After the schema checks, test the project adapter. Its optional output directory must be new.

```sh
D=validation/review05/engine
"$WORK/venv/bin/python" -B "$D/test_render.py"
"$WORK/venv/bin/python" -B "$D/render.py" --output "$WORK/queries" | diff -u "$D/rendered.json" -
```

For the separate [language checks](languages.py), prepare the [locked Kusto dependency](../../engine/kql/package-lock.json) and [Elastic grammar cache](../../engine/esql/README.md). The captured run used ANTLR 4.13.2, ECJ 3.40.0 targeting Java 21 and a Java 26 runtime. Set `JAVA` to the Java executable and `ESQL_CACHE` to the cache directory.

```sh
npm ci --prefix validation/engine/kql --ignore-scripts --no-audit --no-fund
python3 -B validation/engine/esql/check.py --cache "$ESQL_CACHE" --java "$JAVA" --report "$WORK/grammar.json"
NODE_PATH="$PWD/validation/engine/kql/node_modules" python3 -B "$D/languages.py" --esql-cache "$ESQL_CACHE" --java "$JAVA"
python3 -B validation/review05/native/verify_results.py
```

The last command checks the saved observations offline. To run the queries again, use the [isolated lab instructions](../native/README.md#run-in-disposable-labs).
