# Chapters 03 and 04 · Query checks

The five detections each have a native KQL query, an ES|QL query and a Sigma file. The two correlation files contain supporting selections and a correlation document. The offline checks below complement a [successful lab run](https://github.com/ShanHolo/artex-detection-engineering/actions/runs/49253101794) of all ten native queries on 14 December 2026.

| Check | Result | What was verified |
|---|---|---|
| Input files | 10 SHA-256 checks passed | Two Windows Security and eight cross-domain exports |
| [Chapter 03](../ch03/README.md) | 52 synthetic cases passed | Event filters, source readers, malformed fields, mutations and controls |
| [Chapter 04](../ch04/README.md) | 48 synthetic cases passed | Group keys, time boundaries, replay, Sigma model and static query checks |
| [KQL](kql/observed.json) | 5/5 accepted | Microsoft Kusto language service with typed empty tables. Both broken queries were rejected. |
| [ES\|QL](esql/README.md) | 5/5 parsed | Elasticsearch 9.6.0 grammar. An incomplete WHERE was rejected. |
| [Sigma](sigma/observed.json) | 9/9 documents accepted | Detection and correlation schemas, unique IDs, references and pySigma parsing |
| [Native engine results](native/README.md) | 10/10 queries passed | The Kusto emulator ran 97 synthetic scenarios and Elasticsearch 9.6.0 ran 100. Three array-shape cases apply only to Elastic. |

The labelled synthetic controls are part of the 100 cases. Three of six authorized examples matched in chapter 03 and two of six in chapter 04. No representative, labelled benign baseline was available. These examples help focus review and do not estimate operational false-positive rates.

## Sigma portability

I checked the stock converters without deployment pipelines. A generated predicate may still require table, field, value, case and type adaptations. Use the separately maintained KQL and ES|QL files for the intended source mappings.

| Rule | Kusto converter | ES\|QL converter | Review before deployment |
|---|---|---|---|
| AOF-AD-001 | Predicate emitted | Query emitted | Domain-qualified names and literal backslash |
| AOF-AD-002 | Predicate emitted | Query emitted | Case and the local naming policy |
| AOF-AD-003 | Predicate emitted | Query emitted | Translate the audit failure flag to an outcome and handle a single mask value |
| AOF-COR-001 | Unsupported | Ordered correlation unsupported | Precompute identity keys and the five-minute UTC interval. Require strict event order. |
| AOF-COR-002 | Unsupported | Query emitted | Normalize the trace, map both sources and compute the two-minute UTC interval. Verify one result per group. |

These are converter limitations for the tested versions. They do not invalidate the Sigma documents. The raw conversions in the JSON report are diagnostic output. Do not treat them as equivalent to the hand-written queries.

## Reproduce the checks

From the repository root, install the locked Microsoft package in its own directory and run the analyzer.

```sh
npm ci --prefix validation/engine/kql --ignore-scripts --no-audit --no-fund
node validation/engine/kql/verify.cjs
```

Follow [the ES|QL checker instructions](esql/README.md) for the hash-pinned grammar. For Sigma, use the [SigmaHQ schemas](https://github.com/SigmaHQ/sigma-specification/tree/ba9251aa834b11a70dbf80836b453dba99c5159e) named `sigma-detection-rule-schema.json` and `sigma-correlation-rules-schema.json`. Set `SIGMA_SCHEMAS` to their parent directory. Use an isolated Python environment with PyYAML 6, jsonschema 4 and the same pySigma packages as chapter 02.

```sh
python3 -m pip install 'pySigma==1.1.0' 'pySigma-backend-kusto==1.0.1' 'pySigma-backend-elasticsearch==2.0.3' 'PyYAML>=6,<7' 'jsonschema>=4,<5'
python3 validation/engine/sigma/verify.py "$SIGMA_SCHEMAS"
python3 validation/engine/native/run.py --dry-run
python3 validation/engine/native/check_guards.py
```

The replay scripts report event time, ingestion delay and the time when both records became observable. Delivery by a scheduled alerting service needs a separate test.
