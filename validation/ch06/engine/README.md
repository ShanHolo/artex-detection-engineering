# Chapter 06 and Review 03 · Static checks

[Saved results](results.json) cover NET-001 through NET-003 and COR-010 through COR-012. The report records SHA-256 for the 18 KQL, ES|QL and Sigma source files. Each source file can change independently. A change to any of them invalidates the saved report.

| Check | What the verifier checks | What still requires a separate test |
|---|---|---|
| Kusto language service 12.4.1 | Parse and type-check six queries on typed, empty network and evidence tables. Require a datetime `TimeGenerated`, stable identity fields and the evidence list for grouped results. Five broken controls must fail per table. | Actual workspace schemas, data ingestion and returned rows |
| Elasticsearch 9.6.0 | Parse six complete queries with the pinned ANTLR grammar. Reject an incomplete WHERE. Require document identifiers in network results and grouped evidence identifiers in review results. | Cluster field mappings, runtime functions and truncation at the configured page size |
| Sigma | Check duplicate YAML keys, both pinned SigmaHQ schemas as applicable, UUID collisions with other chapters and reviews, pySigma parsing, stage names, references and time windows. Try both stock converters and record their results separately. | Normalization, typed and case-sensitive comparisons on real events, and full correlation behavior |

The verifier compares each network rule’s normalized scalar selectors in both hand-written queries with the corresponding YAML. It separately checks input names, identity guards and projected keys. For groups, it checks the stream, stage list, evidence count and strict time bound. Event ordering, clock differences and candidate completeness still require fixture tests.

All 14 Sigma documents passed schema validation and pySigma parsing. The stock Kusto backend generated output for the three network rules and rejected the three correlations as unsupported. The Elasticsearch backend generated text for all six rules. These counts describe the converters. The KQL and ES|QL checks above use the hand-written queries.

The three Sigma correlations use `temporal` to allow stage timestamps to tie. A group can match that condition even when the stage timestamps are reversed. The hand-written queries also require nondecreasing event times, distinct records, and a span strictly below 5 seconds for COR-010 and COR-011 or 300 seconds for COR-012. Apply the [Review 03 adapter](../../review03/) before evaluating candidate groups.

## Reproduction

Use a trusted checkout. Follow [the shared engine instructions](../../engine/README.md) to prepare the locked Node package, Java 21, the [hash-verified Elastic cache](../../engine/esql/README.md), pinned SigmaHQ schema files, pySigma 1.1.0, pySigma-backend-kusto 1.0.1 and pySigma-backend-elasticsearch 2.0.3. Use Python 3.11 or later with PyYAML 6 and jsonschema 4. Set `SIGMA_SCHEMAS` and `ESQL_CACHE` to the prepared local directories. Run from the repository root.

```sh
NODE_PATH="$PWD/validation/engine/kql/node_modules" python3 -B validation/ch06/engine/verify.py \
  --repo "$PWD" --schemas "$SIGMA_SCHEMAS" --esql-cache "$ESQL_CACHE" --java java
```

The default run verifies the saved report. Pass `--write` to regenerate it after reviewing changes. The script reuses the Chapter 04 Sigma validator with ATT&CK enrichment disabled and the Chapter 05 grammar runner. This report covers offline checks only. It cannot establish alert delivery, rule precision or an acceptable false-positive rate.
