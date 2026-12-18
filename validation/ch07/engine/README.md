# Chapter 07 and Review 04 · Static checks

[Saved results](results.json) cover FOR-001 through FOR-003 and COR-013 through COR-016. The verifier records SHA-256 for all 21 source files. Changing any query or Sigma file invalidates its saved result.

| Check | Result | What to verify separately |
|---|---|---|
| Kusto language service 12.4.1 | Seven hand-written queries passed type checks on empty forensic and evidence tables. Five malformed or incomplete controls failed per table. | Workspace schemas, ingestion and returned rows |
| Elasticsearch 9.6.0 | Seven complete ES\|QL queries passed the pinned grammar. An incomplete WHERE failed. The verifier checked output keys, document IDs where applicable and page limits. | Field mappings, runtime functions and truncation |
| Sigma | All 18 documents passed schema checks and pySigma parsing. No UUID collided with the 91 in the 35 earlier rules and their 13 tuned variants. | Normalization, backend support, case sensitivity and correlation behavior |

The three forensic rules each have five selectors. The verifier compares each selector with both hand-written queries, for 30 comparisons. It also checks the scope, device, record ID, reference, source line and timestamp guards. A syntactically valid rule cannot establish whether an artifact is malicious.

The four correlations use Sigma `temporal` so tied timestamps can match. That condition also permits reversed stages. Apply the [Review 04 adapter](../../review04/) before grouping. The hand-written queries require distinct evidence records and nondecreasing stage times. Each span must be strictly below 300 seconds for COR-013 and COR-014, 60 seconds for COR-015 or 86,400 seconds for COR-016.

The stock pySigma Kusto backend generated output for the three forensic rules and reported all four correlations as unsupported. The Elasticsearch backend generated output for all seven rules. Converter output needs local mapping and parity checks. The KQL and ES|QL checks above use the hand-written queries.

## Reproduction

Use a trusted checkout. Follow [the shared engine instructions](../../engine/README.md) to prepare the locked Node package, Java 21, the [hash-verified Elastic cache](../../engine/esql/README.md), pinned SigmaHQ schemas, pySigma 1.1.0, pySigma-backend-kusto 1.0.1 and pySigma-backend-elasticsearch 2.0.3. Use Python 3.11 or later with PyYAML 6 and jsonschema 4. Set `SIGMA_SCHEMAS` and `ESQL_CACHE` to the prepared local directories. Run from the repository root.

```sh
NODE_PATH="$PWD/validation/engine/kql/node_modules" python3 -B validation/ch07/engine/verify.py \
  --repo "$PWD" --schemas "$SIGMA_SCHEMAS" --esql-cache "$ESQL_CACHE" --java java
```

The default run verifies the saved report. Pass `--write` to regenerate it after reviewing changes. The script reuses the Chapter 04 Sigma validator with ATT&CK enrichment disabled and the Chapter 05 grammar runner. It checks UUIDs across the checkout and records a fingerprint of the earlier release’s UUIDs. These offline checks cannot measure alert delivery, precision or a false-positive rate.
