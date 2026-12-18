# Chapter 05 and Review 02 · Static checks

[Saved results](results.json) cover the four Kubernetes rules and COR-008 and COR-009. The report pins each KQL, ES|QL and Sigma file by SHA-256. These checks do not use a workspace, an Elasticsearch cluster or an alerting service.

| Check | What passes | Limit |
|---|---|---|
| Kusto language service 12.4.1 | Typed empty tables for both inputs. All six queries return a datetime named `TimeGenerated` and their required string keys. Five deliberately broken controls fail per table. | The schema is a contract for the normalized inputs. A static check cannot establish workspace mappings or results. |
| Elasticsearch 9.6.0 | Full ANTLR parse of six queries. A malformed WHERE fails. The four single-source queries return both `_index` and `_id`. The two grouped queries retain the candidate key and source records. | The parser does not resolve field types or execute functions. A limit of 10,000 rows requires smaller windows or partitioning where the result would exceed that limit. |
| Sigma | Both pinned schemas as applicable, duplicate-key rejection, UUID collision checks against earlier files, references, stage names, and pySigma parsing for all eleven documents. | The adapters must supply normalized, single-valued fields with canonical casing and validate identifiers. The YAML alone does not enforce the whole source contract. |

For the four audit rules, the checker reads each simple equality or membership predicate from both hand-written queries and compares the field and typed literal values to the YAML. It separately checks the source, guards and projected keys. This static comparison does not imply equivalent behavior for nulls, mixed case or arrays arriving from raw feeds.

The two stock backends each emit a query for every single-source rule. For COR-008 only the ES|QL backend emits a conversion. Its temporal condition still needs explicit checks for unique evidence, create before binding and the strict two-second limit. COR-009 uses ordered correlation, which both stock backends reject. Generated text is diagnostic and requires a separate mapped comparison.

## Reproduction

Use a trusted project checkout. Follow [the shared engine instructions](../../engine/README.md) to prepare the locked Node package, Java 21, [hash-verified Elastic cache](../../engine/esql/README.md), pinned SigmaHQ schemas, pySigma 1.1.0, pySigma-backend-kusto 1.0.1 and pySigma-backend-elasticsearch 2.0.3. Use Python 3.11 or later with PyYAML 6 and jsonschema 4. Set `SIGMA_SCHEMAS` and `ESQL_CACHE` to the prepared local directories. Run from the repository root.

```sh
NODE_PATH="$PWD/validation/engine/kql/node_modules" python3 -B validation/ch05/engine/verify.py \
  --repo "$PWD" --schemas "$SIGMA_SCHEMAS" --esql-cache "$ESQL_CACHE" --java java
```

The verifier checks the saved report by default. Use `--write` to regenerate the report in a working copy after reviewing a rule change. The verifier uses the shared chapter 04 Sigma validator with local ATT&CK enrichment disabled. It checks the expected ATT&CK tag pairs for the audit rules, without making a network request.
