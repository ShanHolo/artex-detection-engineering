# Chapter 03 · Offline validation

[Original queries](../engine/native/README.md) · [Tuned queries](../2026-12-16/README.md) · [Sigma conversion limits](../engine/README.md)

[Chapter](../../03-active-directory-detection/README.md) · [Evidence and mappings](../../03-active-directory-detection/VALIDATION.md) · [Recorded results](tests-results.json)

Run the following command from the repository root with Python 3.11+ and PyYAML 6. The test uses synthetic inputs and needs no dataset or network connection.

```sh
python3 validation/ch03/tests.py
```

The runner compares exact rule IDs against 52 hand-labelled cases. Forty-nine work across all five checks. Three additional Elastic cases cover a scalar mask, an empty array and multiple mask values. The scalar case accounts for the extra match under rule 003.

| Check | Cases | 001 | 002 | 003 |
|---|---:|---:|---:|---:|
| Python replay on Azure-shaped rows | 49 | 4 | 5 | 4 |
| Python replay on Elastic-shaped rows | 52 | 4 | 5 | 5 |
| Sigma selection | 49 | 4 | 5 | 4 |
| KQL filters | 49 | 4 | 5 | 4 |
| ES\|QL filters | 52 | 4 | 5 | 5 |

## What the checks cover

- Each real rule file supplies its predicates. A small Python evaluator handles the single Sigma selection and the specific filter expressions in the six queries. Removing one predicate per file in memory created nine deliberate faults. Each produced at least one unexpected match.
- Two synthetic gzip streams hold the same 14 events in opposite order. The chapter replay checks UTC window edges within one millisecond, a one-second account-change join, a five-minute ingestion boundary and serial numbers shared across two issuing authorities. Removing a selected row must break the match between exports.
- Six of the 52 labelled cases represent authorized work. The rules still match a planned service certificate renewal, an approved administrator reset and a deliberate failed permissions test. Each rule also has an authorized example that stays quiet. These cases demonstrate potential noise. Estimating a false-positive rate requires representative labelled traffic.

## Limits

The offline interpreter checks row selection. It does not execute queries in Sentinel or Elasticsearch, test deployed Sigma pipelines, verify indexed field types or measure alert delivery. Run those checks separately. The JSON includes SHA-256 values for the tested rules and replay script.
