# Detection Engineering Update — Rule Validation & Improvements

**16 December 2026 · ShanHolo**

[Series](../../README.md) · [Validation index](../README.md) · [Results and file hashes](results.json) · [Change history](../../CHANGELOG.md)

I started with a question about a WAF alert and an IIS request. If they share a trace ID, did the server return the SQL backup I was looking for? In one synthetic trace the server returned HTTP 206 for a ZIP file. The full Elastic query still grouped it with the WAF event.

The first run gave me **45 passing comparisons out of 46**. I kept those results, changed the tuned COR-002 ES|QL query and tested the replacement twice. All 23 KQL and 23 ES|QL files listed below now have passing synthetic results. The series still contains **23 detections**.

## COR-002 regression

[Previous ES|QL query](https://github.com/ShanHolo/artex-detection-engineering/blob/d7f5d20e9985e28038fc7105ed3bc85961328343/08-cross-domain-correlation/detections/AOF-COR-002/tuned/elastic.esql) · [Corrected query](../../08-cross-domain-correlation/detections/AOF-COR-002/tuned/elastic.esql) · [Before and after](cor002.json)

The intended match needs a WAF action of `Detected` and an IIS GET with HTTP 200 for a path containing `/backups/` and ending in `.sql`. The two events must share a normalized trace ID and a fixed two-minute UTC interval. Either event may come first.

| Synthetic test on Elasticsearch 9.6.0 | Expected | Previous | Corrected |
|---|---:|---:|---:|
| Groups in the shared lab batch | 2 | 3 | 2 |
| WAF rows in the first valid group | 3 | 4 | 3 |
| Distinct WAF seconds in that group | 2 | 3 | 2 |
| Groups in 23 additional controls | 7 | 15 | 7 |

The earlier filter already contained the conditions. Run separately, both selections returned the same seven of nine trace-bearing rows. I reproduced the discrepancy with the full query on a second empty cluster. The tests isolate the behavior to the full query on these fixtures. They do not establish an internal cause in Elasticsearch.

The revised query uses `CASE` to classify each row before grouping. Both aggregations use that classification. The correction preserves the grouping key and both WAF counts.

In a third cluster, [47 synthetic rows](../tuning/native/cor002_controls.py) covered seven positive and sixteen negative cases. The original query added groups for WAF actions `Matched` and `Blocked`, HTTP 206, a ZIP suffix, both together, a different directory, POST and HTTP 404. The replacement retained every positive and rejected all sixteen negatives. This test measures behavior on labeled examples. A production false-positive rate still requires representative traffic.

## Results by rule

Each engine column shows **observed / expected rows** in its main synthetic plan. The checks also compare the fields named in each plan, timestamps, identifiers and row multiplicity. COR-002 uses the corrected result. The conversion columns record whether the stock pySigma backends emitted text for the file.

| Rule | Kusto | Elastic | Sigma to Kusto | Sigma to ES\|QL |
|---|---:|---:|---|---|
| [WEB-001](../../01-web-application-detection/detections/AOF-WEB-001/tuned/) | 3 / 3 | 3 / 3 | Yes | Yes |
| [WEB-002](../../01-web-application-detection/detections/AOF-WEB-002/tuned/) | 1 / 1 | 1 / 1 | No | Yes |
| [WEB-003](../../01-web-application-detection/detections/AOF-WEB-003/tuned/) | 7 / 7 | 7 / 7 | Yes | Yes |
| [CLD-001](../../02-cloud-detection-engineering/detections/AOF-CLD-001/tuned/) | 5 / 5 | 5 / 5 | Yes | Yes |
| [CLD-002](../../02-cloud-detection-engineering/detections/AOF-CLD-002/tuned/) | 1 / 1 | 1 / 1 | No | Yes |
| [CLD-003](../../02-cloud-detection-engineering/detections/AOF-CLD-003/tuned/) | 3 / 3 | 3 / 3 | Yes | Yes |
| [CLD-004](../../02-cloud-detection-engineering/detections/AOF-CLD-004/tuned/) | 2 / 2 | 3 / 3 | Yes | Yes |
| [CLD-005](../../02-cloud-detection-engineering/detections/AOF-CLD-005/tuned/) | 2 / 2 | 2 / 2 | Yes | Yes |
| [AD-001](../../03-active-directory-detection/detections/AOF-AD-001/tuned/) | 3 / 3 | 3 / 3 | Yes | Yes |
| [AD-002](../../03-active-directory-detection/detections/AOF-AD-002/tuned/) | 3 / 3 | 3 / 3 | Yes | Yes |
| [AD-003](../../03-active-directory-detection/detections/AOF-AD-003/tuned/) | 3 / 3 | 3 / 3 | Yes | Yes |
| [END-001](../../04-endpoint-detection/detections/AOF-END-001/) | 3 / 3 | 3 / 3 | Yes | Yes |
| [END-002](../../04-endpoint-detection/detections/AOF-END-002/) | 5 / 5 | 5 / 5 | Yes | Yes |
| [END-003](../../04-endpoint-detection/detections/AOF-END-003/) | 3 / 3 | 3 / 3 | Yes | Yes |
| [END-004](../../04-endpoint-detection/detections/AOF-END-004/) | 2 / 2 | 2 / 2 | Yes | Yes |
| [END-005](../../04-endpoint-detection/detections/AOF-END-005/) | 3 / 3 | 2 / 2 | No | No |
| [COR-001](../../08-cross-domain-correlation/detections/AOF-COR-001/tuned/) | 1 / 1 | 1 / 1 | No | No |
| [COR-002](../../08-cross-domain-correlation/detections/AOF-COR-002/tuned/) | 2 / 2 | 2 / 2 | No | Yes |
| [COR-003](../../reviews/01/AOF-COR-003/) | 2 / 2 | 2 / 2 | No | No |
| [COR-004](../../reviews/01/AOF-COR-004/) | 2 / 2 | 2 / 2 | No | No |
| [COR-005](../../reviews/01/AOF-COR-005/) | 2 / 2 | 2 / 2 | No | No |
| [COR-006](../../reviews/01/AOF-COR-006/) | 2 / 2 | 2 / 2 | No | No |
| [COR-007](../../reviews/01/AOF-COR-007/) | 2 / 2 | 2 / 2 | No | No |

The test covered [13 tuned detections](../tuning/native/README.md), [five endpoint detections](../ch04/native/README.md) and [five Review 01 correlations](../review/native/README.md). Kusto used 2,310 input rows and Elastic used 2,312. The inputs intentionally differ for some sources. For END-005, the XDR and auditd fixtures have different numbers of labeled matches. Counts across rules can overlap.

## Sigma portability

All 47 YAML documents in 23 files passed schema and parsing checks. With pySigma 1.1.0, the Kusto 1.0.1 backend emitted 14 predicates for 13 files. The Elasticsearch 2.0.3 backend emitted 17 ES|QL queries for 16 files. CLD-004 produced two outputs per backend. The Kusto predicates need a source table and the generated Elastic queries start at `FROM *`. The native results above come from the hand-written queries. I inspected the generated text separately.

The test adapters matched both plans for **22 of 23 detections** after source mapping, grouping and enrichment. They implement the subset of Sigma used here. Every deployment needs to verify its own field mappings and processing.

- **CLD-004.** A flat Elastic event lacks the role template. Strict Sigma selection keeps one notice. The ES|QL candidate stage returns that notice and two grants for review. A unique lookup by tenant, audit ID and correlation ID recovers the structured targets. Checking the template then retains the notice and one provisional assignment, as in KQL. Keep candidate and verified stages separate.
- **AD-003.** Require a single `AccessMask` value. An array with one matching element and one conflicting element can otherwise pass a permissive adapter.
- **Endpoint.** Renaming fields alone recovered 3 of 16 XDR matches and 5 of 15 Elastic matches. The [mapping tests](mappings/README.md) recovered all 16 and 15 with no extras. Reconstruct paths, establish the event source and OS, and preserve effective user identity. Both stock backends rejected `|cased` for END-005. Ignoring Linux case added three matches, while forcing Windows case lost six.
- **Ordered correlations.** Neither tested backend converted COR-001 or COR-003 through COR-007. The Kusto backend also rejected WEB-002, CLD-002 and COR-002. Preserve the documented UTC buckets for the tuned queries and use the explicit sequence logic for Review 01.

### What the extra 231 cases exposed

For COR-003 through COR-007 I tested the 60 published cases plus 231 more. Both engines matched the expected groups on both batches. The [strict SQLite adapter](sigma/README.md) agreed in all 291 cases. It checks grouping keys, distinct evidence, increasing event times and an exclusive time limit. A deliberately simplified comparison admitted 82 extra groups. Those differences appeared in synthetic controls even though both models agreed on the 2,105 normalized rows from the exercise.

| Review 01 batch | Input rows | Scenarios | Expected and observed groups per rule in each engine |
|---|---:|---:|---:|
| Published plan | 209 | 60 | 2 |
| Additional controls | 933 | 231 | 18 |

These controls include late arrivals and out-of-order input. They do not measure when a scheduled alert reaches an analyst.

## Reproduce the checks

From the repository root with Python 3.11 or later, the first two commands use the standard library. The third needs PyYAML 6.

```sh
python3 -B validation/2026-12-16/check.py
python3 -B validation/tuning/native/cor002_controls.py --dry-run
python3 -B validation/2026-12-16/sigma/check_review.py
```

The [offline verifier](check.py) checks the 69 file hashes, then applies the project comparators to the saved [Kusto](observed-kql.json) and [Elastic](observed-esql.json) responses. It also checks that the old COR-002 results fail and the corrected responses pass. The saved rows are synthetic. Random Elastic fixture index names are mapped to their test streams. The [mapping tests](mappings/README.md) and [ordered sequence tests](sigma/README.md) have separate reproduction instructions.

For a new engine run, use the dedicated disposable lab instructions for [tuned queries](../tuning/native/README.md), [Endpoint](../ch04/native/README.md), [Review 01](../review/native/README.md) and the [additional cases](sigma/README.md). Start each standalone Elastic run on its own empty instance. Keep the loopback and ownership checks enabled.

I used isolated Linux x86-64 guests, the Microsoft Kusto emulator build `2026.12.14.0641-2650-0b58667-master` and Elasticsearch 9.6.0. The [manifest](results.json) records the exact builds, input counts and query hashes. KQL used inline tables. Review 01 used a dedicated Elastic alias in place of its source pattern. I disabled automatic deprecation indexing inside the disposable Elastic lab and allowed 210 seconds for cold requests under CPU emulation.

The exercise replay, native synthetic tests, Sigma adapters and alert delivery are separate checks. The remaining work is to measure routine benign activity and actual alert delivery in a live SIEM.

Exercise data by Renzon Cruz, Agentic Incident Response · [AIR-DS-2026-001](https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain) · [CC BY-NC 4.0](https://creativecommons.org/licenses/by-nc/4.0/).
