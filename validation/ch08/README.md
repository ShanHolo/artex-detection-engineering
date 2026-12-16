# Chapter 08 · Synthetic correlation checks

[Original queries](../engine/native/README.md) · [Tuned queries](../2026-12-16/README.md) · [Sigma conversion limits](../engine/README.md)

[Chapter](../../08-cross-domain-correlation/README.md) · [Field mappings](../../08-cross-domain-correlation/VALIDATION.md) · [Case results](tests-results.json)

I ran 48 independent scenarios through the Azure and Elastic readers in the chapter’s Python replay and a limited model of the Sigma YAML. All three paths returned the expected group counts and agreed on the group keys.

| Rule | Scenarios | At least one group | No groups | Benign controls matching |
|---|---:|---:|---:|---:|
| AOF-COR-001 | 23 | 10 | 13 | 1 of 3 |
| AOF-COR-002 | 25 | 11 | 14 | 1 of 3 |

**Where alerts can be noisy.** Approved VM maintenance and an authorized archive check both matched. Four routine single-source controls did not. These deliberately constructed examples illustrate why business context matters. They cannot establish a production false-positive rate or justify an allowlist.

## Reproduce

From the repository root, use Python 3.11 or later with PyYAML 6. The test only uses synthetic records and temporary files.

```sh
python3 validation/ch08/tests.py > /tmp/artex-ch08-synthetic.json
diff -u validation/ch08/tests-results.json /tmp/artex-ch08-synthetic.json
```

## What the tests cover

- **Replay.** Each case builds separate gzip streams and runs the chapter's field extraction and grouping functions. A repeated pair counts once per key and UTC block. A pair one millisecond apart across adjacent blocks is excluded. Reversing ingestion order leaves the event-time result unchanged.
- **Order.** Rule 001 requires a strictly earlier sign-in. Rule 002 permits either order, including tied timestamps. Other cases check missing or mismatched keys, case and hyphen normalization, failed results and irrelevant requests.
- **Sigma.** The model reads the submitted YAML, evaluates named selections, then checks the two temporal predicates using the documented normalized keys. It implements equality, list alternatives, substring and suffix matching. A backend must supply the normalized fields, enforce the chosen tie behavior and consolidate groups. This test does not execute a Sigma backend.
- **KQL and ES|QL.** Static checks find 48 selected clauses across the four query files. Eight negative checks alter a time window, ordering operator or response status in memory. All edits were detected. These checks do not compile or execute native queries.

## Rechecking closed intervals

Run `python3 validation/ch08/availability.py` from the repository root to reproduce [the checkpoints](availability.json). For each qualifying interval, I took the earliest ingestion time at which at least one valid pair was complete. I compared that with the end of the **original** fixed UTC interval, then rechecked the same interval five and ten minutes later. I counted a group only once per checkpoint. The comparison includes records arriving exactly at the checkpoint.

| Correlation | At close | Five minutes later | Ten minutes later |
|---|---:|---:|---:|
| Entra and Azure | 0/22 | 18/22 | 22/22 |
| WAF and IIS | 2/2 | 2/2 | 2/2 |

The exercise uses one identity per matching five-minute interval and one trace per matching two-minute interval. Negative delay in the web results means both records were already present when the interval closed. These checkpoints illustrate a historical replay. They do not establish an ideal production schedule or measure delivery by a live SIEM.
