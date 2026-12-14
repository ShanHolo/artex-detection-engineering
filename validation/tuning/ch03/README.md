# Chapter 03 · Tuning validation

[Chapter](../../../03-active-directory-detection/README.md) · [Model](tests.py) · [Results](results.json) · [Original counts](../../../03-active-directory-detection/replay-results.json)

## What changed

| Signal | Base rows | Tuned rows | What remains visible |
|---|---:|---:|---|
| [001 · Issuance](../../../03-active-directory-detection/detections/AOF-AD-001/tuned/) | 8 | 4 | Four request groups and all record IDs. Sentinel uses the last event time |
| [002 · Reset](../../../03-active-directory-detection/detections/AOF-AD-002/tuned/) | 1 | 1 | One attempt, its identities and Elastic source index and document ID |
| [003 · Failed right check](../../../03-active-directory-detection/detections/AOF-AD-003/tuned/) | 3 | 2 | Two subject groups and all record IDs. Sentinel uses the last event time |

Counts are per export for the chapter’s event-time window, 2026-12-06 18:46:01 UTC inclusive to 2026-12-07 00:05:04 UTC exclusive. Both sources describe the same 12 selected events. The seven output rows are groups or individual attempts. The five-row decrease measures presentation volume. It says nothing about false positives or alert volume in a live deployment.

- **001.** I matched the CA host, request ID, requester and normalized certificate serial. The Azure model reads `SerialNumber` from XML in `EventData`. Elastic uses `winlog.event_data.SerialNumber`. The serial is an internal comparison key. Outputs contain no serial. Different serials or requesters split a group. Missing keys or record IDs keep the row separate. This assumes one CA per fully qualified host within the query window.
- **002.** I retained all matching 4724 attempts. Elastic also returns `_index` and `_id` for source-level deduplication. The queries provide audit outcome and mark whether the DC, actor SID and target SID are present. The optional Python check compares those three keys with 4738 records in the same window and accepts a delay of 0–1 second inclusive. One possible account change matched the exercise attempt. Zero or multiple candidates leave the attempt visible. The prefix alone cannot establish privilege. A nearby change alone cannot establish causation.
- **003.** I retained the original failure filter and grouped by DC, subject domain, account name and SID. Missing identity fields or record IDs isolate the row. The name pattern identifies a trailing `$`. Confirm account type through the directory before treating a name as a computer or managed service account.

## Reproduce the checks

Use Python 3.11+ from this directory. The first command runs synthetic controls. The second verifies both compressed files against the supplied SHA-256 manifests, compares selection counts with the original replay for all three periods and checks cross-source exercise keys with multiplicity.

```sh
python3 tests.py
python3 tests.py --dataset "/path/to/AIR-DS-2026-001" > local-results.json
diff -u results.json local-results.json
```

All **34 synthetic cases** passed against both schemas (68 evaluations). Controls also require both Elastic source identifiers on reset attempts. The script reuses the original Python selectors and models grouping and enrichment. It does not execute KQL, ES|QL or a Sigma backend.

Before the exercise, the Azure export contained zero matches. Elastic contained two matching reset attempts. Both remain visible. The optional time check found one context candidate for one attempt and multiple candidates for the other. Neither export provides a labeled benign baseline. Review certificate policy, reset approvals and directory synchronization logs before allowing exceptions.

## Deployment checks

Apply an explicit, bounded time range. Both grouping queries aggregate over the selected range. Align windows and deduplicate by source, host and record ID across overlapping runs. Monitor incomplete keys and parsing failures. Check field types, result truncation, set limits and late arrivals. ES|QL caps output at 10,000 rows. Measure latency and alert delivery on the deployed schedule.

Sigma keeps the base event selection and identifies useful fields. Grouping, XML parsing, outcome translation, identity checks and 4738 context require downstream processing. Map `EventRecordID` to `EventRecordId` or `winlog.record_id` and translate the hexadecimal failure keyword to `event.outcome = failure` in Elastic. Verify these mappings with representative local data.
