# Review 04 · Testing complete groups

[The verifier](test_review.py) checks the KQL and ES|QL operators against the reviewed query structure, then compares two SQLite models with a Python adapter that reads the Sigma selectors. Each comparison includes the scoped key, stage times, final event time and source IDs. This offline replay does not run a Sigma backend or measure alert delivery.

## What changes when we require ordered evidence?

The [synthetic plan](../ch07/native/plan.json) includes 93 cases across 259 rows. The presence check looks for every stage within a rolling window. The review also requires one distinct fact per stage, separate record IDs and nondecreasing timestamps. Ties are allowed. A span exactly at the limit is excluded.

| Rule | Stages in order | Span | Cases | Presence only | Complete groups |
|---|---|---:|---:|---:|---:|
| COR-013 | transfer → write → execute | < 300 s | 24 | 10 | 6 |
| COR-014 | close → process | < 300 s | 21 | 8 | 5 |
| COR-015 | shell → python → accept | < 60 s | 24 | 10 | 6 |
| COR-016 | initial → latest → snapshot | < 24 h | 24 | 10 | 6 |

The [results](test_review.json) show agreement on 23 groups. The other 15 candidates contain reversed timestamps, conflicting facts or a reused record ID. Each rule rejected 47 malformed inputs and matched one authorized control. These controls cannot establish a false-positive rate.

For every rule, splitting a complete group at midnight UTC loses the match. Replaying all stages together restores it. Reordering or duplicating them adds no new key.

## Reproduce

Run from a trusted checkout with Python 3.11+, PyYAML 6 and SQLite with JSON functions. The second command adds local JSON arrays from the source adapters.

```sh
python3 -B validation/review04/test_review.py --repo .
python3 -B validation/review04/test_review.py --repo . --facts "$FACTS_A" "$FACTS_B"
```

Each fact needs six nonblank strings (`Scope`, `Device`, `LinkId`, `Stream`, `Stage`, `RecordId`) and a positive integer `EventMs` in UTC epoch milliseconds. The loader counts exact repeats across files once and retains conflicts. Keep each scoped key together and partition runs above 10,000 output groups. Upstream adapters remain responsible for linking evidence. Keep raw facts local. The report contains only aggregate results and rule hashes.
