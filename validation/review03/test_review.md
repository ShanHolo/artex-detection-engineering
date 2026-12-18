# Review 03 · Testing complete groups

[The verifier](test_review.py) compares two SQLite models of the hand-written queries with an independent Python implementation of the Sigma selectors and the review controls. It checks each query against its expected operators before running the models. The comparison covers the scoped key, final event time, every stage clock and the complete set of source record IDs. A changed operator requires another review.

## Reproduce

Use Python 3.11+, PyYAML 6 and SQLite with JSON functions. Run from a trusted checkout. The first command uses only the [shared synthetic plan](../ch06/native/plan.json). The second adds local JSON arrays from the directory and Kubernetes adapters.

```sh
python3 -B validation/review03/test_review.py
python3 -B validation/review03/test_review.py --facts "$DIRECTORY_FACTS" "$KUBE_FACTS"
```

Each fact must contain `Scope`, `Device`, `LinkId`, `Stream`, `Stage`, `RecordId` and `EventMs`. The identifiers and labels must be nonblank strings. Time is a positive integer in UTC epoch milliseconds. The loader rejects malformed facts and unknown stream or stage combinations. It collapses exact copies across files and retains conflicting facts for group checks. Pass complete candidates and partition by key above 10,000 result groups. Missing streams are marked absent. Keep these arrays local. The JSON report includes aggregate counts and hashes of the rule files.

## Why enforce order after selecting the stages?

A rolling window can contain every required stage even when their timestamps are reversed or two stages reuse the same source record. The diagnostic comparator tests stage presence in any rolling window with a strict upper bound. The review additionally requires exactly one distinct fact per stage, distinct evidence IDs and nondecreasing stage times. Equal milliseconds are allowed. The comparator illustrates what the extra checks exclude. Actual Sigma backends can have different window or boundary behavior.

| Rule | Shared cases | Presence only | With review controls | Strict span |
|---|---:|---:|---:|---|
| COR-010 | 24 | 10 | 6 | < 5 s |
| COR-011 | 24 | 10 | 6 | < 5 s |
| COR-012 | 21 | 8 | 5 | < 300 s |

The two models and strict adapter agree with all 17 expected synthetic groups across 187 input rows. The 11 additional presence-only groups include reused records, conflicting stages and reversed clocks. Each rule also rejects 47 malformed-input controls and matches one synthetic authorized activity. That authorized match illustrates a tuning decision. It cannot establish a false-positive rate.

In each rule, a candidate spanning a fixed UTC boundary is lost when the two bins are evaluated separately. A full-context revisit with the held-back stage produces one new key. Reordering or repeating that evidence produces zero additional keys. This is an in-memory replay. It does not measure ingestion latency or alert delivery.

## Dataset replay

| Rule | Distinct facts | Candidate keys | Complete groups | Keys excluded |
|---|---:|---:|---:|---:|
| COR-010 | 111 | 107 | 1 | 106 |
| COR-011 | 13 | 8 | 1 | 7 |
| COR-012 | 103 | 56 | 47 | 9 |

The two models and strict adapter agreed on 49 complete groups. Reversing and duplicating the 227 facts preserved each result. The presence-only comparator also returned 49 groups on this dataset.

The replay compares complete normalized candidates after adapter processing. It cannot independently establish that each original source record was linked correctly or that a matched activity was unauthorized. These checks do not execute Kusto, Elasticsearch or a Sigma backend.
