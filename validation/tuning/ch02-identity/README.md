# Chapter 02 · Entra identity signals

Run from this directory with Python 3.11 or later. No third-party packages are needed.

```sh
python3 -B tests.py
python3 -B tests.py --dataset "/path/to/extracted/dataset" > replay.json
diff -u results.json replay.json
```

The first command checks 19 synthetic events in each of two source formats and 16 pairing cases. The tests cover raw and JSON-quoted role template IDs. The second verifies both compressed files against their supplied SHA-256 manifests, then replays the Python reference logic. It prints aggregate counts only. This exercise does not execute the SIEM queries or measure a live alerting system.

## Results

The interval from 2026-12-06 18:46:01 UTC inclusive to 2026-12-07 00:05:04 UTC exclusive contains 272 audit records in each export. Both exports agree on the selected events and their multiplicities. Count them once.

| Signal | Baseline | Tuned reference model |
| --- | --- | --- |
| 004 | 2 successful outside-PIM notices | 2 notices retained, 2 provisional grants, 2 unique pairs |
| 005 | 3 changes | Same 3 changes, 1 create and 2 updates across 2 directory application objects |

In Elastic the two grant records arrived **354 s and 372 s** before their respective notices. Those differences measure potential earlier visibility. Scheduling, indexing, processing and delivery can change actual alert times.

Before the exercise, each export has 1 notice and 4 application changes. After it, Elastic has 2 additional application changes and Azure has none. Their capture periods differ. These samples lack benign labels. Approved assignments and scheduled credential rotation can still match. Verify change records before considering exceptions.

## 004 · Reconciliation

Keep every successful permanent outside-PIM notice regardless of role. A successful direct assignment is provisional only when a User target carries the Global Administrator template in its own `Role.TemplateId` property. It does not establish that the grant bypassed PIM.

KQL checks that property directly. ES|QL labels successful direct assignments `needs_template_check`. Pass the original structured audit document to `enrich(doc, elastic=True)` before counting those candidates. Flat arrays cannot guarantee that the property belongs to the user. For Sigma, derive `UserRoleTemplateId` from the same structured check. The notice rule needs no enrichment.

For both sources, run `pair()` on the enriched records. Match tenant, user object ID and role template with the notice 0–120 seconds after the grant in event time. The notice carries `TemplateId` on its Role target. Both observed pairs have different correlation IDs. Only mutually unique matches with unique audit IDs qualify. Preserve ambiguous, unpaired and incomplete candidates separately.

The replay handles complete batches. In production, persist state across overlapping searches and account for late arrivals before finalizing links. Use tenant and grant audit ID as the update key and attach each notice ID at most once. Retain both source records. The standalone queries do not manage that state. Partition Elastic searches before reaching the 10,000-row cap.

## 005 · Application context

All three exercise operations needed trimming, which the baseline already handled. Normalize outer whitespace and case into `NormalizedOperationName` for Sigma. Keep the action and outcome even if identity is ambiguous. Use the single Application target's `id` as `ApplicationObjectId`. It identifies the directory object, distinct from a client ID. Verify object attribution against structured targets when Elastic fields are flattened. The reference model leaves ambiguous or invalid IDs blank. No credential values are projected.
