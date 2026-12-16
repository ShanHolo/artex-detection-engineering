# Review NN · After chapter NN

**Status** · Planned / In review / Draft ready / Published / Deferred

- **Question** — What might the latest chapter change?
- **Baseline** — Commit, rules, telemetry coverage, time range and source hashes.
- **Evidence** — One trace with event time, ingestion time where available, join keys and missing identifiers.

| Rule | Unit | Previous | Proposed | Shared | Added | Lost | Decision |
|---|---|---:|---:|---:|---:|---:|---|
| ID | Distinct unit | | | | | | Keep / enrich / add / defer |

Record “not comparable” when the units differ. Explain dropped matches, ambiguous links and deduplication.

## Validation

- [ ] Reproduce the baseline and check regressions.
- [ ] Test allowed and suspicious activity, missing fields, clock ties, window boundaries and repeated or late records.
- [ ] Validate KQL, ES|QL and Sigma source files. Record backend limitations and mapping requirements.
- [ ] Separate offline replay, native results, delivery timing and evidence from a labeled benign period.
- [ ] Document false positives and follow-up evidence. Record any untested item explicitly.

## Decision and release

Include a short English draft, the graphic if useful, author review, change history, final link after approval and open questions for the next chapter.
