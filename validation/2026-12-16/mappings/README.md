# Sigma mapping checks · 18 detections

Run these commands from the repository root with Python 3.11+ and PyYAML 6. Each prints a JSON report. A failed comparison stops the program. No cluster, credentials or dataset are required.

```sh
python3 -B validation/2026-12-16/mappings/sigma13.py
python3 -B validation/2026-12-16/mappings/check_endpoint.py
python3 -B validation/2026-12-16/mappings/mapped_endpoint.py
```

These adapters read the published selectors and handle only the fields and conditions used here. They add explicit routing, normalization and grouping before comparing results with the project’s synthetic test plans. They do not execute stock converter output. Together with the [five ordered correlations](../sigma/README.md), **22 of 23 detections** matched both plans with these adaptations. CLD-004 needs a separate comparison at each stage.

## Tuned detections

[sigma13.py](sigma13.py) compares the selected fields for 13 tuned detections. [boundaries.py](boundaries.py) adds 65 controls covering time limits, missing keys, case and ambiguous evidence. All 13 Kusto comparisons and 12 Elastic comparisons agreed at the same stage.

- **CLD-004.** The flattened Elastic fixture lacks the role template. Strict Sigma selection keeps one notice. The ES|QL candidate stage also keeps two grants for review. Looking up the structured targets by tenant, audit ID and correlation ID retains the notice and one provisional assignment, matching the Kusto plan. Reject ambiguous lookups.
- **AD-003.** Require a single access mask. The extra array probe shows why accepting any matching element can admit an ambiguous event.
- **COR-001 and COR-002.** Normalize identities and trace keys before grouping by fixed UTC intervals. Compare COR-002 with the [corrected ES|QL query](../../../08-cross-domain-correlation/detections/AOF-COR-002/tuned/elastic.esql). The plan expects two groups and counts WAF records separately from distinct seconds. The [native regression](../../tuning/native/README.md) tests the query itself.

## Endpoint detections

[check_endpoint.py](check_endpoint.py) uses in-memory SQLite to test 53 normalized examples per rule. On the separate native fixtures, simple field renaming recovered 3 of 16 expected XDR matches and 5 of 15 Elastic matches. With the mappings below, the adapter recovered 16 and 15 respectively, with no extras. These counts describe the fixtures only.

- Route events by operating system and event class. The synthetic inventory supplies OS identity. Windows file creation and process creation use different source fields.
- Rebuild full paths from folder and filename where needed. Match a process name exactly when the source provides only a basename. Compare Windows names without regard to case.
- Preserve case for Linux paths and accounts in END-005. For auditd, require a successful execve and use the effective user.

[mapped_endpoint.py](mapped_endpoint.py) regenerates the source and filter blocks from the five definitions and checks all ten against the authored KQL and ES|QL text. Projection, scheduling and alert delivery are outside that text comparison.
