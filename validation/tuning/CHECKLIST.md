# Review checklist for the eight chapters

Use this checklist for revisions and for new chapters. Chapter 04 includes [process identity and PID reuse controls](../ch04/README.md). Chapters 05–07 are planned. Chapter 08 covers cross-domain correlation.

1. State the observable behavior, required fields and query scope. Keep the ATT&CK rationale separate from the conclusion. Leave weak associations unmapped.
2. Keep the original result, time bounds, source hashes and unit of measurement. Make the raw evidence traceable from a summary without redistributing sensitive values.
3. Compare KQL, ES|QL and Sigma with the same positive, negative, boundary and authorized examples. Record which steps need a pipeline. Verify any YARA proposal against appropriate files separately.
   - Verify the actual output schema, including `TimeGenerated` as a datetime in scheduled Sentinel queries. Retain the source identifiers needed to recognize overlapping reads in Elastic.
   - Test grouping keys against two independent sites, tenants or workloads with otherwise identical events. Document the required Sigma transformations and compare their outputs.

4. Test missing keys, duplicates, reordered arrivals and delayed input. Compare first visibility with complete evidence. Prove that replaying a bucket updates its result without adding another alert.
   - For ordered signals, test events on opposite sides of a fixed time boundary. Report the extra associations from a rolling comparison separately.
   - Test a delay beyond ingestion and measure extra reads. Specify the total search period and the scheduling interval separately.

5. Check benign examples and a separate representative routine period when available. Report matches, misses and the size of each labeled set. Unlabeled earlier traffic is context only.
6. Keep exceptions disabled by default. Require a specific, approved combination of owner, identity, resource, action, scope and expiration. Recheck retained positives and review every proposed exception before deployment.
7. Record static checks, replay, native-engine tests and scheduled delivery as separate outcomes. Carry forward only results tied to the exact version tested.
8. Prepare the English chapter, evidence figure and test links. Review the draft before any publication. Preserve the chapter index and existing statuses until evidence supports a change.

| Planned chapter | First test to define when work begins |
|---|---|
| 05 · Kubernetes Detection | Distinguish workload identity, namespace and cluster across rescheduling. |
| 06 · Network Detection | Check sensor overlap, direction and capture time before counting sessions. |
| 07 · Malware & Forensic Research | Establish artifact provenance and a benign comparison set before deciding whether YARA is appropriate. |
