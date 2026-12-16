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
   - Run the exact files on both disposable engines. Save engine builds, file hashes, expected and observed keys, times and multiplicity. After a fix, check that the previous output fails the new regression and the corrected output passes.
   - Exercise multi-source filters separately and in the full aggregation. Change one condition per negative case and check each intermediate count. Preserve positive cases in both event orders where order is optional.
   - Test the YAML selectors with mapped inputs. Compare generator support, adapted behavior and live query execution separately. Check multi-value fields, case, ties, conflicting stages, missing source IDs and exact time boundaries. Record any differences in evidence available to each source.
   - Use the [16 December checks](../2026-12-16/README.md) as a worked example. Keep representative benign activity and alert delivery as separate measurements.
8. Prepare the English chapter, evidence figure and test links. Review the draft before any publication. Preserve the chapter index and existing statuses until evidence supports a change.

| Planned chapter | First test to define when work begins |
|---|---|
| 05 · Kubernetes Detection | Distinguish workload identity, namespace and cluster across rescheduling. |
| 06 · Network Detection | Check sensor overlap, direction and capture time before counting sessions. |
| 07 · Malware & Forensic Research | Establish artifact provenance and a benign comparison set before deciding whether YARA is appropriate. |
