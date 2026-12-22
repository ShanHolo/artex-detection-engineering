# Cross-Chapter Detection Reviews

[Series index](../README.md) · [Review 01](01/README.md) · [Review 02](02/README.md) · [Review 03](03/README.md) · [Review 04](04/README.md) · [Review 05](05/README.md) · [New review template](TEMPLATE.md) · [Change history](../CHANGELOG.md)

I revisit earlier detections when a new chapter or dataset release offers another way to check the evidence. A review can keep a rule as it stands, improve its context, propose a separate correlation or leave a question open. The first four reviews followed chapters 04–07. Renzon Cruz’s second release prompted Review 05. [Chapter 08](../08-cross-domain-correlation/README.md) brings the evidence together.

| Review | Trigger | Evidence to revisit | Status |
|---|---|---|---|
| 01 | Chapter 04 · Endpoint | IIS, Azure, Entra ID and AD against host activity | [🟢 Published · 5 new rules](01/README.md) |
| 02 | [Chapter 05 · Kubernetes](../05-kubernetes-detection/README.md) | Pod UIDs and host processes, node identity and Key Vault requests | [🟢 Published · 2 new rules](02/README.md) |
| 03 | [Chapter 06 · Network](../06-network-detection/README.md) | IIS and Sysmon timing, directory RPC calls, certificate issuance and Kubernetes Secret reads | [🟢 Published · 3 new rules](03/README.md) |
| 04 | [Chapter 07 · Malware and forensics](../07-malware-forensic-research/README.md) | HTTP transfers, NTFS and execution, Linux socket ownership and handler revisions | [🟢 Published · 4 new rules](04/README.md) |
| 05 | [Part 2 and dataset v1.1.0](05/README.md) | Domain replication, certificate authentication and application credentials | [🟢 Published · 3 experimental correlations](../validation/review05/README.md) |

## How I review a chapter

| Step | What I record | Review point |
|---|---|---|
| Scope | Previous revision, rule IDs, exercise boundaries, source coverage and clock precision | Is there a specific gap or a question worth revisiting? |
| Evidence | Verify source hashes. Separate stable identifiers from timing inferences. Check collisions, ties and gaps | Which links can I defend? |
| Decision | Compare the same unit across old and proposed outputs. Record shared, added and lost matches | Keep, enrich, add or defer |
| Tests | Run the [validation checklist](../validation/tuning/CHECKLIST.md), late and repeated arrivals, authorized cases and old regressions | List exactly which engines and controls ran |
| Draft | Use the [template](TEMPLATE.md), include an evidence example, practical limits and a change summary | Present the draft and results to the project owner |
| Release | After approval, update the affected chapter, series totals and change history. Verify the published revision | Record the link and remaining work |

Use one status per open item. **Planned** means waiting for the chapter. **In review** means evidence or tests are still being checked. **Draft ready** means the material is ready for its owner. **Published** identifies an approved revision. **Deferred** keeps the evidence gap explicit. Rule maturity is tracked separately from publication.
