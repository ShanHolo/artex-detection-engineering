# Cross-Chapter Detection Review 02 · Validation

[Read Review 02](../../reviews/02/README.md) · [Chapter 05 checks](../ch05/README.md) · [Replay results](results.json) · [Synthetic results](test_review.json)

**Question.** Does Kubernetes add independent evidence to the endpoint and cloud detections? I compared it with [the published baseline](https://github.com/ShanHolo/artex-detection-engineering/tree/9a05fdaaaec2a6aad43cc06a65b41b8713ed7605) of 23 rules. The window runs from 6 December 2026 at 18:46:01 UTC inclusive to 7 December at 00:05:04 UTC exclusive. Input hashes and selected source line references accompany the [Pod identities](identity.json), [host evidence](host.json), [Linux audit comparison](audit_check.json) and [cloud evidence](cloud.json).

## Decisions

| Signal | Unit | Previous | Proposed | Shared | Added | Lost | Decision |
|---|---|---:|---:|---:|---:|---:|---|
| K8S-004 with COR-008 | Distinct Pod create lines | 4 | 4 | 4 | 0 | 0 | Enrich. Each line resolves to one Pod UID. |
| COR-008 with a strict host-after-binding requirement | Pod UIDs | 4 | 0 | 0 | 0 | 4 | Reject the ordering requirement. |
| END-005 on Defender | Process keys | 7,796 | 7,796 | 7,796 | 0 | 0 | Keep the same definition and inputs. |
| END-005 on auditd | Audit keys | 9,495 | 9,495 | 9,495 | 0 | 0 | Keep the sources separate. |
| CLD-001, 002, 003 and COR-001 vs COR-009 | Different units | See below | 1 | N/A | N/A | N/A | Add a separate vault request correlation. |

The first row compares the chapter and review searches. Neither existed in the 23-rule baseline. The strict host-order row is a counterfactual. The earlier detection files remain unchanged. I checked the earlier saved regressions and replayed the relevant endpoint and cloud evidence. This review does not rerun every earlier query in a native engine.

The earlier cloud searches still found 344 successful operations, nine multi-VM groups and 28 storage operations per view. COR-001 still returned 22 groups covering 134 operations. Azure and Elastic have overlapping coverage. The 649 Run Command starts in each view included no targets on either Kubernetes node or the Linux client. See [the cloud comparison](cloud.md).

## Input contract

Both correlations require an adapter upstream of the query. Use `ArtexEvidence_CL` or `artex-evidence-*` with six single-valued, case-preserving strings and one positive integer timestamp. Use Sigma product `artex` and service `evidence`. The [reference replay](replay.py) demonstrates the mapping on the pinned dataset.

| Field | Contract |
|---|---|
| Scope | Trusted cluster scope for Pod evidence. For the vault, a digest scoped to the lab, workspace, directory and cluster. |
| Device | Canonical node name after checking device or VM identity against inventory. |
| LinkId | For a Pod, a digest over cluster, namespace and full Pod UID. For a vault request, a digest over scope, VM path and ID, sign-in ID, vault and request correlation ID. |
| Stream | `podvolume` or `nodevault`. Route the correct event family to each Sigma selection. |
| Stage | `create`, `binding`, `mount` or `signin`, `denied` as appropriate. |
| EventMs | UTC Unix milliseconds, truncating the source timestamps. Use the same time for the backend’s temporal evaluation. |
| RecordId | Stable source-specific key. Here it combines the source and one-based line in a pinned export. In production include the source partition and immutable event ID. |

Validate canonical fields first. Collapse exact duplicates. Require one distinct source record per stage and one unambiguous candidate per key. Query the complete group before filtering results by the latest stage. Reuse the tuple of rule, scope, device and link for subsequent evaluations. Re-evaluate late evidence and withdraw invalidated results if a conflicting stage arrives. A partial batch can hide a conflict.

### COR-008 · Pod identity and volume

1. [Reconstruct the lifetime](identity.py) within cluster, namespace and name. Require one create with a matching direct volume declaration, one scheduler binding supplying the UID, a successful node status patch and a delete by the same caller and caller UID. Reject overlaps, inconsistent UIDs and ambiguous lifetimes. Separate a node cleanup from a caller delete. This lab adapter uses ordinary containers. K8S-004 also accepts init containers.
2. [Verify the node](host.py) against Defender inventory observations on both sides of the status patch, each within 75 minutes. Require a single device assignment. Extract the full Pod UID and volume alias from the anchored final path of a `k3s`-initiated mount process. Reject projected volumes, path ambiguity and conflicting process records.
3. Require the create before the binding and the total span of three distinct records below 2,000 ms. The host can appear on either side. The four millisecond spans were 376, 385, 391 and 403. The later status and delete establish identity outside that window. The projected timestamp is the latest of the three query stages, not the time when the whole history became available.
4. [Cross-check with auditd](audit_check.py) by unique host name, executable and PID within one second in either direction. All 18 candidate starts paired one-to-one. The independent auditd comparison contributes no extra group. The launch result does not establish a successful mount or a file read.

### COR-009 · Node identity and vault refusal

[The cloud adapter](cloud.py) checks the token identifier, tenant, workspace, application, principal, intended audience, VM claim and inventory. It resolves a unique successful managed identity sign-in and a forbidden SecretList. Require sign-in creation before denial and a span strictly below 300,000 ms. The adapter checks source microseconds first, then the query checks truncated milliseconds. Equal millisecond timestamps fail the ordered condition.

The observed gap is 174,968 microseconds, or 175 ms between the two truncated values. Using the sign-in’s `TimeGenerated` instead of `CreatedDateTime` yields zero matches. The [source walkthrough](cloud.md) explains the independent Graph evidence and user attribution limits. Neither correlation assigns an additional ATT&CK technique to the process or managed identity solely because the records coincide.

## Checks and boundaries

| Check | Result |
|---|---|
| Source identity | 38 Pod lifetime controls passed. |
| Node and process | 18 join and inventory controls, 19 path controls and four inventory boundary controls passed. |
| Cloud | 67 identity, response and ordering checks passed. |
| COR-008 models | 83 scenarios, 20 with groups, 63 without, zero discrepancies. |
| COR-009 models | 75 scenarios, 16 with groups, 59 without, zero discrepancies. |
| Mixed replay | 14 input rows supplied to each model. Twelve describe four Pods and two describe one vault request. Reverse order and triple redelivery preserved the outputs. Removing the final stage left zero groups. |
| Late evidence | For each rule the four successive evaluations yielded 0, 1, 0 and 0 new keys. Replaying a complete group created no second key. |

The [test harness](test_review.py) checks the exact query shapes with local SQLite models and compares a strict YAML-driven mapping against hand labels. It covers authorization examples that match, split identities, missing fields, ties, conflicting stages, duplicates, cross-boundary matches and exclusive window ends. Neither model emulates a running SIEM. Approved activity is one reason to confirm the workload owner and change window before escalating.

**Sigma portability.** COR-008 uses a temporal group. The tested stock Elastic conversion cannot enforce every identity, uniqueness, ordering and rolling-window constraint. The tested Kusto converter did not emit a query. COR-009 uses ordered correlation, which neither tested backend converted. Use the hand-written queries with the documented adapters. See [static verification](../ch05/engine/README.md) and [native results on both engines](../ch05/native/README.md).

[Run the chapter and review checks](../ch05/README.md#reproduce-the-chapter-and-review) · [Dataset and attribution](../../README.md#dataset-and-attribution)
