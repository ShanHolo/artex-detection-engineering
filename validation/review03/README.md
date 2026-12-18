# Review 03 · Network and earlier chapters

[Article](../../reviews/03/README.md) · [Chapter 06 checks](../ch06/README.md) · [Results](results.json) · [Synthetic controls](test_review.json) · [Native results](../ch06/native/README.md)

## What changes when a network observation is required?

| Existing signal | New evidence | Selected | Decision |
|---|---|---:|---|
| COR-004 · nine process candidates | Seven distinct POSTs linked to frames and Zeek | One shell has an additional preceding request | Keep both requests in the analyst view. Retain the old rule. |
| COR-005 · one failed right check | COR-010 · 107 paired replication calls, three linked failures | One complete group | Retain the evidence of a failed check. Use the second connection for RPC attribution. |
| COR-006 · one CA request | COR-011 · eight paired calls, four linked outcomes | One complete group | Count the first issuance once per request. |
| K8S-001 · 56 reads | COR-012 · 47 reads inside 42 paired TLS flows | 47 complete groups | Retain all 56 original reads, including nine during a client capture gap. |

The three new correlations cover 49 complete groups out of 171 keys. The other 122 keys lack at least one required stage. The 49 groups represent three different units of analysis. They overlap the earlier findings. A missing network view reduces visibility. It does not invalidate the original event.

## Input contract

Use `ArtexEvidence_CL` or `artex-evidence-*`. For Sigma, use product `artex` and service `evidence`. The source checks below are part of each rule. Feeding arbitrary timestamp pairs into the final queries would bypass the identity and ambiguity controls.

| Field | Contract |
|---|---|
| Scope, Device | Trusted lab or cluster and canonical client identity. Preserve the adapter’s scoping and exact case. |
| LinkId | One key per paired RPC operation or one per scoped Kubernetes audit request. Keep separate audit IDs even on one TLS connection. |
| RecordId | Unique reference to a stage’s evidence. Reuse across stages in one group invalidates it. |
| Stream, Stage | Single exact strings as listed below. Reject malformed or extraneous facts before grouping. |
| EventMs | Positive epoch milliseconds. Bind the underlying records at source precision before flooring timestamps. |

| Rule | Stream | Stages in order | Maximum event span |
|---|---|---|---|
| COR-010 | `drs` | `process` → `rpc` → `failure` | < 5 s |
| COR-011 | `ca` | `process` → `rpc` → `issued` | < 5 s |
| COR-012 | `kube` | `tls` → `read` | < 300 s |

These are outer lab limits. A five-minute proximity check cannot replace the dual-endpoint containment test. The complete Kubernetes groups span only 4–51 ms. The two directory groups span 109 and 1,455 ms. The windows are uncalibrated outside the lab.

1. [Revisit IIS and Sysmon](web.md). The web check uses earlier COR-004 evidence only. It adds no fourth correlation.
2. [Bind directory evidence](directory.md). Check the qualifying process, exact directed TCP connection, RPC interface, unique request and reply, and the relevant Windows audit records. Keep only the first issuance for a verified CA request.
3. [Bind Kubernetes evidence](kube.md). Require a unique TLS pair, verified host assignments and full containment of the audit request on both sides. A process link remains unresolved.
4. [Evaluate every group](test_review.md). Collapse exact repeats and require one distinct record per stage in nondecreasing time order. Ties at millisecond precision are allowed. The span must be strictly below the stated limit. Partition by complete keys before reaching the ES|QL output limit. A late conflicting record can invalidate a previously complete group. Retain incomplete groups for coverage review.

## Technique context

The earlier AD-003 and K8S-001 mappings provide investigative context for COR-010 (T1003.006) and COR-012 (T1552.007). A failed check leaves credential acquisition unproven. An API read leaves authorization unresolved. I left COR-011 without a technique assignment because an issuance event alone cannot establish misuse.

## Tests

The [verifier](test_review.py) compared both query models and a Sigma adapter on **227 source-derived facts**. All three returned the same 49 groups. The [synthetic comparison](test_review.json) ran 69 scenarios on 187 facts and 141 malformed-input controls. The strict checks retained 17 groups. Looking only for all stages in an unordered rolling window would retain 28. That comparison illustrates the risk of dropping the extra checks. It is not a measurement from a deployed Sigma backend.

The [12 native executions](../ch06/native/README.md) used synthetic inputs. See [converter support](../ch06/engine/README.md) before choosing a backend. The historical regression checks use saved results for the earlier queries. No earlier rule changed.

## Reproduce

Run `python3 -B validation/ch06/check.py --dataset "$DATASET"` from the repository root. This calls the three source adapters, compares their reports with [web.json](web.json), [directory.json](directory.json) and [kube.json](kube.json), and tests the resulting facts in a temporary directory. Raw requests, packet contents and normalized source facts stay out of the publication.

[Dataset and attribution](../../README.md#dataset-and-attribution)
