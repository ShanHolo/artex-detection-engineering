# Chapter 05 · Kubernetes validation

[Read chapter 05](../../05-kubernetes-detection/README.md) · [Review 02 validation](../review02/README.md) · [Replay results](results.json) · [Synthetic labels](tests.json)

**18 December 2026.** The offline replay and local checks passed. The [eight native queries](native/README.md) for this chapter passed. Scheduled alert delivery and a representative benign baseline remain open.

## Scope and counting

I checked the compressed Kubernetes audit export against its manifest and SHA-256, then read all 16,723 records in `ELK Logs/ELASTIC-LIVE-20261207/events/logs-k8s.audit-mizan.ndjson.gz`. The [result file](results.json) records the hash, source lines starting at one, per-rule counts and timing estimates. Each request counts once per rule within a trusted cluster. One request may match multiple rules.

| Time by stageTimestamp, UTC | Rows | Distinct audit IDs | K8S-001 | K8S-002 | K8S-003 | K8S-004 |
|---|---:|---:|---:|---:|---:|---:|
| Before 6 Dec 18:42:00 | 10,933 | 9,924 | 1 | 0 | 2 | 0 |
| From 18:42:00 to 18:46:01 | 21 | 21 | 0 | 0 | 0 | 0 |
| 6 Dec 18:46:01 to 7 Dec 00:05:04 | 1,940 | 1,778 | 56 | 24 | 6 | 4 |
| From 7 Dec 00:05:04 | 3,829 | 3,454 | 0 | 0 | 0 | 0 |

All intervals include the start and exclude the end. Multiple audit stages can share an ID. The three earlier hits lack authorization labels. I did not classify them as false positives or create exceptions.

There were 69 successful GET or LIST responses and 24 denials. Successful GETs covered 12 distinct namespace and Secret name pairs. The four searches returned 86 of those 93 requests plus four Pod creates. Of nine Pod create events, four contained request bodies and five had metadata only. The latter five remain unevaluable for K8S-004. Falco recorded 20 events before the exercise and four after it. Its export had no events in the exercise window.

## Input contract

Use [replay.py](replay.py) as the reference adapter for this export. The queries expect `ArtexKubeAudit_CL` in Kusto or `artex-kube-audit-*` in Elastic. Sigma uses product `artex` and service `kubeaudit`. Preserve exact case and single-valued fields. Use keyword fields for strings, integer types for status and source lines, and a UTC date for the event time.

| Fields | Construction or guard |
|---|---|
| TimeGenerated or @timestamp | Map the normalized event time from the audit `stageTimestamp`. Retain the original collector and ingestion times separately. |
| ClusterKey, AuditId, SourceLine | A trusted, deployment-assigned cluster scope, the audit ID and a positive source line. The adapter assumes a single lab cluster. Avoid using a shared collector as a cluster key. |
| Actor, ActorKind | Require an authenticated username. For service accounts validate the username structure and matching namespace group. Drop anonymous and impersonated requests. |
| Stage, RequestMode | Use `ResponseComplete` and `live`. Reject dry runs. |
| Resource, Subresource, Verb | Core v1 Pods or Secrets only. Check the exact request path. Restrict to the root resource and lowercase verbs. |
| NamespaceScope, ObjectNamespace | Validate the namespace against the URL. Only a LIST at the exact cluster Secret path can be cluster-wide. |
| ResultCode | Read an integer from `responseStatus.code`. Keep 403 distinct from successful reads. |
| SecretMount | Match a direct, named Secret volume to a mount with the same alias and a path in a container or init container. Values are `declared`, `absent` or `unknown`. Only `declared` qualifies. |

Resolve repeated normalized records by cluster and audit ID. Keep the lowest line for identical copies and discard conflicting versions. Keep the complete request while comparing volume aliases. Flattening unrelated arrays can create a false match. Environment references, projected volumes, external drivers and runtime file reads are outside K8S-004.

## Timing experiment

I simulated a job running every five minutes on UTC boundaries. At each tick I selected completed responses in the preceding half-open event-time interval and used `event.ingested` as a proxy for availability. The additional 180 seconds are a synthetic stress test.

| Lookback | Extra delay | Seen at least once | Missed | Repeat reads |
|---|---:|---:|---:|---:|
| 5 min | 0 s | 86 | 4 | 0 |
| 10 min | 0 s | 90 | 0 | 86 |
| 5 min | 180 s | 28 | 62 | 0 |
| 10 min | 180 s | 90 | 0 | 27 |

The four missed requests in the first run were three K8S-001 and one K8S-002. Overlap recovered them in this replay. Deduplicate across runs by rule, cluster and audit ID. Repeat reads measure processing overhead. There are no alert dispatch or analyst receipt timestamps in this test.

## Detection context

| Rule | ATT&CK context | Legitimate example to check |
|---|---|---|
| K8S-001 | [T1552.007 · Container API](https://attack.mitre.org/techniques/T1552/007/) | Controller refreshes a Secret. |
| K8S-002 | T1552.007 · attempted access | A workload retries after an RBAC change. |
| K8S-003 | T1552.007 · enumeration | An authorized inventory service lists Secrets across namespaces. |
| K8S-004 | [T1610 · Deploy Container](https://attack.mitre.org/techniques/T1610/) | Approved deployment requests a Secret volume. |

These mappings describe observable behavior. A Pod creation alone cannot prove execution. The API response alone cannot establish misuse. See the [audit event fields](https://kubernetes.io/docs/reference/config-api/apiserver-audit.v1/) and [Kubernetes object names and UIDs](https://kubernetes.io/docs/concepts/overview/working-with-objects/names/).

## Reproduce the chapter and review

Use Python 3.11 or later with PyYAML 6 in the reference repository checkout. Run from the repository root. Set `DATASET` to the extracted AIR-DS-2026-001 v1.0.0 directory for the second command.

```sh
python3 -B validation/ch05/check.py
python3 -B validation/ch05/check.py --dataset "$DATASET"
```

[The checker](check.py) verifies the 18 rule files for the chapter and review, regenerates the labeled results and fixture plan, and runs earlier offline regression checks. With the dataset it also regenerates and compares six evidence reports. It leaves the saved results untouched.

- [API tests](tests.py) cover 73 raw examples, including 11 with at least one match, four identity and duplicate checks, and five scheduling checks.
- [Static checks](engine/README.md) cover six typed KQL queries, six ES|QL grammar checks and eleven Sigma documents across the six rules. The separate verifier requires the pinned language tools.
- [Native validation](native/README.md) used 182 synthetic input rows per engine for the chapter and review. The dry run verifies expectations and comparison logic. The separate engine runs produced the saved results.

[Dataset and attribution](../../README.md#dataset-and-attribution)
