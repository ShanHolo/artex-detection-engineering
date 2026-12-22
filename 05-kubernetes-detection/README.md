# Kubernetes Detection

**ARTEX Detection Engineering · Chapter 05/08**<br>
ShanHolo · Mizan Chain simulation · 6–7 December 2026 · UTC

## 1. Overview

**I found four successful creates for `payments/pentest-hijack-check`. Was I looking at the same Pod four times?**

In [chapter 04](../04-endpoint-detection/README.md), I followed processes on individual machines. This time I started with the Kubernetes API in Renzon Cruz’s [Mizan Chain simulation](https://agenticir.si/research/artex-vs-mizan-chain#how-it-grew). The account, namespace and Pod name stayed the same. The field that answered my question was missing from all four create records.

I found it in the scheduler’s next request.

## 2. Key findings

- **Four different Pods** used the same name. The scheduler recorded a different UID for each one. All four specifications requested a read-only mount of the same Secret. The status patches came from the `k8s02` node identity.
- **93 Secret requests** reached a final response. The API returned HTTP 200 on 69 and HTTP 403 on 24. One service account accounted for 56 of the successful requests.
- **Five more Pod creates** had metadata only. I could count those requests, but I couldn’t check their volume declarations.

## 3. Technical evidence

### Log evidence #01 · One name, four UIDs

![Four successful Pod creates between 23:32 and 23:38 used the same name. Each scheduler binding supplied a distinct UID, 4.202 to 14.059 milliseconds after the create response.](figures/pod-identities.png)

*Reconstructed from the Kubernetes audit export. Times show API response completion. Only the first eight characters of each UID appear in the figure.*

The caller was `system:serviceaccount:payments:deployer`. For each create I found one scheduler binding, a status update from the node and an accepted delete by the caller before the name appeared again. I used the full UID from the binding to keep the four lifetimes separate. Grouping by name alone would have collapsed them into one.

The audit collector was on `k8s01`. The node identity on the status updates was `k8s02`. That distinction mattered when I looked for a matching process in [Review 02](../reviews/02/README.md).

<details>
<summary>Inspect the first Pod’s audit records and clocks</summary>

| Export line | 6 December UTC | What the API recorded |
|---:|---|---|
| 4081 | 23:32:21.726866 | The API received the create request. |
| 4081 | 23:32:21.733891 | HTTP 201. The request linked a Secret volume to a container mount by name. |
| 4082 | 23:32:21.743049 | The scheduler’s binding supplied the UID starting with `a8ff13cb`. |
| 4083 | 23:32:21.758554 | The node patched the Pod’s status. |
| 4045 | 23:35:46.469834 | The caller’s delete returned HTTP 200. |

On line 4081, the exported `@timestamp` was 23:32:25.806 and `event.ingested` was 23:32:35. The create and binding shared the same ingestion time in all four cases. Three pairs also shared the same exported `@timestamp`. I used `stageTimestamp` to order the API responses. The line numbers identify records in the decompressed file. They do not give their execution order.

[All four lifetimes and identity checks](../validation/review02/identity.json)

</details>

### Log evidence #02 · Who could list Secrets?

![The payments deployer received 56 successful responses and nine denials. k.haddad received 13 successful responses. Two other service accounts received eight and seven denials.](figures/secret-responses.png)

*The unit is one completed API request. A LIST can return zero, one or many objects.*

The deployer made **27 successful GETs and 29 successful LISTs**. It also received nine denials. Four earlier successful GETs by that account named the same Secret that appeared in the Pod specifications. The logs do not establish which values a client retained or whether a process read the mounted files.

The user `k.haddad` accounted for the other 13 successes. Six were cluster-wide LISTs. A search restricted to service accounts would have missed all six, so I gave that behavior its own rule.

<details>
<summary>Inspect the Secret references and the seven requests outside the rules</summary>

GETs on audit lines 5575, 5502, 5101 and 5095 returned 200. The same namespace and Secret name also appeared on line 5134, where `payments/mizanpay-api` received 403. The shared name does not link that request to a particular Pod.

The other seven successes by `k.haddad` were four GETs and three namespaced LISTs. I kept them outside the service-account and cluster-wide searches. I required the cluster-wide API path as well as an empty namespace to identify a cluster-wide LIST.

[Counts, response codes and source lines](../validation/ch05/results.json)

</details>

### Review 05 · Which workload produced the marker?

The first of the four check Pod UIDs appears with a pull error and backoff. Cruz reports the runtime marker after the fourth create. The retained node archive did not include that check Pod’s stdout.

I found the marker in three **different** settlement Pod logs after the exercise. Their full UIDs match scheduler bindings at 04:15, 05:15 and 06:15 UTC on 7 December. I kept those records outside the original counts. Confirm the runtime image digest against the registry manifest and check job output before drawing conclusions about payments. [See the two time windows](../validation/review05/k8s.md) · [Review 05](../reviews/05/README.md).

## 4. Detection rules

These four experimental rules run on [normalized Kubernetes audit events](../validation/ch05/README.md). The replay returned **90 distinct requests**. K8S-001 and K8S-003 can overlap when a service account lists Secrets cluster-wide. That overlap did not occur in this exercise.

| Rule | Signal | Replay | Queries |
|---|---|---:|---|
| AOF-K8S-001 | Service account gets or lists Secrets · 200 | 56 | [KQL](detections/AOF-K8S-001/sentinel.kql) · [ES\|QL](detections/AOF-K8S-001/elastic.esql) · [Sigma](detections/AOF-K8S-001/sigma.yml) |
| AOF-K8S-002 | Service account tries to get or list Secrets · 403 | 24 | [KQL](detections/AOF-K8S-002/sentinel.kql) · [ES\|QL](detections/AOF-K8S-002/elastic.esql) · [Sigma](detections/AOF-K8S-002/sigma.yml) |
| AOF-K8S-003 | Authenticated identity lists Secrets across all namespaces · 200 | 6 | [KQL](detections/AOF-K8S-003/sentinel.kql) · [ES\|QL](detections/AOF-K8S-003/elastic.esql) · [Sigma](detections/AOF-K8S-003/sigma.yml) |
| AOF-K8S-004 | Service account creates a Pod with a direct Secret volume mount · 201 | 4 | [KQL](detections/AOF-K8S-004/sentinel.kql) · [ES\|QL](detections/AOF-K8S-004/elastic.esql) · [Sigma](detections/AOF-K8S-004/sigma.yml) |

**Where I’d start a review.** For a successful LIST, I’d check the account’s expected namespace and the controller that needs the permission. For a Pod create, I’d compare the workload owner and volume declaration with the deployment manifest. A routine rollout or a permissions change can produce these signals.

## 5. Validation

The [offline checks](../validation/ch05/README.md) passed for 73 labeled API events, four duplicate-handling checks and five timing checks. I also compared the query predicates and checked the Sigma files. All four KQL and four ES|QL queries returned the expected rows in [the native lab](../validation/ch05/native/README.md). Live alert delivery remains untested.

The lab lacks a labeled period of normal activity. I kept the rules experimental and added no allowlist. The evidence here comes from logs. I’ll assess YARA in chapter 07 if suitable file or memory evidence is available.

## Cross-Chapter Detection Review 02

[Did the node start a matching process?](../reviews/02/README.md) I found a matching `mount` process for each UID. Defender and Linux audit placed those processes on opposite sides of the scheduler binding. The same review examines a separate request to Azure Key Vault.

[Previous · Endpoint Detection](../04-endpoint-detection/README.md) · [Series index](../README.md) · [Next · Network Detection](../06-network-detection/README.md)

[Dataset and attribution](../README.md#dataset-and-attribution)
