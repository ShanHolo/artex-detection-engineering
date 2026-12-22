# Cross-Chapter Detection Review 02

**After chapter 05 · ShanHolo · Mizan Chain simulation · 6–7 December 2026 UTC**

[Chapter 05 · Kubernetes](../../05-kubernetes-detection/README.md) · [Chapter 04 · Endpoint](../../04-endpoint-detection/README.md) · [Chapter 02 · Azure & Microsoft Entra ID](../../02-cloud-detection-engineering/README.md) · [Validation](../../validation/review02/README.md)

**What would I have missed if I’d required the node process to start after the scheduler binding?**

All four matches in Defender. Each Pod UID from [chapter 05](../../05-kubernetes-detection/README.md) appeared in a volume path on `k8s02`. The process timestamps looked backwards, so I checked the same four PIDs in Linux audit. That changed how I wrote the correlation.

## Two experimental correlations

| Rule | Evidence | Replay | Queries |
|---|---|---:|---|
| AOF-COR-008 | Pod create and binding linked to a Secret volume process on the node | 4 Pod UIDs | [KQL](AOF-COR-008/sentinel.kql) · [ES\|QL](AOF-COR-008/elastic.esql) · [Sigma](AOF-COR-008/sigma.yml) |
| AOF-COR-009 | Node managed identity signs in to Key Vault before a forbidden SecretList | 1 denied request | [KQL](AOF-COR-009/sentinel.kql) · [ES\|QL](AOF-COR-009/elastic.esql) · [Sigma](AOF-COR-009/sigma.yml) |

These are separate findings. The Key Vault request occurred about half an hour before the first of these four creates. The records do not connect that request to any of the four Pods.

## Log evidence #01 · Two clocks on the same node

![Relative to each scheduler binding, Defender recorded four process starts between 402 and 375 milliseconds earlier. Linux audit recorded their matching executions between 228 and 257 milliseconds later.](figures/mount-clocks.png)

*Zero is the API response for each binding. I left both sources’ recorded times unchanged.*

For the first Pod, Defender recorded `k3s` starting `/usr/bin/mount` **402.083 ms before** the scheduler binding. Linux audit placed an execution of the same program with the same PID on the same host **228.951 ms after** the binding. All four pairs had the same pattern. The logs do not establish why the clocks disagree.

I used the Pod’s full UID, the volume alias and the node identity to find a unique Defender process. Then I required the API create to precede the binding and all three records to fit within **less than two seconds**. The host process can fall on either side of the API events. The two-second window is a lab choice.

<details>
<summary>Inspect the first match and the independent Linux check</summary>

| Source | Line | 6 December UTC | Evidence |
|---|---:|---|---|
| Defender · DeviceProcessEvents | 70039 | 23:32:21.340966 | Process creation. The final path includes the Pod UID and Secret volume alias. |
| Kubernetes audit | 4081 | 23:32:21.733891 | Pod create, HTTP 201. |
| Kubernetes audit | 4082 | 23:32:21.743049 | Scheduler binding with the Pod UID. |
| Linux audit · auditd | 610886 | 23:32:21.972000 | Successful execution of the mount program on the same host and PID. |

I checked all 18 candidate mount processes against auditd. Each had a unique counterpart within one second. Nine paths referred to projected volumes and nine to direct Secret volumes. Four of the latter matched the Pod identities under review. The auditd record is an independent check outside the three-stage rule.

[All four timing comparisons](../../validation/review02/results.json) · [Process pairing](../../validation/review02/audit_check.json)

</details>

**What I can say.** The node started a process for each volume. A successful `execve` tells me that the program started. To confirm the mount succeeded or a workload read a Secret, I’d need the operation result or file-access evidence. The Pod identity check also uses later status and delete records, so this is a retrospective hunt.

## Log evidence #02 · A successful sign-in and a denied request

![The k8s02 managed identity signed in to Key Vault at 23:01:36.820958. The vault recorded a forbidden SecretList 174.968 milliseconds later, even though ResultType said Success.](figures/vault-evidence.png)

*Selected fields from Entra ID and Key Vault. Timestamps are truncated to microseconds. The raw token identifier is omitted.*

The vault logged four `SecretList` requests. Three returned HTTP 403, yet all three carried `ResultType=Success`. I checked the response code, `ResultSignature=Forbidden` and the explicit RBAC denial. Only **one** of those requests also matched a sign-in for a verified cluster node.

I linked the scoped token identifier, tenant, application and principal to the managed identity of `k8s02`. The VM resource claim, heartbeat samples and a node audit record supported that assignment. I can identify the node identity. I can’t identify the calling Pod, process or person.

<details>
<summary>See why the choice of sign-in timestamp changed the result</summary>

Entra line 804 recorded `CreatedDateTime` at 23:01:36.820958 and `TimeGenerated` at 23:03:53.964049. The vault recorded the denial at 23:01:36.995926 on line 156452. Using Entra’s `TimeGenerated` would place the sign-in after the denial and lose this match. The rule uses sign-in creation time and requires a positive gap of less than five minutes.

[Cloud evidence, identity checks and source lines](../../validation/review02/cloud.md)

</details>

## Follow-up · Review 05

The node’s authorization failure still stands. I matched a separate token for the web VM to four HTTP 200 responses at the same vault. AzureDiagnostics labels both the accepted and denied requests as `Success` in one field. [The HTTP status and signature](../../validation/review05/context.md) distinguish the outcomes. I also checked [later Pod logs](../../validation/review05/k8s.md) after reading [Cruz’s second report](https://www.agenticir.si/research/artex-vs-mizan-chain-part-2).

## What changed in earlier chapters?

| Earlier signal | What I checked | Decision |
|---|---|---|
| K8S-004 · 4 creates | COR-008 linked all 4 to a node process. 4 shared creates, 0 added, 0 lost. | Keep the API rule. Add host evidence separately. |
| END-005 · Linux shells | The earlier 7,796 Defender and 9,495 auditd records were on `lnx01`. None were on the cluster nodes. | Keep the shell hunt. A mount has a different parent and purpose. |
| CLD-001 to 003 and COR-001 · Azure | No Run Command start targeted either node or `lnx01`. A Key Vault denial has a different unit from a Run Command operation. | Keep the earlier rules. Add COR-009 as a separate review. |
| Directory identity | The audit username `k.haddad` lacks a user UID. A matching name alone cannot establish the same directory principal. | Defer user attribution. |

The client address on **164 Kubernetes requests** belonged to `lnx01` in the surrounding inventory samples. Defender recorded four connection attempts to the API endpoint. Neither the address nor a user-agent string uniquely identifies which process sent an individual request. [Review 03](../03/README.md) checks those requests against the network captures and explains why process attribution remains open.

## Validation and limits

[The offline replay](../../validation/review02/README.md) reproduced four Pod groups and one vault request. The local models agreed with the labels in **158 synthetic scenarios**. Approved deployment and permission-check examples also matched. I left the 23 earlier rules unchanged.

Both rules need [normalized evidence](../../validation/review02/README.md#input-contract). The Sigma versions need additional processing for identity, uniqueness and timing. In the [native lab](../../validation/ch05/native/README.md), both engines returned six expected Pod groups and four expected vault groups on synthetic inputs. Live alert delivery remains untested.

[Previous · Review 01](../01/README.md) · [Next · Review 03](../03/README.md) · [Review process](../README.md) · [Series index](../../README.md) · [Dataset and attribution](../../README.md#dataset-and-attribution)
