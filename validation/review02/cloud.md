# Review 02 · Cloud evidence for COR-009

Run from the repository root with Python 3.11 or later. Set DATASET to the extracted AIR-DS-2026-001 v1.0.0 directory. The programs use the published local models and make no service calls.

```bash
python3 -B validation/review02/test_cloud.py | diff -u validation/review02/test_cloud.json -
python3 -B validation/review02/cloud.py --repo . --dataset "$DATASET" | diff -u validation/review02/cloud.json -
```

The exercise covers 6 December 2026 at 18:46:01 UTC through 7 December at 00:05:04 UTC, end excluded. Line numbers start at one in each decompressed export. The replay verifies 13 compressed files against the dataset manifests. The 67 synthetic checks cover the source join, including conflicting status fields, repeated reads, ambiguous links, time bounds and an authorized control. They do not measure native query performance or false positives.

## How I resolved the identity

1. Select successful managed identity sign-ins to Azure Key Vault. Use `CreatedDateTime` for the sign-in. Check the original log workspace, directory tenant from the issuer, application, principal, intended audience and exact case-sensitive token identifier against the vault record. Require one sign-in per resolved key. Collapse exact repeats and discard conflicting versions of the same scoped record.
2. Require a `SecretList` operation with HTTP 403, `Forbidden` and an explicit false RBAC authorization flag. In this export all three HTTP 403 responses also say `ResultType=Success`. Using that field to decide whether listing succeeded would misclassify all three. One other request returned HTTP 200.
3. Require a known node and exact Azure VM resource path in the vault identity claim. Check the node name, VM UUID and private address with heartbeat samples before and after the pair, each less than two minutes from its endpoint. Check a successful request by that node identity within two minutes of the vault event against the address and audit collector. These restrictions depend on the lab inventory and sampling period. A deployment needs a time-valid cluster inventory.
4. Require the sign-in to precede the refusal by less than five minutes. Preserve event times at microsecond precision, truncating finer source digits. Within this lab, one scoped vault correlation ID identifies a request. Validate that assumption before adapting it. Export opaque scope and request keys to the correlation stage, without raw identifiers.

| Source | Line | Observation |
|---|---:|---|
| AADManagedIdentitySignInLogs | 804 | Key Vault sign-in created at 23:01:36.820958 UTC. Its TimeGenerated is 23:03:53.964049. |
| AzureDiagnostics | 156452 | SecretList at 23:01:36.995926, 174,968 microseconds after the sign-in. HTTP 403. |
| Heartbeat | 16719, 16734 | Matching VM and private address bracket the pair. |
| Kubernetes audit | 4262 | Successful request by the corresponding node identity. Inventory evidence only. |
| AADManagedIdentitySignInLogs | 805 | Separate Microsoft Graph sign-in. |
| MicrosoftGraphActivityLogs | 19690, 19691 | Two GET requests returned HTTP 403. The Graph sign-in activity ID matches the Graph token identifier, with the same tenant, application and principal. |

These observations establish a node managed identity and a denied listing. They do not establish which process, pod or person used that identity. The Graph records provide context only. A successful sign-in alone cannot establish access to a secret.

## What stayed separate

Azure and Elastic each record 649 Run Command starts during the exercise. Neither export has a Run Command target on the two Kubernetes nodes or the Linux client in that period. The tuned CLD-001, CLD-002 and CLD-003 models return 344 successes, nine multi-VM groups and 28 storage operations respectively per view. COR-001 returns 22 groups covering 134 operations. Its source contains 130 service principal sign-in rows and no matching node managed identity key. These two views overlap. The earlier definitions remain unchanged.

On the client side, 164 distinct audit IDs have a single source address bracketed by Azure Heartbeat records identifying lnx01. Five Defender network inventory records independently place that address on the same host. This establishes address context, with no automatic attribution to a process. None of the 22 k.haddad audit rows contains a user UID. The earlier user update on line 1053 of AuditLogs has the same UPN local part. The interactive and non-interactive user sign-in exports have no match by that name or the directory object ID. A similar name alone cannot bind those identities.
