# Cross-Chapter Detection Review 05

## What the Logs Showed and What ARTEX Confirmed

**ShanHolo · Mizan Chain simulation · 6–7 December 2026 UTC**

I revisited this investigation after Renzon Cruz published [Part 2 of ARTEX vs Mizan Chain](https://www.agenticir.si/research/artex-vs-mizan-chain-part-2) and released [version 1.1.0 of AIR-DS-2026-001](https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain). Thank you, Renzon, for sharing ARTEX’s side of the exercise. The new release includes agent transcripts, tool executions and HTTP records. I wanted to see how closely my original findings matched what the agents actually did.

**Which of the four certificates did ARTEX actually use?**

In [Review 03](../03/README.md), I followed request 9 from a process on `web01` to issuance on `ca01`. Cruz traced a successful Kerberos authentication to **request 12**. Could I find the same certificate using only the logs I already had?

Yes. The same certificate also appeared in a failed ticket request **27.020 seconds before the successful one**.

![Four certificate requests and two attempts for request 12. The first matching 4768 failed. The second succeeded 33.165 seconds after issuance.](figures/certificate.svg)

I used Cruz’s published findings to choose what to investigate. I then replayed the defender-side files from v1.0.0. This distinction matters to anyone adapting these rules. None of the three requires ARTEX’s transcripts or its HTTP recorder.

[Replay and tests](../../validation/review05/README.md) · [Earlier review](../04/README.md) · [All reviews](../README.md)

## Three experimental correlations

| Rule | Question | Offline result | Queries |
|---|---|---|---|
| AOF-COR-017 | Did a VM operation overlap successful replication rights access on the controller? | 2 operations | [KQL](AOF-COR-017/sentinel.kql) · [ES\|QL](AOF-COR-017/elastic.esql) · [Sigma](AOF-COR-017/sigma.yml) |
| AOF-COR-018 | Which issued certificate matched a successful ticket request? | 1 of 4 requests | [KQL](AOF-COR-018/sentinel.kql) · [ES\|QL](AOF-COR-018/elastic.esql) · [Sigma](AOF-COR-018/sigma.yml) |
| AOF-COR-019 | Which new application secret appeared in a successful sign-in? | 1 of 2 additions | [KQL](AOF-COR-019/sentinel.kql) · [ES\|QL](AOF-COR-019/elastic.esql) · [Sigma](AOF-COR-019/sigma.yml) |

These are different units of evidence. A ticket, a VM operation and an application credential can all belong to one investigation. The queries consume [normalized evidence](../../validation/review05/README.md#input-contract). I ran the three queries in both [Kusto and Elasticsearch](../../validation/review05/native/README.md). Each returned the eight expected groups per rule from the same 208 synthetic rows.

**If you use Sigma**, start with the [conversion notes](../../validation/review05/engine/sigma.md). The Kusto converter can translate the individual stages. The standard ES|QL conversion can group stages in the wrong order or split a valid sequence across two time buckets. The project adapter reproduces all six tested queries.

## 01 · The controller’s own account

[AD-003](../../03-active-directory-detection/README.md) found three failed replication checks. [COR-010](../03/README.md) connected one of them to an upload-path process and a network call. I kept both rules.

Cruz’s reconstruction changed the order I had to consider. Azure had already recorded a successful Run Command on `dc01` **49 seconds before** the first refusal. Two workers were active on different paths. Later, the successful replication checks ran under `dc01$` on the controller itself.

| Azure start | SYSTEM shell | First successful Get-Changes-All | 4662 records |
|---|---|---|---:|
| 20:55:33.023 | 20:55:43.804 | 20:55:45.017 | 8 |
| 20:56:03.016 | 20:56:26.961 | 20:56:29.595 | 8 |

I grouped by VM operation. Counting logon IDs would have given me four groups. Counting audit records would have given me sixteen. Each operation had one qualifying guest shell and two Get-Changes-All records.

**What I would check next.** Verify who initiated each operation and whether the guest activity was authorized. The 4662 records lack the process ID needed to prove causality. Cruz’s independent evidence establishes the DCSync outcome. Routine replication can also overlap an administrative command.

[Inspect the operation boundaries and record IDs](../../validation/review05/ad.md)

## 02 · Issuance, failure and a ticket

I resolved the issuer and compared certificate serial numbers across events 4887 and 4768. Two issuance records represented the same certificate for each of the four requests. For request 12, the first matching 4768 had status `0xe`. The next one had status `0x0` and pre-authentication type 16.

**What I would check next.** Compare the requester, the identity represented by the certificate and the account that obtained the ticket. Review the other issued certificates as well. A missing logon in this window leaves their later use open.

[Inspect the CA mapping, the four requests and both 4768 records](../../validation/review05/ad.json)

## 03 · Which secret should I contain?

**Both additions need review.** [CLD-005](../../02-cloud-detection-engineering/README.md) found three changes across two application objects. Two of those changes added passwords to SIM-Vendor.

| Added in Entra | First matching sign-in | Further use in the window |
|---|---|---|
| 23:22:02.108 | None observed | None observed |
| 23:24:43.333 | 23:25:13.934 | 23:35:32.884 |

I compared the added key identifier with the credential identifier on successful service principal sign-ins. The first use followed the second addition by **30.601 seconds**. Its log timestamp followed the sign-in by another **142.493 seconds**. This changes which events fall into a short search window. Neither timestamp tells me when an alert arrived.

The user who added both secrets had two denied requests. Across all users, the same application had five. The scope explains the difference. Neither addition had a full hour of observation before my cutoff.

[Reproduce the application and credential mapping](../../validation/review05/cloud.md)

## What changed in the earlier chapters?

| Area | What I could reproduce | What still needs another source |
|---|---|---|
| [Portal backup](../../01-web-application-detection/README.md) | Two successful downloads appear in IIS and the gateway. | Cruz’s saved copy confirms 400 customer rows. A second route through Blob returned identical content. Count the rows once. |
| [Hybrid identity](../../validation/review05/context.md) | The reset succeeded locally. Cloud Sync entered quarantine before and after the reset. | Cruz identifies the earlier password in use. The sign-in records leave the exact sync time open. |
| [Key Vault](../02/README.md) | One list and three reads returned HTTP 200 for `web01`. The node’s list returned 403. | Check token and principal identifiers before connecting these requests to later deployment activity. |
| [Web transfers](../../validation/review05/web.md) | IIS recorded 96.6 MB inbound. The corresponding workstation search found 27.2 MB in gateway responses. | A file manifest or client copy is needed to establish unique contents and receipt. |
| [Kubernetes](../../validation/review05/k8s.md) | Four test Pod UIDs and an early pull failure. Three other workloads logged the marker after the exercise. | Cruz supplies the in-run check Pod marker. The later records alone cannot identify the image digest or show that a payment ran. |

## What I would hand to the SOC

| Object | Check before closure | Evidence to retain |
|---|---|---|
| Two VM operations on dc01 | Identify the caller and review privileges on the controller. Check legitimate replication activity. | Operation lifecycle, guest process and audit record IDs |
| Certificate issued under request 12 | Review the requester, ticket identity, certificate status and any further use. | CA identity, certificate reference, ticket outcome and remediation record |
| Two SIM-Vendor credentials | Ask the owner to account for both additions. Verify removal or rotation of any unauthorized credential and check subsequent use. | Key identifiers, change records and sign-in outcomes |

I would keep each change open until I had evidence of remediation. A worker’s completion status cannot tell me what remains in the environment. The timing of an action alone cannot establish whether a person or an agent performed it.

[Review 05 validation](../../validation/review05/README.md) · [Series index](../../README.md) · [Dataset and attribution](../../README.md#dataset-and-attribution)
