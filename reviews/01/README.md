# Cross-Chapter Detection Review 01

**After chapter 04 · ShanHolo · Mizan Chain simulation · 6–7 December 2026 UTC**

[Chapter 04 · Endpoint](../../04-endpoint-detection/README.md) · [Chapter 08 · Correlation](../../08-cross-domain-correlation/README.md) · [Validation](../../validation/review/README.md) · [Review process](../README.md)

**What did a successful Azure operation tell me about the process inside the VM?**

The [original correlation](../../08-cross-domain-correlation/detections/AOF-COR-001/) compared sign-ins with Azure success records. With the endpoint logs from chapter 04, I could check when the process started on each VM. In 12 of the 134 earlier matches, the process had already started or shared the timestamp of the first sign-in in the group. That made me revisit which events I was putting in order.

## Five experimental correlations

The counts below refer to different units and may overlap. Each rule uses [normalized evidence](../../validation/review/README.md#input-contract) from the simulation. The adapters resolve identities and ambiguous candidates before the queries check the order and elapsed time.

| Rule | Evidence in event-time order | Replay | Files |
|---|---|---:|---|
| AOF-COR-003 | Azure acceptance → guest shell → failure | 2 operations | [KQL](AOF-COR-003/sentinel.kql) · [ES\|QL](AOF-COR-003/elastic.esql) · [Sigma](AOF-COR-003/sigma.yml) |
| AOF-COR-004 | IIS write under uploads → POST 200 → shell from the same worker | 9 shell starts | [KQL](AOF-COR-004/sentinel.kql) · [ES\|QL](AOF-COR-004/elastic.esql) · [Sigma](AOF-COR-004/sigma.yml) |
| AOF-COR-005 | Process under uploads → DC connection → network logon → failed replication right check | 1 failed check | [KQL](AOF-COR-005/sentinel.kql) · [ES\|QL](AOF-COR-005/elastic.esql) · [Sigma](AOF-COR-005/sigma.yml) |
| AOF-COR-006 | Process under uploads → CA connection → request received → certificate issued | 1 request | [KQL](AOF-COR-006/sentinel.kql) · [ES\|QL](AOF-COR-006/elastic.esql) · [Sigma](AOF-COR-006/sigma.yml) |
| AOF-COR-007 | Entra service principal sign-in → Run Command start → guest shell | 183 operations | [KQL](AOF-COR-007/sentinel.kql) · [ES\|QL](AOF-COR-007/elastic.esql) · [Sigma](AOF-COR-007/sigma.yml) |

## Where the rules overlap

![Of 344 successful operations, 127 matched both rules, seven matched only COR-001 and 56 matched only COR-007.](operation-overlap.png)

COR-001 puts the sign-in and the **success record** in one fixed five-minute UTC interval. COR-007 uses a rolling interval of less than five minutes and checks the **command start** and the **guest shell**. I still require a successful final result. The two definitions cover 190 distinct operations together. I would keep both and count each operation once when combining their outputs. The logs cannot establish which sign-in authorized a command.

## What the evidence supports

**Azure · COR-003 and COR-007.** On `web01`, Azure accepted a command at 20:36:56.332. Sysmon recorded a shell at 20:37:14.478. Azure reported failure at 22:06:59.785. A second failure on `dc01` arrived after the exercise. Neither met the original multi-VM threshold. The earlier CLD-002 review already surfaced both. COR-003 makes the sequence independently testable. [Operation evidence and windows](../../validation/review/cloud.md)

**IIS · COR-004.** Nine of 190 shell starts met the conditions. I set aside 64 cases with tied observations and 22 with competing paths. The selected records involve seven POSTs and three file writes. I can identify the worker process. I cannot identify a request that caused a shell to start. [How I matched the paths](../../validation/review/portal.md)

**Active Directory · COR-005 and COR-006.** All three failed checks had a network logon source. Only one also had a qualifying connection linked to an endpoint process. Of four certificate requests, one had a qualifying contact with the CA. In that case the connection preceded receipt by 167 ms. The timestamps support review. They establish neither successful replication nor the identity of the process that requested the certificate. [Directory evidence](../../validation/review/directory.md)

![On WEB01 a process started at 19:47:05.099 and connected to DC01 at .166. DC01 logged a network logon at .202 and a failed replication right check at .208.](directory-evidence.png)

*Reconstructed from Defender process and network exports and DC01 Security records. The address and timing connect the two sources. The DC records do not identify the originating process.*

## Before using these rules

All five remain experimental. Approved workflows can satisfy every condition. All ten hand-written queries [passed synthetic tests](../../validation/review/native/README.md). Live alert delivery remains untested. Both stock Sigma converters tested here lack support for these ordered correlations. The hand-written queries require the normalized input table or index.

Thanks to Renzon Cruz ([@r3nzsec](https://x.com/r3nzsec)) for [Mizan Chain](https://agenticir.si/research/artex-vs-mizan-chain#how-it-grew) and the [AIR-DS-2026-001 dataset](https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain). I grouped the logs and compared the resulting sequences. Derived summaries use [CC BY-NC 4.0](https://creativecommons.org/licenses/by-nc/4.0/).

[Next · Review 02 — Kubernetes](../02/README.md)
