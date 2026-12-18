# Cross-Chapter Detection Review 04

**After chapter 07 · ShanHolo · Mizan Chain simulation · 6–7 December 2026 UTC**

[Forensics](../../07-malware-forensic-research/README.md) · [Network](../../06-network-detection/README.md) · [Endpoint](../../04-endpoint-detection/README.md) · [Web](../../01-web-application-detection/README.md) · [Validation](../../validation/review04/README.md)

**Five POSTs carried bytes I could match to executables in the portal’s upload directory. How many could I follow through a new write to a process start?**

Two. The first carried `Rubeus.exe`, the second `Certify.exe`. **Certify ran first.** Its first recorded start came about seven seconds after the POST began. Rubeus took almost two minutes.

![Rubeus arrived first but Certify ran first. The chart compares HTTP request starts, file creations and first process starts on web01.](figures/transfer.png)

I started with ten POSTs that Zeek classified as possible Windows executables. Nine had complete file records. Five matched an upload by size and SHA-256. In three cases, that file already existed in a different location before the request. Requiring a new write to the requested destination left two.

<details>
<summary>Check the source lines for the two transfers</summary>

| 6 December · WEB01 | Rubeus.exe | Certify.exe |
|---|---:|---:|
| Zeek HTTP / files | 50067 / 93996 | 50074 / 94006 |
| Defender file creation | 45093 | 45094 |
| Sysmon creation / executable detected | 493752 / 493751 | 493727 / 493726 |
| First Defender / Sysmon process start | 63590 / 493471 | 63564 / 493639 |
| File size | 474,112 bytes | 995,840 bytes |

The [transfer checks](../../validation/review04/webfile.md) require the same destination, digest and size on the same host, plus a unique IIS worker write and a corroborated start. The process records have no HTTP request ID. This is a sequence of matching observations.

</details>

## Four experimental correlations

| Rule | Evidence required | Window | Complete groups | Implementations |
|---|---|---:|---:|---|
| AOF-COR-013 | HTTP transfer → worker write → first execution | < 5 min | 2 of 9 | [KQL](AOF-COR-013/sentinel.kql) · [ES\|QL](AOF-COR-013/elastic.esql) · [Sigma](AOF-COR-013/sigma.yml) |
| AOF-COR-014 | NTFS close → first start of the verified version | < 5 min | 8 of 8 | [KQL](AOF-COR-014/sentinel.kql) · [ES\|QL](AOF-COR-014/elastic.esql) · [Sigma](AOF-COR-014/sigma.yml) |
| AOF-COR-015 | Shell → Python → accepted connection | < 60 s | 1 of 1 | [KQL](AOF-COR-015/sentinel.kql) · [ES\|QL](AOF-COR-015/elastic.esql) · [Sigma](AOF-COR-015/sigma.yml) |
| AOF-COR-016 | Initial upload → changed upload → matching snapshot | < 24 h | 2 of 2 | [KQL](AOF-COR-016/sentinel.kql) · [ES\|QL](AOF-COR-016/elastic.esql) · [Sigma](AOF-COR-016/sigma.yml) |

The [source checks](../../validation/review04/README.md) produced 38 facts across 20 candidate keys. **Thirteen groups met the conditions.** Both transfers in COR-013 also appear among the eight versions in COR-014. Counting each group as an incident would count the same evidence twice.

## Which copy ran?

[Chapter 04](../../04-endpoint-detection/README.md) counted 40 process starts under the upload directory. I grouped them by verified file version and kept the first start for each. All eight groups had a matching NTFS reference, USN close, file size and SHA-256. Repeated starts still matter when reconstructing the timeline.

Three of the files also appeared under `C:\Windows\Temp`. Matching on hash alone would have added **eight starts from the wrong directory**.

Prefetch gave me a second check. I could pair all 35 retained run times with Defender. For `Certify.exe`, Prefetch held eight run times and Defender recorded 13 starts. That accounts for the five missing from Prefetch.

[See all eight paths, close times and execution counts](../../validation/review04/ntfs.md)

## Did the Python service handle the three HTTP requests?

![A shell, nohup and Python share a process chain. A loopback connection follows. The next day’s socket and memory evidence is separate.](figures/listener.png)

On `lnx01`, a shell running under `postgres` passed through `nohup` to Python. The process accepted a connection **1.010 seconds** after the shell started. The peer was on the same host.

The [Linux evidence](../../validation/review04/linux.md) links those events to the listener I found in chapter 07. The next day’s collection helps identify the process. There’s also a timing discrepancy. The file metadata puts the script’s creation about 828 ms after Defender recorded Python starting. I can verify the command line, but I can’t tell which script bytes ran.

I still can’t attribute the [three HTTP 404 responses from chapter 06](../../validation/ch06/packet-checks.md) to that process.

## Could the snapshot tell me which handler answered?

The latest accepted uploads to `x.ashx` and `g.ashx` matched the files I found on disk. For `g.ashx`, I verified [five different transfers](../../validation/review04/versions.json) and four deletion hashes. That puts one of the earlier requests between the second and third uploads.

I also revisited [the two POSTs to `s.ashx` in Review 03](../03/README.md). Both came after the same recorded write. The file history gives me no way to choose between them. I kept COR-004 unchanged.

## Before using these rules

On 93 synthetic cases, checking only for the stages within a time window returned 38 groups. Requiring distinct evidence and ordered stages kept 23. The [15 exclusions](../../validation/review04/test_review.md) included reversed events, conflicting facts and reused record IDs.

The [hand-written KQL and ES\|QL queries](../../validation/ch07/native/README.md) agreed on all 23. For Sigma, apply the [grouping checks](../../validation/ch07/engine/README.md) before relying on a match. All four correlations matched a deliberately authorized example. Historical scans also depend on when the snapshot becomes available. I haven’t measured end-to-end alert delivery.

[Chapter 07](../../07-malware-forensic-research/README.md) · [Chapter 08 · Cross-Domain Correlation](../../08-cross-domain-correlation/README.md) · [Series index](../../README.md)

Thanks to [Renzon Cruz](https://agenticir.si/research/artex-vs-mizan-chain#how-it-grew) for building Mizan Chain and sharing [AIR-DS-2026-001](../../README.md#dataset-and-attribution).
