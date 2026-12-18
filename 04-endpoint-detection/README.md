# Endpoint Detection

**ARTEX Detection Engineering · Chapter 04/08**<br>
ShanHolo · Mizan Chain simulation · 6–7 December 2026 · UTC

## 1. Overview

**Azure reported a failed Run Command operation. What had already run on the VM?**

I took that question back to `web01` in Renzon Cruz’s [Mizan Chain simulation](https://agenticir.si/research/artex-vs-mizan-chain#how-it-grew). [Chapter 02](../02-cloud-detection-engineering/README.md) covered the Azure operation. This time I checked the process tree on the machine, then followed the file paths back to the [portal logs from chapter 01](../01-web-application-detection/README.md).

## 2. Key findings

- Sysmon recorded **346** command shells launched by the Azure Run Command extension. Each fell inside one operation on the same VM. Azure eventually reported **344 successes and two failures** for those operations.
- On `web01`, Defender and Sysmon both recorded **40 starts of executables under `uploads`**. I could pair all 40 across the two sources. The process trees led back to IIS in 37 cases and the Run Command extension in three.
- On `lnx01`, the same Linux shell search returned **7,796 Defender records and 9,495 auditd records**. I kept the counts separate and checked which events I could pair.

## 3. Technical evidence

### Log evidence #01 · A failed operation with a process tree

![On web01, Azure recorded a Run Command start at 20:36:56.176. Sysmon recorded cmd.exe, powershell.exe and mk.exe before Azure recorded failure at 22:06:59.785.](figures/operation.png)

*Sysmon linked the three processes through their parent and child identifiers. Elastic received all three records at 20:37:24 UTC.*

Defender also linked `powershell.exe` to `mk.exe`. Both sources reported the same SHA-256 for `mk.exe` and listed `mimikatz.exe` as its original file name. The name comes from executable metadata. Confirming the binary’s identity and its effects requires separate evidence.

<details>
<summary>Inspect the source fields and line numbers</summary>

On 6 December, `AzureActivity` lines 4985, 4986 and 5869 recorded the start, acceptance and failure. I matched the VM and time interval to Sysmon. The process records have no Azure correlation ID.

| Sysmon line | Image | PID | Parent PID | Defender process line |
|---:|---|---:|---:|---:|
| 492885 | `cmd.exe` | 880 | 7032 | No direct match |
| 492883 | `powershell.exe` | 8352 | 880 | 63657 |
| 492833 | `mk.exe` | 3820 | 8352 | 63658 |

In `DeviceProcessEvents`, the PowerShell `ProcessUniqueId` equals the child’s `InitiatingProcessUniqueId`. I verified the same link independently with Sysmon entity IDs. [Replayed process trees](replay-results.json) · [Both failure timelines](../validation/ch04/guest.md)

</details>

**What can we prove?** The VM started the processes. The cloud record gives the final operation status. Neither source establishes whether the script completed its intended work.

The second failure reached the Azure log after the exercise ended. [Chapter 02](../02-cloud-detection-engineering/VALIDATION.md) counted 304 failure records inside the window. Following all 649 starts to their final outcomes adds one later failure.

### Log evidence #02 · Five hashes behind one path

![Four ASP.NET paths accounted for 1,415 matching POST requests. The portal recorded five accepted uploads with five different hashes for g.ashx.](figures/paths.png)

[WEB-003](../01-web-application-detection/detections/AOF-WEB-003/) returned 1,415 POST requests with HTTP 200. All four requested paths had earlier file creation records from IIS. The upload log recorded **five different hashes for `g.ashx`**. A path alone cannot tell me which file version handled a request.

<details>
<summary>Inspect the upload and web server evidence</summary>

| Source | Lines for `g.ashx` | Observation |
|---|---|---|
| `MizanUpload_CL` | 158, 159, 161, 168, 169 | Five accepted uploads with distinct SHA-256 values |
| `DeviceFileEvents` | 44482 | One creation record with the first upload hash |
| Sysmon | 498681, 498672, 498505, 497983, 497967 | Five file creation events |
| `W3CIISLog` | 28990 | First matching POST at 19:39:24 UTC |

The first shell child of `w3wp.exe` appeared at 19:39:29.819 UTC in Sysmon line 498651 and Defender line 59596. The worker instance also wrote the files. There is no request identifier on the process event linking that shell to a particular POST.

</details>

### Log evidence #03 · What ran from the upload directory?

![Eight executable hashes account for 40 process starts. Each start has a matching record in Defender and Sysmon.](figures/executables.png)

The [eight observed SHA-256 values](observed-sha256.csv) include executable names, original names where available, and source line numbers. I used the hashes to compare observations in this simulation. The [pairing method](VALIDATION.md#matching-processes) also checks host, path, process IDs and creation time.

### Log evidence #04 · A Linux account and thousands of records

![Defender recorded 7,796 dash starts and auditd recorded 9,495. Matching host, PID and event time within one second yielded 1,596 mutually unique candidate pairs.](figures/linux.png)

For `/usr/bin/dash` under `postgres`, even a five-second tolerance yielded the same **1,596 candidate pairs**. A PID can occur in multiple records. I’d use [END-005](../validation/ch04/linux.md) to review activity against scheduled jobs before turning it into an alert.

## 4. Detection rules

The counts come from Python replay of each export. Each rule has one experimental version. The [field mappings and ATT&CK notes](VALIDATION.md) explain what each signal supports.

| Rule | Signal | Defender | Elastic | Queries |
|---|---|---:|---:|---|
| AOF-END-001 | IIS writes an ASP.NET file under uploads | 16 | 23 | [KQL](detections/AOF-END-001/sentinel.kql) · [ES\|QL](detections/AOF-END-001/elastic.esql) · [Sigma](detections/AOF-END-001/sigma.yml) |
| AOF-END-002 | IIS starts a shell or PowerShell | 22 | 190 | [KQL](detections/AOF-END-002/sentinel.kql) · [ES\|QL](detections/AOF-END-002/elastic.esql) · [Sigma](detections/AOF-END-002/sigma.yml) |
| AOF-END-003 | An executable starts under uploads | 40 | 40 | [KQL](detections/AOF-END-003/sentinel.kql) · [ES\|QL](detections/AOF-END-003/elastic.esql) · [Sigma](detections/AOF-END-003/sigma.yml) |
| AOF-END-004 | Run Command extension starts `cmd.exe` | 32 | 346 | [KQL](detections/AOF-END-004/sentinel.kql) · [ES\|QL](detections/AOF-END-004/elastic.esql) · [Sigma](detections/AOF-END-004/sigma.yml) |
| AOF-END-005 | `dash` runs as `postgres` · hunt | 7,796 | 9,495 | [KQL](detections/AOF-END-005/sentinel.kql) · [ES\|QL](detections/AOF-END-005/elastic.esql) · [Sigma](detections/AOF-END-005/sigma.yml) |

**Why only 32?** The direct parent filter found 32 Defender events. A separate check found PowerShell descendants that corroborated 338 of the 346 Sysmon launches, including all 32 direct matches. [Eight launches remain uncorroborated](../validation/ch04/guest.md). I could not establish why the exports differ.

## 5. Validation

**Checks.** All ten hand-written queries returned the expected rows and fields in the [native lab](../validation/ch04/native/README.md). All five Sigma rules passed schema and parsing checks. The stock Sigma converters could translate four rules for each target. END-005 needs case-sensitive matching. [Reproduce the 81 synthetic cases and log replay](../validation/ch04/README.md).

**Limits.** Five of ten authorized examples matched. The exercise lacks a representative labeled benign baseline. Live alert delivery remains untested. This chapter uses logs only. [Chapter 07](../07-malware-forensic-research/README.md) compares these records with the disk image and tests ten YARA signatures.

## Cross-Chapter Detection Review 01

I used these host records to revisit the web, cloud and directory evidence. [Review 01](../reviews/01/README.md) adds five experimental correlations and shows where their results overlap with earlier detections.

[Previous · Active Directory Detection](../03-active-directory-detection/README.md) · [Series index](../README.md) · [Next · Kubernetes Detection](../05-kubernetes-detection/README.md)

[Dataset and attribution](../README.md#dataset-and-attribution)
