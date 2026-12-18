# Endpoint evidence and field mappings

[Chapter 04](README.md) · [Validation results](../validation/ch04/README.md) · [Dataset](../README.md#dataset-and-attribution)

## Scope and clocks

I used Renzon Cruz’s AIR-DS-2026-001 v1.0.0. The exercise window starts at 18:46:01 UTC on 6 December 2026 and ends just before 00:05:04 UTC on 7 December. Before and after counts cover the available portions of each export. A later Azure result closes one operation that began inside the exercise. Every line reference starts at 1 after decompression.

| Folder | Files |
|---|---|
| `Azure Logs/defender-xdr/hunting/` | `DeviceFileEvents.jsonl.gz`, `DeviceProcessEvents.jsonl.gz` |
| `Azure Logs/law-mizan-soc/` | `MizanUpload_CL.jsonl.gz`, `W3CIISLog.jsonl.gz`, `AzureActivity.jsonl.gz` |
| `ELK Logs/ELASTIC-LIVE-20261207/events/` | `logs-windows.sysmon_operational-mizan.ndjson.gz`, `logs-auditd.log-mizan.ndjson.gz` |

The [Defender process](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table) and [file](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table) queries require those tables in Defender XDR or Microsoft Sentinel. KQL uses `Timestamp` with `TimeGenerated` as fallback and returns the event clock as `TimeGenerated`. Use device name, original event time and `ReportId` together for source identity. Each query keeps the device ID. Missing optional process identities become empty strings. Never join on an empty value.

In Elastic, use `@timestamp` for event order, `event.ingested` for ingestion and `_index` with `_id` for document identity. For END-001, 002 and 003 the respective ranges of ingestion delay were 1.609–10.079, 1.406–11.774 and 1.380–11.532 seconds. I measured neither search availability nor alert delivery.

## Field mappings

| Signal | KQL source | Elastic source | Sigma fields |
|---|---|---|---|
| 001 | `DeviceFileEvents`, `FileCreated`, initiating image and target file | [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) 11, `process.name` and `file.path` | `Image` and `TargetFilename` |
| 002 and 004 | `DeviceProcessEvents`, `ProcessCreated`, `InitiatingProcessFileName` and `FileName` | Sysmon 1, `process.parent.name` and `process.name` | `ParentImage` and `Image` |
| 003 | Process creation with `FolderPath` and `FileName` | Sysmon 1, `process.executable` | `Image` |
| 005 | Process creation with `AccountName` and the exact binary path | auditd successful `execve`, `user.effective.name` and `process.executable` | `User` and `Image` with `cased` |

The Windows selectors are case-insensitive. Supply scalar fields. On the observed Defender rows, `FolderPath` includes the leaf name. A mapping that stores the directory alone must preserve `FileName` separately. Use the complete process or target path in Sigma. Scope file events to creation and process events to successful starts. Preserve Windows path separators and normalize case before applying a case-sensitive backend. For Linux keep exact case and verify the effective account mapping. [Conversion results](../validation/ch04/engine/README.md)

Apply an explicit event-time range in the search interface. Keep source IDs for overlapping reads. In a shared environment, also scope identities to the organization. The ES|QL files limit output to 10,000 rows. Split busy searches into smaller complete intervals, check for truncation and deduplicate only repeat reads of the same event. No allowlists or scheduling assumptions are embedded.

## Matching processes

The [Windows replay](replay.py) checks five input hashes, row counts, source keys and clock agreement on selected Defender events. It normalizes the one observed server name to `web01` and compares full paths in lower case. Process pairing requires host, complete path, child and parent PID, matching SHA-256 and creation times within five milliseconds. Every paired Defender row has one Sysmon candidate and no Sysmon row is reused. The tolerance is specific to this exercise. Python truncates sub-microsecond precision for time comparisons.

All 22 matched IIS children in Defender paired with Sysmon records. Sysmon had 168 additional matches. Both sources recorded two PowerShell launches. Within each source one worker instance connects the file creation records and shell launches. For the portal, I mapped the `MizanPay` site to `C:\inetpub\mizanpay`, compared full relative paths and checked that a file event preceded the first selected POST. Sysmon can record repeated writes at a path. I did not join individual HTTP requests to child processes.

For the 40 executable starts, I traced Sysmon parent entity IDs and PIDs on the same host in creation order. Of those, 37 had a direct parent selected by END-002. For the other three, I found a PowerShell parent and an earlier command shell started by the Run Command extension. Defender independently links these three to PowerShell with process unique IDs. The [guest comparison](../validation/ch04/guest.md) links the operation by VM and time. The [Linux replay](../validation/ch04/linux.md) uses a separate matching method.

## What the mappings support

| Rule | ATT&CK context | What still needs confirmation |
|---|---|---|
| END-001 | Possible [web shell](https://attack.mitre.org/techniques/T1505/003/) | Inspect the relevant file version and verify that the server could execute it. A write alone is insufficient. |
| END-002 | [Windows Command Shell](https://attack.mitre.org/techniques/T1059/003/) or [PowerShell](https://attack.mitre.org/techniques/T1059/001/) | Apply the technique matching the child image. Check legitimate application workflows. |
| END-003 | Unmapped | The directory and filename do not establish the purpose of an executable. Compare hashes and authorized staging records. |
| END-004 | [Windows Command Shell](https://attack.mitre.org/techniques/T1059/003/) | Check the VM operation, owner and approved change. A process start alone cannot establish completion. |
| END-005 | [Unix Shell](https://attack.mitre.org/techniques/T1059/004/) | Check service jobs and account ownership. The account name does not identify a parent process. |

The [hash inventory](observed-sha256.csv) comes from event fields. I did not retrieve, run or classify binaries. The separate [chapter 07 YARA checks](../validation/ch07/yara.md) use the disk image, synthetic controls and an unlabeled reference sample.
