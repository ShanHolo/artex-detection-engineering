# When the VM starts a process and Azure reports failure

[AOF-END-004](../../04-endpoint-detection/detections/AOF-END-004/) · [Chapter 02](../../02-cloud-detection-engineering/README.md) · [Replay](guest.py) · [Results and hashes](guest-results.json)

Two VM Run Command operations ended in failure after Sysmon recorded a new `cmd.exe` process under `RunCommandExtension.exe` on each VM. The cloud outcome alone cannot tell us whether a process started. The process record alone cannot tell us whether a script completed.

| VM | Azure start | Sysmon process start | Elastic ingestion | Azure failure |
|---|---|---|---|---|
| web01 | 20:36:56.176 | 20:37:14.478 | 20:37:24 | 22:06:59.785 |
| dc01 | 22:26:39.103 | 22:26:47.880 | 22:26:52 | 01:17:18.863 next day |

Times are UTC on 6 December 2026 unless marked otherwise. For web01, see AzureActivity lines 4985, 4986 and 5869, Sysmon line 492885 and DeviceProcessEvents line 63657. For dc01, see AzureActivity lines 5984, 5985 and 6771, Sysmon line 285041 and DeviceProcessEvents line 66148. Line numbers start at one after decompression. Both Defender references are records of descendants.

## Pairing the evidence

I selected 649 Run Command starts in `[2026-12-06T18:46:01Z, 2026-12-07T00:05:04Z)`. I grouped lifecycle records by Azure resource ID and correlation ID, keeping the later dc01 outcome to close the last request. This explains why the final count of failures for these starts exceeds the [304 failure events inside the exercise](../../02-cloud-detection-engineering/VALIDATION.md) by one.

| Azure lifecycle | Requests | Unique Sysmon pairs |
|---|---:|---:|
| Accepted, then succeeded | 344 | 344 |
| Accepted, then failed | 2 | 2 |
| Failed without an observed acceptance | 303 | 0 |

For each Sysmon creation I required a single interval on the same VM containing the event, including both boundaries. Each matched interval had one candidate. I checked for collisions when shortening names within this lab. The 346 pairs are temporal associations. The process events carry no shared Azure operation ID. A deployment needs a trusted device-to-resource mapping.

## What Defender recorded

The direct rule matched **32** Defender rows and **346** Sysmon records. All 32 paired uniquely by host, PID, parent PID and creation time within five milliseconds. A separate check found **338** PowerShell records whose parent was `cmd.exe` and grandparent was the Run Command extension. I compared the parent's PID, its own parent PID and its creation time with the same Sysmon records. All 32 direct matches were already among those 338 pairs. Eight Sysmon launches on dc01 had neither form of corroboration.

The Defender export contains other process creations near both ends of the exercise on all 11 VMs. The difference in counts remains unexplained. A descendant can supply context when a direct event is missing. It does not increase the direct rule's match count.

Before the exercise, Defender and Sysmon returned 337 and 550 direct matches respectively. Neither returned any afterwards. The capture periods differ and the earlier activity lacks benign labels. Review automation and change records before escalation.

## Reproduce

Run from the repository root with Python 3.11+ and the extracted [AIR-DS-2026-001 v1.0.0](../../README.md#dataset-and-attribution) from Renzon Cruz.

```sh
python3 -B validation/ch04/guest.py --dataset "$DATASET" > guest-replay.json
diff -u validation/ch04/guest-results.json guest-replay.json
```

The Python model verifies compressed SHA-256 digests and exported row counts against the three manifests. It selects records using Defender `Timestamp` with `TimeGenerated` as fallback and Sysmon `@timestamp`. It uses process creation times for cross-source matching and reports Elastic `event.ingested` separately. It truncates timestamps to microseconds for comparison and milliseconds for display. It does not measure live alert delivery.
