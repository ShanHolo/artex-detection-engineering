# AOF-END-005 · Linux shell activity under the PostgreSQL account

**Use this as a high-volume hunt.** Every match in the exercise came from `lnx01`. An approved backup, monitoring job or maintenance script can also run a shell as `postgres`. Check the service owner, schedule and process history before escalating. The earlier traffic has no benign labels. The ES|QL query caps output at 10,000 rows. Split larger searches into bounded time ranges.

| Source | Before | Exercise | After | Active UTC minutes | Peak rows in one minute |
|---|---:|---:|---:|---:|---:|
| Defender XDR | 16 | 7,796 | 0 | 99 | 429 at 19:13 |
| Elastic auditd | 41 | 9,495 | 0 | 103 | 3,773 at 19:24 |

Both peaks occurred on 6 December 2026 UTC. The [report](linux-results.json) includes a histogram covering all 320 UTC minutes touched by the exercise, including two partial minutes. Preserve individual records when grouping results by host, account and time for review.

## Which records qualify?

- **Defender.** Select `DeviceProcessEvents` with `ActionType = ProcessCreated`, `AccountName = postgres`, `FileName = dash` and `FolderPath` equal to `/usr/bin/dash`, `/usr/bin` or `/usr/bin/`. In this export the path includes the filename. Use `Timestamp`, which agrees with `TimeGenerated` for the matches.
- **Elastic.** From `auditd.log`, require `auditd.log.record_type = SYSCALL`, `auditd.log.SYSCALL = execve`, boolean `auditd.log.success = true`, `user.effective.name = postgres` and `process.executable = /usr/bin/dash`. The process name can be `sh`. This excludes 15 failed calls in the exercise. A successful call records the image change. The shell's eventual exit status and the operator's intent remain unknown.

## Where the records overlap

The first candidate pair on 6 December shares host `lnx01` and PID `51045`. Defender line 52,644 records 19:11:21.595222 UTC. Elastic line 2,728,144 records 19:11:22.429 UTC and ingestion at 19:11:36 UTC. The Elastic ingestion delay was 13.571 seconds. The 833.778 ms difference between the two event timestamps measures a separate interval.

Defender has 7,796 distinct source keys (device name, timestamp and report ID) and 6,945 host/PID combinations. Elastic has 9,495 unique index/document ID pairs and 9,495 host/PID combinations. The replay compares exact host and PID within the exercise, accepting a pair only when each side has exactly one candidate within the time tolerance. Exact timestamps produced zero pairs. Both ±1 s and ±5 s produced 1,596 candidate pairs. At ±1 s, 1,702 Defender rows and 851 Elastic rows had ambiguous matches. PID reuse and differences between sensors limit attribution. Keep the two totals separate.

## Reproduce

From this directory, run Python 3.11+ with the extracted [AIR-DS-2026-001 v1.0.0 dataset](../../README.md#dataset-and-attribution). The [replay](linux.py) verifies both compressed files against the manifests and pinned SHA-256 values. It checks row counts and uses one-based line numbers in each decompressed export. The exercise starts at 18:46:01 UTC on 6 December 2026 and ends just before 00:05:04 UTC on 7 December.

```sh
python3 -B linux.py --dataset "$DATASET" > local-linux.json
diff -u linux-results.json local-linux.json
```

This Python replay models the two filters. Both queries passed the [synthetic lab tests](native/README.md). Scheduled alert delivery remains untested.
