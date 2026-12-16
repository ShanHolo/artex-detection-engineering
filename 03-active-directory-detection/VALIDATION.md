# Chapter 03 · Evidence and validation

[Chapter](README.md) · [Replay](replay.py) · [Recorded counts](replay-results.json)

## Scope and reproducibility

I used AIR-DS-2026-001 v1.0.0, exercise MC-20261206-01. The comparison starts at 2026-12-06 18:46:01 UTC and ends just before 2026-12-07 00:05:04 UTC. I assigned records by event time. The five context rows support the analysis and do not count as extra rule matches.

Run from the chapter directory with Python 3.11 or later. The script uses only the standard library and verifies both compressed files against the dataset’s SHA-256 manifests before scanning them.

```sh
python3 replay.py "/path/to/AIR-DS-2026-001" > local-results.json
diff -u replay-results.json local-results.json
```

| Export | Rows in file | In-window rule matches | Context rows |
|---|---:|---:|---:|
| `Azure Logs/law-mizan-soc/SecurityEvent.jsonl.gz` | 897,465 | 12 | 5 |
| `ELK Logs/ELASTIC-LIVE-20261207/events/logs-system.security-mizan.ndjson.gz` | 6,430,714 | 12 | 5 |

Both sources describe the same 17 selected records. I compared the fully qualified computer name, event ID, event record ID, UTC timestamp truncated to milliseconds and rule-specific fields, preserving multiplicity. The recorded output includes one-based line numbers after decompression. Adding the counts from both exports would double-count the same activity.

## Match logic

| Rule | Selection | Before, Azure / Elastic | Exercise, Azure / Elastic | After, Azure / Elastic |
|---|---|---:|---:|---:|
| [AOF-AD-001](detections/AOF-AD-001/) | 4887, requester containing `\svc_` | 0 / 0 | 8 / 8 | 0 / 0 |
| [AOF-AD-002](detections/AOF-AD-002/) | 4724, target name starting with `adm.` | 0 / 2 | 1 / 1 | 0 / 0 |
| [AOF-AD-003](detections/AOF-AD-003/) | 4662, failed directory control-access check for one replication right | 0 / 0 | 3 / 3 | 0 / 0 |

**001 · What did I count?** Each query returns individual 4887 audit rows. Grouping by CA host and `RequestId` produced four requests. Each had one 4886 receipt and two 4887 records with different record IDs. Within each pair, the Elastic `SerialNumber` values agreed. There were four distinct CA and serial pairs. Review certificate policy and service ownership separately. These events cannot establish subsequent use.

**002 · What changed?** The 4724 record and the following 4738 account change shared the host, subject name and target SID. Their Azure event timestamps are about 53.38 ms apart. Python reads the source timestamps to microsecond precision. This is corroborating context. The rule selects the reset attempt alone, regardless of outcome. A prefix cannot establish privilege or authorization.

**003 · What did the failure filter remove?** Both exports contained 137 events with ID 4662, ObjectServer `DS`, mask `0x100` and the specific right `1131f6aa-9c07-11d1-f79f-00c04fc2dcd2`. Three carried the failure indicator, including one subject ending in `$`. A blanket suffix exclusion would have removed that row. The [T1003.006](https://attack.mitre.org/techniques/T1003/006/) tag supplies investigation context only. Failed checks cannot establish successful replication or intent.

## Field mapping and deployment limits

| Meaning | Sentinel SecurityEvent | Elastic system.security |
|---|---|---|
| Event time, ID | `TimeGenerated`, `EventID` | `@timestamp`, `event.code` |
| Host and record | `Computer`, `EventRecordId` | `winlog.computer_name`, `winlog.record_id` |
| Request and target names | `Requester`, `TargetUserName` | `winlog.event_data.Requester`, `winlog.event_data.TargetUserName` |
| Directory fields | `ObjectServer`, `AccessMask`, `Properties` | Same names under `winlog.event_data` |
| Audit failure for 003 | `Keywords` equals `0x8010000000000000` | `event.outcome` equals `failure` |

The Sigma rules assume Windows Security field names and a hexadecimal `Keywords` string. An Elastic conversion needs a value translation for 003 in addition to field renaming. The exported mask is a singleton array in Elastic. The native query requires exactly one value. Reject ambiguous arrays before evaluating the Sigma selector. Matching any element would admit a multi-value mask containing the required value. Normalize fields to comparable keyword strings before deployment and check that long `Properties` values are indexed. The two naming conventions are lab-specific.

Set the event-time range externally. The ES|QL queries cap output at 10,000 rows. The Python replay scans every candidate and models the predicates without running either SIEM. Query tests and Sigma conversions require separate checks.

## Timing and baseline

The observed Elastic delays were 4.177–11.186 seconds for 001, 10.147 seconds for 002 and 4.792–9.648 seconds for 003. I subtracted `@timestamp` from `event.ingested`. These measurements describe the 12 selected records only. Scheduled alert delivery remains unknown.

The files cover different populations outside the exercise. Before the run, Azure had 15 rows for event 4724 and Elastic had 72. The prefix selected zero and two respectively. These events lack benign labels. Review approved certificate renewals, identity support activity and synchronization jobs against a known-benign sample before proposing exceptions.
