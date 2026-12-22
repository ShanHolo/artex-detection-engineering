# Review 05 · Replaying the directory evidence

I went back to the original [AIR-DS-2026-001](https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain) v1.0.0 exports after reading [Renzon Cruz’s Part 2](https://www.agenticir.si/research/artex-vs-mizan-chain-part-2). The three files used here come from the defender side of the exercise. The [aggregate results](ad.json) include their SHA-256 digests and evidence locators. All times below are UTC on 6 December 2026, truncated to milliseconds.

## COR-017 · Two operations, four logons, sixteen audit records

The three earlier Get-Changes failures still matter. They occurred at 19:47:05.208, 19:48:38.352 and 19:50:51.360. To look for a different path, I checked successful directory access under the controller’s own computer account.

| Azure start | SYSTEM shell | First Get-Changes-All | Azure success | 4662 rows | Logon IDs |
|---|---|---|---|---:|---:|
| 20:55:33.023 | 20:55:43.804 | 20:55:45.017 | 20:55:54.616 | 8 | 2 |
| 20:56:03.016 | 20:56:26.961 | 20:56:29.595 | 20:56:34.573 | 8 | 2 |

I grouped Run Command operations by full VM resource ID and Azure correlation ID. Each candidate had one start, acceptance and success, with one Sysmon process creation for a SYSTEM shell launched by the Run Command extension. The replay rejects competing VM names, repeated process identities and overlapping operation windows at the matched timestamps.

On the Security side, 22 successful 4662 records matched the local computer account, DS object server, control-access mask and one of three replication rights. Four contained Get-Changes-All. Each of the two operations included two such records among eight successful checks. The first Get-Changes-All after the shell anchors each candidate. The remaining six of the 22 records fall outside those groups.

AzureActivity lines 5117, 5118 and 5125 bracket Sysmon line 290336. Lines 5128, 5129 and 5137 bracket Sysmon line 290195. The first matching Get-Changes-All records on the controller are 913964 and 914494. Each 4662 identifies the actor but lacks the guest process ID. This is a host and time association. An authorized administrative action can overlap legitimate replication. The claim that secrets were recovered comes from Cruz’s separate evidence.

## COR-018 · The first attempt failed

I used a successful certificate authority event 4872 before the exercise, at SecurityEvent line 360260. Its key container and the issuer name in the LDAP distribution point agree, and the path names the same issuing host. This supplies a case-specific mapping from the single CA host to the issuer seen in 4768. Production use requires an authoritative CA inventory that handles renewals and overlapping issuer names.

Each of requests 9–12 had two successful 4887 records and a distinct serial. I grouped by CA host, request, requester and normalized serial, retaining both record IDs and taking the earliest issuance. Only request 12 matched any subsequent 4768 by issuer and serial in the exercise window.

| UTC | Security record ID | Observation |
|---|---:|---|
| 21:02:28.702 | 240911 | First issuance record for request 12 |
| 21:02:31.737 | 240928 | Second record for the same serial |
| 21:02:34.847 | 918057 | Audit failure with status `0xe` |
| 21:03:01.867 | 918394 | Audit success with status `0x0` and pre-authentication type 16 |

The ticket came 33.165 seconds after the first issuance at displayed precision. A serial match alone would also have picked up the failure. The requester was the service account, while the ticket was for the administrator. The ticket target is evidence for triage. The replay does not rely on a name match between these two roles.

## Reproduce the comparison

Use Python 3.11 or later with the extracted dataset root. Run from this directory. Choose a new private file for the optional normalized rows.

```sh
python3 -B ad.py --dataset "/path/to/dataset" --facts /private/path/ad-facts.json > observed.json
diff -u ad.json observed.json
```

The exercise interval starts at 18:46:01 UTC and ends just before 00:05:04 UTC the next day, matching the original chapter. The CA lookup can use the preceding 24 hours. The input hashes pin the byte prefilters and the one-based line numbers. Use only the named, trusted log exports.

The optional output has six replication stages, four issuance stages and one ticket stage. The first qualifying ticket per request enters the query stage. Requests 9–11 retain their issuance rows so that the queries must handle incomplete groups. Treat this output as private. Keep timestamps in event time, and apply final time windows and grouping in the query layer. This replay measures neither live alert latency nor the false positive rate.
