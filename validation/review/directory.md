# Directory and certificate evidence

[Source adapter](directory.py) · [Earlier AD checks](../tuning/ch03/README.md) · [END-003](../../04-endpoint-detection/detections/AOF-END-003/)

## What the two rules share

The adapter verifies five exports and compares Azure SecurityEvent with Elastic Windows Security at millisecond precision. Each comparison uses the same three Defender exports. It returns one copy of the candidates. DeviceProcessEvents yielded **40** executable starts under an `uploads` directory. The selection uses the END-003 path and extension test. No executable name or hash is required.

- Link a successful network connection to one process by device ID, process unique ID and creation time. Require the device name to agree and the local address to belong to that device.
- Use only inventory from the exercise. A DC address had different owners earlier. Require a single owner per address in this slice. For deployment, use inventory valid at the time of each connection. The replay assumes static addressing during the exercise.
- Examine the preceding minute of connections to the destination. Collapse repeated contacts from one process to its earliest eligible contact. Discard competing processes and any process associated with multiple anchors in the same stream. The queries require all four stages in strict order and a total span under 60 seconds.

## [COR-005](../../reviews/01/AOF-COR-005/)

Pair each failed 4662 replication right check with a unique type 3 network logon (4624) on the same DC. Match subject SID and nonzero logon ID to target SID and logon ID. Require the logon source IP to equal the connection's local IP. The anchor uses DC and failure record ID.

Three checks had a known logon source. One had qualifying process evidence. On 6 December 2026 UTC, Defender process line 60322 at 19:47:05.099 had two successful contacts to DC01 (network lines 25819 and 25820). The first at 19:47:05.166 preceded logon record 889053 at 19:47:05.202 and failed check 889056 at 19:47:05.208. This supports reviewing the source host. The audit event does not identify a process or show successful replication.

## [COR-006](../../reviews/01/AOF-COR-006/)

Use AD-001 service-account issuance records (4887). Group on CA, request ID, requester and serial. Take the earliest issuance, require one serial and find one receipt (4886) by the first three keys. The link ID hashes the group key. Only the CA and event time connect receipt to network evidence.

Eight issuance rows described four requests. One had qualifying process evidence. For request 9, Defender process line 63616 started at 20:33:27.988, then contacted CA01 at 20:33:29.028 (network line 26408). Receipt 237588 followed at 20:33:29.195 and issuance record 237606 at 20:33:29.443. The 167 ms interval helps prioritize review. No shared request ID proves which process initiated enrollment.

The 24 adapter controls cover missing or conflicting identities, address reuse, repeated connections, distinct candidate processes and ambiguous receipts. A legitimate service enrollment or approved permission test may satisfy all conditions. Check the deployment record before escalation.
