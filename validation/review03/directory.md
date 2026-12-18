# Which RPC call fits the audit record?

[Source adapter](directory.py) · [Results and source digests](directory.json)

I revisited the two [Review 01 investigations](../review/directory.md) on 6 December 2026 UTC. The first successful connection to a server can be a lookup. A second call on the same connection can refer to an existing certificate request. I kept the original rules intact and tested what the wire evidence adds.

| RPC method | Zeek rows at both ends | Paired calls | TCP flows | Audit matches | With qualifying process |
| --- | ---: | ---: | ---: | ---: | ---: |
| `DRSGetNCChanges` | 214 | 107 | 30 | 3 | 1 |
| `ICertRequestD2::Request2` | 16 | 8 | 4 | 4 | 1 |

## COR-010 · A lookup and a replication call

The WEB01 process in Defender line 60322 made two successful connections. Network line 25819 reached the endpoint mapper on TCP 135. The next line, 25820, used source port 55868 and destination port 49677. DC01 logged the same client address **and port** in type 3 logon 889053. Both the mapper and replication requests used operation number 3. The interface identifies which operation it was.

| Evidence | WEB01 | DC01 |
| --- | --- | --- |
| Zeek `conn.log` and `dce_rpc.log` lines for the second connection | 5955 and 211 | 14368 and 2082 |
| Request and reply frames | 271998 and 271999 | 126390 and 126391 |
| Request completed | 19:47:05.204866 | 19:47:05.207722 |
| Reply completed | 19:47:05.205465 | 19:47:05.208253 |

DC01 recorded the failed 4662 replication right check 889056 at 19:47:05.208122, inside the server-side interval. The corresponding records appear on Azure SecurityEvent lines 584702 and 584705, and Elastic Windows Security lines 2559256 and 2559254. The three WEB01 calls each matched a failed check. Only one had qualifying process evidence. The other 104 calls came from FS01. Their authorization status is unknown.

## COR-011 · Two calls and one certificate request

Defender process line 63616 and network line 26408 link WEB01 to CA01 over TCP 59211 → 49784. Zeek connection lines 9167 and 4934 cover two calls. Request 9 has a single receipt and two issuance records with the same requester and serial.

| CA01 event | First call | Second call |
| --- | --- | --- |
| RPC call ID and Zeek line | 3 at line 155 | 5 at line 158 |
| Request complete | 20:33:29.049058 | 20:33:32.466134 |
| Receipt 4886 | 237588 at .195142 | No further receipt |
| Issuance 4887 | 237606 at .443255 | 237622 at .493245 |
| Reply complete | 20:33:29.447467 | 20:33:32.493359 |
| Request and reply frames | 90302–90303 and 90429 | 90452 and 90484 |

Azure lines 606563, 606582 and 606638 correspond to Elastic lines 2340280, 2340262 and 2340247. The first call spans the receipt and first issuance. The second call remains a separate RPC observation. A CA request ID and an RPC call ID belong to separate systems. The timing supports investigation but leaves the requesting process unproven.

## Replay contract

1. Reuse Review 01's exercise window, END-003 upload-path classification, device inventory, process identity and creation time checks. Recompute the unique process per audit anchor. Reconsider **all** successful TCP contacts from that process when selecting the exact flow.
2. Scope each Zeek UID to its sensor and require one matching connection with zero missed bytes. Match TCP, client and server addresses, both ports, interface and method. Allow up to 50 ms difference between connection starts and 5 ms between corresponding request and reply timestamps. These are lab tolerances. The largest observed differences were 12.031 ms, 3.645 ms and 3.475 ms respectively. Keep only one-to-one pairs. Never order events on different machines by assuming synchronized microsecond clocks.
3. Link a failed check to a single type 3 logon on the DC by SID and nonzero logon ID. Require the exact client IP and source port, with the logon between TCP open and the call. For AD CS, group service-account issuance by CA, request ID, requester and serial. Require one serial, one receipt and the earliest issuance. Check the result against the **server** request-to-reply interval, including the receipt for AD CS. Use inclusive millisecond buckets for Azure and Elastic parity. Require a unique match in both directions.
4. Require the Defender connection to match the directed TCP five-tuple and both hosts, within one second of both observed opens, after process creation and by the client request and audit precursor. Reject competing contacts. Emit one `rpc` fact per paired operation, one result when linked, and one eligible process when corroborated. The scoped link hashes both sensor UIDs, the method, tuple, record references and server request time. The 124 facts retain 113 incomplete groups. The two complete spans are 109 ms and 1,455 ms in event time. Alert delivery latency remains unmeasured.
5. Spot-check the six selected WEB01 exchanges in the three original PCAPs. Match direction, DCE/RPC header, operation number, call ID, presentation context, fragment lengths and contiguous TCP sequence coverage. A fragment may span multiple frames. The last segment must be within 2 µs of the corresponding Zeek boundary. The reader accepts Ethernet, unfragmented IPv4, TCP and single-fragment little-endian RPC in these files, including host captures with an unset IPv4 total length. It does not interpret payloads. Zeek derives from the captures, so these checks validate the interpretation of the same traffic.

## Reproduce locally

From the repository root, use Python 3.11 or later with the original lab files. Replace the dataset argument with the directory containing the Azure, Elastic and network exports.

```sh
python3 validation/review03/directory.py --repo . --dataset "$ARTEX_DATASET" --facts "$LOCAL_FACTS"
```

Omit `--facts` to print just the report. Keep the optional normalized facts outside the repository. Compare the output with [directory.json](directory.json), including the eight Zeek hashes computed during the replay. The adapter verifies the remaining eight inputs against the supplied source manifests. Its 31 controls include missing sensors, duplicate observations, port mismatches, competing audit anchors, ambiguous process evidence and out-of-window calls.

An authorized permission test or service enrollment could produce a complete group. Missing captures, clock differences or absent process telemetry can suppress one. This dataset has no labeled benign baseline. These counts cannot establish a false-positive rate, justify a blanket exception, or demonstrate successful replication.
