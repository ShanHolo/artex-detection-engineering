# AOF-COR-012 · Which Secret reads have evidence at both ends?

Of the 56 [Chapter 05](../ch05/results.json) service-account Secret reads, **47 fit inside 42 TLS connections** observed at both endpoints. Nine more appear in the server capture alone during a 332.223 s gap between the two client captures. Keep every original K8S-001 signal. This retrospective check measures how much network context survives.

## Replay

From the repository root, use Python 3.11+ and the local AIR-DS-2026-001 v1.0.0 export. The optional facts file is for local engine checks.

```sh
python3 -B validation/review03/kube.py --repo . --dataset "$DATASET" --facts /tmp/cor012-facts.json
```

[kube.py](kube.py) checks SHA-256 digests for the published Chapter 05 selection, the three Zeek `conn.log` and `ssl.log` pairs, and `capinfos.tsv`. The [Review 02 reader](../review02/host.py) verifies the audit and Defender exports. The [result](kube.json) includes 28 synthetic checks. This replay uses Zeek summaries and capture boundaries without inspecting payloads.

## Joining the records

1. Use the original exercise interval from 2026-12-06 18:46:01 UTC inclusive to 2026-12-07 00:05:04 UTC exclusive. Require a single audit source address. Defender inventory must show one device assignment per address before and after each observation within 75 minutes.
2. On the `lnx01` and `lnx01b` captures, look for traffic from `lnx01` to `k8s01` on TCP/6443. Match each view to `k8s01` by direction, addresses, ports and protocol. Require mutual uniqueness within ±20 ms of connection start, identical payload byte counts in both directions and zero reported missed bytes. The observed signed server-minus-client start range was +551 to +11,071 µs. The 20 ms bound is specific to this lab.
3. Within each capture, check Zeek UID, endpoints and timing against an established TLS record. Require exactly one eligible connection on **each** side containing the entire interval from `requestReceivedTimestamp` to `stageTimestamp`. Compare at microsecond precision without padding. A ±10 ms expansion would give multiple paired candidates for 14 of 164 audit records, including one K8S-001 hit.
4. Emit one `read` fact per K8S-001 audit ID. Add one `tls` fact per qualifying audit ID using the server connection start. Hash the scoped client device, audit link and stage records separately. Floor times to epoch milliseconds only after matching. The 47 matched spans are 4–51 ms. The nine incomplete groups retain only the read.

| Audit population | Both views | Client only | Server only |
|---|---:|---:|---:|
| 164 unique requests from lnx01 | 130 | 22 | 12 |
| 56 K8S-001 reads within those requests | 47 | 0 | 9 |

The server capture ended at 23:48:39.858253 UTC. All 22 client-only requests came later. All 12 server-only requests fell between 20:28:36.391543 and 20:34:08.614121 UTC on 6 December.

## One connection, six reads

At 19:15:07 UTC, audit lines 5576, 5577, 5578, 5579, 5574 and 5575 span .073307–.082016 seconds in event order. They fit inside both Zeek intervals. The client references are `conn.log` line 4658 and `ssl.log` line 558. The server references are 4836 and 1362 respectively. Elastic recorded the same ingestion second for all six at 19:15:18 UTC. Counting unique flows would collapse six separate audit IDs into one.

## Interpretation

The four Defender connection requests lack usable local addresses and ports. Their next one-second windows contain 1, 2, 2 and 3 client connection starts. Timing alone cannot bind a process to an HTTP request. A single reported source IP also leaves proxies and address translation unresolved. The audit identifies the operation. The network supports a time-compatible path. Neither establishes who operated the client, whether access was authorized or where data went afterward.

Both views need complete connection records and inventory snapshots. The observed span measures event time. Live delivery latency and benign alert rates remain unmeasured.
