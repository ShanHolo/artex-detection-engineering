# Which request was closest to the shell?

[Replay](web.py) · [Results and hashes](web.json)

I checked the seven IIS POSTs behind the nine shell candidates in AOF-COR-004. All seven have a matching request frame and Zeek HTTP 200 transaction. **One shell has a second, closer request** when I order events by the start of each request.

| 6 December 2026 UTC | Record | Observation |
|---|---|---|
| 19:39:48.841817 | Frame 258420 · Zeek HTTP 46352 | First POST starts |
| 19:39:50 | W3C 29022 · custom IIS 29013 | COR-004 selects this POST |
| 19:39:54.588529 | Frame 258611 · Zeek HTTP 46383 | A second POST starts on the same path |
| 19:39:54.595 | Sysmon 498488 | IIS worker starts a shell |
| 19:39:59 | W3C 29031 · custom IIS 29022 | IIS records the second POST with a duration of 4,457 ms |

The second request appears **6.471 ms** before the shell on the recorded clocks. A rule requiring an earlier IIS timestamp excludes that request. The process record has no HTTP request ID. Clock skew and source precision could change the order. I would retain both requests for inspection.

## Coverage on web01

The capture runs from 18:48:23.569397 to 23:48:23.612796 UTC. Chapter 01's backup response (W3C 6147, 18:46:30) predates the capture. A later POST (W3C 34307, 23:55:45) falls after it.

- IIS reports 1,415 successful handler POSTs. Zeek reports 1,413 with HTTP 200 across 53 connections and four paths. Count transactions by capture, UID and transaction depth.
- Three additional requests lack a Zeek status and a successful custom IIS trace match. A fourth, Zeek HTTP 58935, has no status on a connection marked `RSTO` (conn 19251). Its peer, path and exact query identify a unique candidate in custom IIS 33774 and W3C 33781 with HTTP 200. This is a weaker link than a shared trace ID. Keep the missing network status unknown.
- The 198 successful custom IIS POSTs with a gateway trace all match a captured request and a Zeek 200. For the other 1,216 in-window POSTs, peer, path and query counts agree across the capture and custom IIS. Repeated keys cannot identify an individual transaction.

## Reproduce the comparison

Run from the directory containing these files with Python 3.11+ and a trusted project checkout. All line and frame references start at one. Number compressed exports after decompression.

```sh
python3 -B web.py --dataset "$DATASET" --repo "$REPO" > replay-web.json
diff -u web.json replay-web.json
```

The script verifies input hashes and replays the original COR-004 selection. It compares W3C site `MizanPay` and custom site `W3SVC2` on web01. For individual matches it requires a unique combination of logged second, server address and port, peer address, path, query, byte counts and duration among HTTP 200 handler POSTs. The two exports describe the same IIS activity.

The frame reader checks cleartext POST headers contained in one Ethernet/IPv4/TCP frame. It joins custom IIS to packet metadata by a unique gateway trace with matching address context and path, then to Zeek by timestamp at microsecond precision, TCP endpoints and path. Every selected Zeek request has one matching frame here. Other captures may require TCP reassembly. Queries and trace values stay in memory. HTTP 200 alone cannot establish code execution.
