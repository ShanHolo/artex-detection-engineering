# Packet checks for Chapter 06

The packet trace supports three archive requests on the internal side of `egress01b`. Six Zeek rows describe those requests and the three corresponding outbound connections. Every response was HTTP 308. Three separate script requests to TCP/9911 received HTTP 404. Zeek recorded zero response body bytes for all of these rows. There is no evidence here of a successful transfer or execution.

## Reading the egress capture

Times are UTC on 2026-12-06. Row numbers start at 1 in the capture's Zeek `http.log`. Frame numbers start at 1 in the corresponding PCAP. Each frame pair gives the GET and the HTTP status line.

| Internal GET | Internal row | GET / 308 | Outward row | GET / 308 | GET separation |
|---|---:|---|---:|---|---:|
| 20:28:10.454778 | 32 | 9053 / 9124 | 31 | 9104 / 9121 | 55.692 ms |
| 20:29:19.804715 | 95 | 143797 / 143834 | 94 | 143813 / 143831 | 55.625 ms |
| 20:29:23.209448 | 102 | 144676 / 144691 | 101 | 144681 / 144688 | 54.340 ms |

Each internal GET was immediately followed by an outbound SYN, 104, 167 and 213 µs later respectively. The request targets and destinations matched within each pair. The new handshakes, different sequence and acknowledgement numbers, and different IP IDs support a relay hypothesis. These are separate TCP connections. The trace alone cannot identify the relay process or demonstrate a particular translation policy.

The first internal GET and response also appear in `lnx01` at frames 792811 / 792945, Zeek row 27854. The other two fall between the end of `lnx01` at 20:28:36.391543 and the start of `lnx01b` at 20:34:08.614121. This 332.222578 s gap limits independent checks at the source.

## Script requests on TCP/9911

| Server GET | Server capture and row | GET / 404 | Matching client capture and row | GET / 404 |
|---|---|---|---|---|
| 20:07:07.118572 | lnx01 · 26569 | 654507 / 654509 | k8s02 · 4695 | 490857 / 490859 |
| 20:08:55.112874 | lnx01 · 26671 | 665714 / 665716 | k8s02 · 4799 | 500774 / 500776 |
| 20:47:50.171802 | lnx01b · 625 | 685654 / 685656 | web01 · 50964 | 373261 / 373263 |

The paired endpoint views share the TCP tuple, request target, IP ID, TCP sequence and acknowledgement numbers and segment length for the corresponding packets. Two additional `k8s02` rows, 4696 and 4804, use a different client address and port. The corresponding GETs appear 5 µs earlier in each case with matching IP ID, TCP sequence and acknowledgement numbers, segment length and request target. This is consistent with the same two requests crossing address translation. Counting server observations avoids inflating the result across capture points.

The Zeek timestamps on rows 4696 and 4804 are 559.396 ms and 360.687 ms later than their GET frames. The other selected Zeek timestamps align with the corresponding GETs at capture precision. The packet order is the basis for the comparison. The data do not establish the reason for the offsets.

## Suricata checks

- SIDs 2027264 (Dotted Quad Host TGZ Request) and 2034567 (curl User-Agent to Dotted Quad) each appeared six times in `egress01b` and once in `lnx01` on these flows.
- SID 2034635 (Python BaseHTTP ServerBanner) appeared twice in `lnx01`, three times in `k8s02` and once in `web01`. There was no matching alert in `lnx01b`. The signature describes a server banner.

These alerts and the Zeek rows come from the same captures. An EVE `pcap_cnt` may reference a later packet. Use the response frame to time the HTTP status. None of these offsets measures alert delivery.

## Reproduce

Run from this directory with Python 3.10+ and the local dataset root.

```sh
python3 verify_network_frames.py --dataset "$DATASET" > replay.json
diff -u verify_network_frames.json replay.json
```

The check reads five classic Ethernet PCAPs, verifies SHA-256 against the supplied manifest and inspects the matching Zeek and Suricata files offline. It tests single-segment HTTP/1.x request and status lines on selected IPv4 TCP flows. It does not reassemble streams, follow redirects or inspect other captures. Output contains frame references, timestamps, counts and comparisons. No request targets, header values or bodies are exported.
