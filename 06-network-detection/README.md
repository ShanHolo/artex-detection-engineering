# Network Detection

**ARTEX Detection Engineering · Chapter 06/08**<br>
ShanHolo · Mizan Chain simulation · 6–7 December 2026 · UTC

## 1. Overview

**Six HTTP requests for `.tgz` files showed up at the gateway. How many came from the Linux host?**

Three. I found the first request in the capture on `lnx01`. Then the capture stopped. When it resumed five and a half minutes later, the other two requests had already happened.

For this chapter, I followed the traffic in Renzon Cruz’s [Mizan Chain simulation](https://agenticir.si/research/artex-vs-mizan-chain#how-it-grew) from the host to the gateway. I wanted to know which requests I could count, which responses I could verify and what a single sensor would have missed.

## 2. Key findings

- **Three archive requests received HTTP 308.** Each had a corresponding outbound connection. I found no archive bytes in these responses.
- **Three requests for Python files received HTTP 404.** Two came from the Kubernetes node address and one from the web server. The receiving host gave me the cleanest count.
- **IIS recorded 1,415 successful handler POSTs.** Zeek recorded 1,413 with HTTP 200 on 53 connections. One likely match lacks a status. One POST came after the capture ended.

## 3. Technical evidence

### Log evidence #01 · Two connections for each request

![The egress capture contains three GETs from lnx01 and three corresponding outbound GETs 54 to 56 ms later. Both sides returned HTTP 308.](figures/archive-requests.png)

At 20:28:10.454778, `egress01b` recorded the first GET. Just **104 microseconds** later, the gateway started a new TCP handshake. The second GET followed on that connection. Both requests had the same target and destination. The independent handshakes and different sequence numbers are consistent with a relay. The capture leaves the gateway process unidentified.

Suricata signature `2027264` fired six times at the gateway. I counted the three requests from the workload side. All three responses redirected the client. Whether a client followed a redirect and obtained a file elsewhere remains open.

<details>
<summary>Inspect the first request and the gap in the host capture</summary>

| Capture | Request frame | Response frame | Zeek HTTP line | Result |
|---|---:|---:|---:|---|
| lnx01 | 792811 | 792945 | 27854 | 308 |
| egress01b · workload side | 9053 | 9124 | 32 | 308 |
| egress01b · outbound side | 9104 | 9121 | 31 | 308 |

The client capture stops at 20:28:36.391543 and resumes at 20:34:08.614121. The gateway saw the two later requests at 20:29:19.804715 and 20:29:23.209448.

[Packet checks and source references](../validation/ch06/packet-checks.md)

</details>

### Log evidence #02 · The server saw three requests for Python files

Two requests reached `lnx01` on TCP/9911 at 20:07:07 and 20:08:55 from the address of `k8s02`. At 20:47:50 a third came from `web01`. Each returned **404**. In the node capture, each of the first two GETs appears twice with different client addresses. Matching packet headers place those views five microseconds apart. I used the server view to count requests and kept the node frames for comparison.

A filename in a request tells me what the client asked for. Establishing execution would require separate evidence on the host.

### Log evidence #03 · Comparing the portal with chapter 01

![IIS has 1,415 successful POSTs, Zeek has 1,413. One probable match lacks a recorded response status and the other POST is outside the capture.](figures/portal-coverage.png)

I went back to [WEB-003](../01-web-application-detection/README.md). Every one of the 198 successful custom IIS requests with a gateway trace had a unique packet match and a Zeek 200. For repeated requests without a trace, I could compare totals by peer, path and query. Some requests remain indistinguishable within those groups.

<details>
<summary>Inspect the missing statuses and the limits of the capture</summary>

Four matching POSTs have no recorded status in Zeek. One shares a unique peer, path and query with a successful IIS record. I left its network status unknown. The other three have no matching successful gateway trace. A later IIS request at 23:55:45 lies beyond the capture.

The backup response from chapter 01 at 18:46:30 also predates the first `web01` frame at 18:48:23.569397. The capture cannot independently verify that response.

[Portal reconciliation and frame references](../validation/review03/web.md)

</details>

### Review 05 · How much went back out?

The workstation upload interval contains 1,215 successful POSTs from seven clients. IIS recorded **96,586,795 bytes received**. I matched 333 later file requests to gateway transactions carrying **27,232,160 bytes sent**. An earlier 301-byte response matched the workstation name filter before the first upload. I excluded it.

The upload and download counters describe different directions and observation points. A repeated read can move the same file twice. [Inspect the counting rules](../validation/review05/web.md) · [Review 05](../reviews/05/README.md).

## 4. Detection rules

These experimental rules use [normalized Zeek HTTP transactions](../validation/ch06/README.md#input-contract). Each has one designated observation point. The last two rules retain failed or unanswered requests so the analyst can check what happened next.

| Rule | Signal | Replay | Queries |
|---|---|---:|---|
| AOF-NET-001 | POST to an ASPX or ASHX path under uploads · HTTP 200 | 1,413 | [KQL](detections/AOF-NET-001/sentinel.kql) · [ES\|QL](detections/AOF-NET-001/elastic.esql) · [Sigma](detections/AOF-NET-001/sigma.yml) |
| AOF-NET-002 | Outbound GET for a gzip tar archive with a matching IPv4 Host | 3 | [KQL](detections/AOF-NET-002/sentinel.kql) · [ES\|QL](detections/AOF-NET-002/elastic.esql) · [Sigma](detections/AOF-NET-002/sigma.yml) |
| AOF-NET-003 | Internal GET for Python source on a high port with a matching IPv4 Host | 3 | [KQL](detections/AOF-NET-003/sentinel.kql) · [ES\|QL](detections/AOF-NET-003/elastic.esql) · [Sigma](detections/AOF-NET-003/sigma.yml) |

**Where I’d start a review.** Check the owner of the path or service and the response. A legitimate upload handler, a temporary software mirror or an internal development server can all match. For an apparent transfer, look for a follow-up request and evidence of a write on the destination.

## 5. Validation

I [replayed](../validation/ch06/results.json) 253,266 Zeek HTTP records from the exercise window across 19 captures on 15 hosts. The rules selected 1,419 distinct HTTP transactions. I checked 57 labeled rows and 45 adapter controls. The three hand-written queries in each language returned the expected synthetic records in [Kusto and Elasticsearch](../validation/ch06/native/README.md).

Those tests cover selection and evidence fields. They leave live alert delivery and production false-positive rates unmeasured. I added no allowlist. [Chapter 07](../07-malware-forensic-research/README.md) tests YARA against the files on disk.

## Cross-Chapter Detection Review 03

[Which POST was closest to the shell?](../reviews/03/README.md) Packet timing changed my shortlist. I also revisited a directory replication check, certificate enrollment and the Secret reads from chapter 05.

[Previous · Kubernetes Detection](../05-kubernetes-detection/README.md) · [Series index](../README.md) · [Next · Malware & Forensic Research](../07-malware-forensic-research/README.md)

[Dataset and attribution](../README.md#dataset-and-attribution)
