# Cross-Chapter Detection Review 03

**After chapter 06 · ShanHolo · Mizan Chain simulation · 6–7 December 2026 UTC**

[Network](../../06-network-detection/README.md) · [Web](../../01-web-application-detection/README.md) · [Active Directory](../../03-active-directory-detection/README.md) · [Endpoint](../../04-endpoint-detection/README.md) · [Kubernetes](../../05-kubernetes-detection/README.md) · [Validation](../../validation/review03/README.md)

**Which request was closest to the shell that started on `web01` at 19:39:54.595?**

In [Review 01](../01/README.md), I found a POST logged by IIS at 19:39:50. The packet capture adds a second candidate. It reached the same path **6.471 milliseconds before the shell** on the recorded clocks. IIS timestamped it at 19:39:59, after the process had already started.

![Two POSTs to the same path. Packet 258611 appears just before Sysmon export line 498488. Its IIS record appears later.](figures/second-post.png)

I checked all seven POSTs behind the nine COR-004 shell candidates. Each has a matching frame and a Zeek 200. For one of those nine candidates, the order in IIS hides a closer request. I’d keep both requests in the investigation. The process event has no request ID, and the sources differ in clock precision.

<details>
<summary>Inspect the two POSTs in the source logs</summary>

| Request | Packet frame | Zeek HTTP | IIS W3C | Custom IIS |
|---|---:|---:|---:|---:|
| First | 258420 | 46352 | 29022 | 29013 |
| Second | 258611 | 46383 | 29031 | 29022 |

The second request took 4,457 ms according to IIS. Sysmon export line 498488 identifies the worker and shell. The trace connects the web logs to the request frame. It doesn’t extend to Sysmon.

[Matching method and limitations](../../validation/review03/web.md)

</details>

## Three experimental correlations

The web case changes how I review COR-004. I kept its logic intact. The three additions below test where the packet data can support stronger links to earlier findings.

| Rule | Evidence required | Replay | Queries |
|---|---|---:|---|
| AOF-COR-010 | Upload-path process, replication call at both ends and a failed right check | 1 failed check | [KQL](AOF-COR-010/sentinel.kql) · [ES\|QL](AOF-COR-010/elastic.esql) · [Sigma](AOF-COR-010/sigma.yml) |
| AOF-COR-011 | Upload-path process, certificate RPC at both ends, receipt and first issuance | 1 CA request | [KQL](AOF-COR-011/sentinel.kql) · [ES\|QL](AOF-COR-011/elastic.esql) · [Sigma](AOF-COR-011/sigma.yml) |
| AOF-COR-012 | Successful service-account Secret read within one TLS connection seen at both ends | 47 reads | [KQL](AOF-COR-012/sentinel.kql) · [ES\|QL](AOF-COR-012/elastic.esql) · [Sigma](AOF-COR-012/sigma.yml) |

These rules add context to earlier matches. Counting them again as separate incidents would inflate the totals.

## Which connection carried the directory request?

For COR-005, the first connection from the process reached the RPC endpoint mapper on TCP/135. **The replication call used the second connection.** The client’s source port, 55868, also appears in the domain controller’s network logon. Both RPC interfaces used operation number 3. Checking the interface and the method separated the lookup from `DRSGetNCChanges`.

Of 107 paired replication calls, three from `web01` lined up with failed right checks. One also had the qualifying process and exact network connection. The failure tells me a right check failed. It leaves successful replication unproven.

For COR-006, I saw **two `Request2` calls and two issuance records**. The CA recorded only one receipt for request 9. Both issuance records share the requester and certificate serial. I counted the request once and kept the later record as supporting evidence.

<details>
<summary>Inspect the server clocks and Windows events</summary>

| Server | Evidence | Recorded time on 6 December UTC |
|---|---|---|
| dc01 | RPC request and reply · frames 126390–126391 | 19:47:05.207722–19:47:05.208253 |
| dc01 | Failed check · event 4662 · record 889056 | 19:47:05.208122 |
| ca01 | First request and reply · frames 90302–90303 and 90429 | 20:33:29.049058–20:33:29.447467 |
| ca01 | Receipt · event 4886 · record 237588 | 20:33:29.195142 |
| ca01 | First issuance · event 4887 · record 237606 | 20:33:29.443255 |
| ca01 | Later issuance · event 4887 · record 237622 | 20:33:32.493245 |

[Process, tuple, session and certificate checks](../../validation/review03/directory.md)

</details>

## How many Secret reads fit inside one connection?

![Six separate audit requests fit inside both TLS intervals. Across the exercise 47 of 56 reads fit 42 paired flows, with nine seen only at the server.](figures/tls-reads.png)

At 19:15:07, six requests with distinct audit IDs fit inside the same pair of TLS intervals. All six shared an Elastic ingestion second at 19:15:18. I used the API’s request and completion times to check each interval. Grouping by connection would have counted one read instead of six.

Across the 56 successful K8S-001 reads, **47 fit inside 42 paired flows**. The other nine fell in the gap between the two `lnx01` captures. I’d keep all 56 original detections. Requiring both captures would discard nine valid audit observations.

The audit identifies the operation. Neither the encrypted connection nor the four Defender connection requests identify the process behind each read. Those Defender records lack a usable local port. [See the timing and ambiguity checks](../../validation/review03/kube.md).

## Before using these rules

Apply the [source-specific checks](../../validation/review03/README.md#input-contract) before grouping. They bind the records to a particular request, session or flow. The [native tests](../../validation/ch06/native/README.md) used synthetic inputs and matched the expected groups in Kusto and Elasticsearch. The Sigma temporal rules need additional checks for order, distinct records and completeness. The stock Kusto converter cannot generate these three correlations.

An approved replication test, certificate enrollment or controller read can match. I added no exclusions. This retrospective replay leaves live alert delivery unmeasured.

[Chapter 06](../../06-network-detection/README.md) · [Review 02](../02/README.md) · [Next · Review 04](../04/README.md) · [Review index](../README.md) · [Dataset and attribution](../../README.md#dataset-and-attribution)
