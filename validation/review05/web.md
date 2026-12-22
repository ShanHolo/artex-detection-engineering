# Portal replay · What crossed the gateway?

[Review 05](../../reviews/05/README.md) · [Reproduction script](web.py) · [Aggregate results](web.json)

For the backup in [chapter 01](../../01-web-application-detection/README.md), both successful IIS GETs have a unique gateway transaction. Each IIS row reports 109,076 bytes. Each gateway row reports 109,100. In [Part 2](https://www.agenticir.si/research/artex-vs-mizan-chain-part-2), Cruz measured 108,825 bytes in the file saved by the client. Only the saved content establishes the 400 customer rows. The difference between counters, by itself, says nothing about a partial transfer.

For the workstation case I used the reported upload interval on 6 December, 22:30:39 through 23:25:05 UTC. The pinned custom IIS export contains 1,215 successful POSTs to the upload handler without gateway traces from seven clients. I checked that workstation labels in the query data mapped one-to-one to those clients. This is a case-specific filter. It is unsafe to infer the source of an arbitrary request from a missing trace.

| View | Case-specific filter | Rows | Bytes |
|---|---|---:|---:|
| IIS | Uploads from the seven clients | 1,215 | 96,586,795 received |
| Gateway | Successful file reads with workstation labels after staging began | 333 | 27,232,160 sent |

All 333 reads have unique transaction matches in custom IIS. An earlier response of 301 bytes also matched the name filter. It predates the first observed upload, so I excluded it. The selected reads span 22:31:37–23:09:06 UTC. The counters reproduce the rounded totals in Cruz’s report.

**Counting limits.** A POST without a later read contributes only to the inbound side. A repeated GET counts as another transfer, even when the file is identical. Direct SMB reads from the portal, including the controller case, belong to a different population. These totals count traffic at separate observation points. Subtracting them cannot establish a precise leftover file inventory.

Run `python3 -B web.py --dataset "$DATASET" | diff -u web.json -` from this folder. The script checks two source hashes and emits no request bodies or query values.
