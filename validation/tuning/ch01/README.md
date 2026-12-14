# Chapter 01 · IIS detection tuning

Each tuned variant keeps the baseline selection. Use one variant for alerting and keep the original queries for investigation. The two exports overlap, so the counts below apply to **each** export.

| Rule | Original exercise output | Tuned output |
| --- | --- | --- |
| [WEB-001](../../../01-web-application-detection/detections/AOF-WEB-001/tuned/) | 2 backup responses | 2 HTTP 200 responses, 0 HTTP 206. Show site, server, client, path and bytes. |
| [WEB-002](../../../01-web-application-detection/detections/AOF-WEB-002/tuned/) | 6 server-minutes | The same 6 summaries cover 21,018 POST requests. Each minute has 1–3 paths and 2 source addresses. |
| [WEB-003](../../../01-web-application-detection/detections/AOF-WEB-003/tuned/) | 1,415 matching requests | 25 summaries retain the count, first and last event times. This reduces output rows by 98.23%. |

The [offline replay](results.json) uses event time from 2026-12-06 18:46:01 UTC inclusive to 2026-12-07 00:05:04 UTC exclusive. It verifies both file digests and checks counts against the [chapter baseline](../../../01-web-application-detection/replay-results.json). WEB-003 uses the site identifier from each source. Azure and Elastic use different labels for the single site in these matches. The cross-export comparison therefore shortens the single server's FQDN and compares the 25 shared host, path and bucket keys without equating those site namespaces. Counts agree. In three groups the first or last timestamps differ by 1–3 seconds. Keep each source's site identifier and timestamps. These differences do not measure ingestion delay.

## Deployment checks

- **WEB-001** distinguishes OK from Partial Content. Neither status proves completion. Verify the byte field's semantics in each source. Before the exercise Azure recorded 3 matches and Elastic recorded 7. Check approved exports and restore records before considering an exception.
- **WEB-002** counts all POST requests on a nonempty host in a fixed UTC minute. Scope the search to one portal. Keep the 1,000 threshold until local load tests and routine traffic support a change. Up to eight example paths and addresses add context without splitting the count. The examples are independent sets. A proxy may mask clients. Elastic collects unique values before slicing, so check memory on busy systems.
- **WEB-003** groups by exact host, exact IIS site, original case-sensitive path and fixed five-minute UTC start. Open the original query for the same key and interval to see individual requests. Rows with a missing host or site stay separate using a query-local row number in KQL or index plus document ID in Elastic. Never use row numbers for deduplication between runs.
- **Scheduling** should update each keyed summary once per rule, portal, server, bucket and, for WEB-003, site and path. Recompute complete buckets after late arrivals and check engine output limits. Flag missing host or site names for data-quality review. Do not combine both exports as independent alerts.
- **Sigma** needs native field mappings and a full UTC minute timestamp derived before WEB-002 correlation. Exclude empty host names before counting, use a fixed UTC-minute key and alert only on the correlation. Keep each search scoped to one portal. For WEB-003, apply grouping by host, site, path and fixed five-minute UTC start after Sigma selection. Preserve incomplete identities as separate rows. Verify the resulting summaries in the target backend.

## Reproduce

From the repository root with Python 3.11+ and PyYAML 6, run either command. The second also reads the two local exports.

```sh
python3 validation/tuning/ch01/tests.py
python3 validation/tuning/ch01/tests.py --dataset "$DATASET"
```

All 30 synthetic scenarios passed, including threshold and UTC time boundaries, two IIS sites on one host with the same path and bucket, incomplete host or site identities and out-of-order input. Four of seven deliberately benign controls matched as expected. Check scheduled restores, partial transfers, load tests and approved application handlers against change records. Test any narrow, expiring exception against a separate set of routine traffic and known positives before enabling it.

The Python model reads Sigma selections and checks selected KQL and ES|QL clauses statically. It does not execute the queries in a SIEM. The reduction in rows does not establish a false-positive rate or production precision.
