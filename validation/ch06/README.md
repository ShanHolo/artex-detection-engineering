# Chapter 06 · Network validation

[Chapter 06](../../06-network-detection/README.md) · [Review 03](../review03/README.md) · [Replay](results.json) · [Controls](tests.json) · [Packet checks](packet-checks.md) · [Native results](native/README.md)

## Scope and counting

I used the 19 captures from `20261206T1848Z` in [AIR-DS-2026-001 v1.0.0](../../README.md#dataset-and-attribution). The captures cover 15 hosts and contain 16,173,191 packets across all files, including repeated views. I verified the SHA-256 of all 19 PCAPs against the supplied manifest. The network replay reads all 19 Zeek `http.log` exports. The table uses the exercise window from 6 December 2026 at 18:46:01 UTC inclusive to 7 December at 00:05:04 exclusive.

| Population | Rows | Interpretation |
|---|---:|---|
| All HTTP records | 260,393 | All capture times |
| Outside the window | 7,127 | Excluded from the replay |
| In the window | 253,266 | No duplicate transaction keys in a capture |
| Portal view | 28,076 | 1,413 POSTs with 200 under uploads |
| Egress view | 887 | Three archive GETs with 308 |
| Internal high ports on the Linux service | 5 | Three Python source GETs with 404 |
| Other observations | 224,298 | Includes other views of selected requests |

I excluded the separate pre-exercise capture set. The exercise totals describe transactions. They provide no labels for intent, successful compromise or approval. The three views are disjoint here. I retained a digest of every rule’s ordered evidence references and sample lines, with one-based line numbers. [Packet verification](verify_network_frames.py) and [frame results](verify_network_frames.json) cover selected requests. Zeek and Suricata derive from the same captures.

## Input contract

Use [replay.py](replay.py) to reproduce the adapter. The queries consume `ArtexNetwork_CL` or `artex-network-*`. For Sigma use product `artex` and service `network` after normalization. Use exact case and single-valued fields. Elastic strings must be keywords. See [the fixture schema](native/plan.json).

| Fields | Type and preparation |
|---|---|
| TimeGenerated | UTC datetime from Zeek `ts`. Elastic uses `@timestamp`. Keep microseconds for frame checks. This is the recorded request time. |
| Scope, Sensor, RecordId | Nonempty strings. Use the dataset run, the exact capture including its suffix and Zeek UID plus transaction depth. A UID alone collapses HTTP keep-alive. |
| SourceLine, ServerPort, StatusCode | Integers. Require line ≥ 1 and TCP port 1–65535. A missing or invalid response status becomes 0, meaning unknown. |
| ClientIp, ServerIp | Originator and responder IP strings from Zeek. Require valid addresses and check direction. |
| ViewKind | `portal` on web01 to its monitored HTTP listener, `egress` for the internal workload leg at egress01 to a global IPv4 address, `peer_high` on lnx01 for another workload reaching the listener on ports 1024–65535, otherwise `other`. |
| Method, PathClass | Preserve method case. Remove the query only. Check origin-form paths for `upload_handler`, `tar_gzip` or `python` using ASCII case-insensitive extensions. Encoded paths, absolute URIs and alternate routing require separate review. |
| HostClass | `matching_ipv4` only for a literal IPv4 Host equal to the responder, with an optional matching port. All other forms become `other`. |

These sensor names, address ranges and roles belong to the simulation. Replace the role mapping with trusted inventory before use. Enforce upstream type and identity checks for all three formats. Collapse byte-identical redelivery within the same scoped transaction. Stop on conflicting copies. Reprocessing a PCAP can change Zeek UIDs, so keep the input version stable. Work in complete input batches and partition before the ES|QL 10,000-row cap. Neither plaintext HTTP selectors nor the signature text recover encrypted paths.

## What was tested

[The fixture checks](tests.py) compare the three scalar selector sets in KQL, ES|QL and Sigma to independent labels for 57 synthetic rows. Another 45 controls exercise normalization, roles, malformed identities and redelivery. The [static verifier](engine/README.md) checks the source files and conversion limits. The [lab](native/README.md) separately executes the hand-written queries. No Sigma service or live notification pipeline was deployed.

WEB-003 maps to T1505.003 as a hunting hypothesis. NET-001 supplies related network context. I treat a web shell or transfer as an investigative hypothesis. A handler extension, a redirected GET or a 404 alone provides insufficient evidence for a confirmed technique or a YARA signature. The exercise lacks a labeled benign period. No exclusions were added.

## Reproduce

Use Python 3.11+ with PyYAML 6 and SQLite JSON functions in a trusted checkout. Start in the repository root. Set `DATASET` to your local export. The first command checks the saved reports without the dataset. The second also rebuilds the two articles’ evidence. The final optional check rehashes every PCAP against the supplied manifest.

```sh
python3 -B validation/ch06/check.py
python3 -B validation/ch06/check.py --dataset "$DATASET"
python3 -B validation/ch06/replay.py --dataset "$DATASET" --verify-pcaps
```

[Recheck the stored native runs](native/verify_results.py) · [Run the offline checks](check.py)
