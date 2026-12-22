# Change history

## 22 December 2026 · Cross-Chapter Detection Review 05

- Revisited the [original findings](reviews/05/README.md) after Renzon Cruz released Part 2 and AIR-DS-2026-001 v1.1.0.
- Added experimental correlations COR-017 to COR-019 in KQL, ES|QL and Sigma. Included [defender-side replay and control cases](validation/review05/README.md). The [native tests](validation/review05/native/README.md) returned all 24 expected groups in each engine.
- Validated seven Sigma selectors and three temporal correlations. Added a [conversion adapter and comparison](validation/review05/engine/sigma.md) for the Review 05 evidence model.
- Updated the web, cloud, directory, Kubernetes, network and forensic chapters. Documented a separate post-exercise Pod observation and retained the original validation counts.
- The series now covers 45 detections across eight chapters and five reviews. The original 42 detections, ten YARA signatures and 390-question benchmark remain unchanged.

## 18 December 2026 · Malware & Forensic Research and Review 04

- Published [chapter 07](07-malware-forensic-research/README.md) with FOR-001 through FOR-003. The replay selected 15 ASP.NET paths, 14 PE paths and one Linux socket.
- Added [ten YARA signatures](07-malware-forensic-research/yara/artex-web01.yar). The [two scanner runs](validation/ch07/yara.md) agreed on 18 paths with 12 distinct hashes. Production false-positive rates remain unknown.
- Added [Review 04](reviews/04/README.md) with COR-013 through COR-016. Thirteen overlapping groups connect HTTP transfers, file versions, process starts and a Linux listener.
- Verified [14 hand-written queries](validation/ch07/native/README.md) with synthetic data in the Microsoft Kusto Emulator and Elasticsearch 9.6.0. Documented [Sigma conversion limits](validation/ch07/engine/README.md).
- All eight chapters and four reviews are published. The 42 detections include the 35 earlier rules without changes. File signatures are counted separately.

## 18 December 2026 · Network Detection and Review 03

- Published [chapter 06](06-network-detection/README.md) with NET-001 through NET-003. The replay selected 1,419 HTTP transactions. Three archive requests received redirects and three Python file requests returned 404.
- Added [Review 03](reviews/03/README.md). COR-010 and COR-011 connect process and network evidence with a failed replication right check and a certificate request. COR-012 matches 47 of 56 successful Secret reads to 42 paired TLS flows.
- Verified all [12 new queries](validation/ch06/native/README.md) on synthetic data in the Microsoft Kusto Emulator and Elasticsearch 9.6.0. Documented [packet checks](validation/ch06/packet-checks.md), [correlation requirements](validation/review03/README.md) and [Sigma conversion limits](validation/ch06/engine/README.md).
- The series contains 35 detections. All 29 previous rule definitions are unchanged.

## 18 December 2026 · Kubernetes Detection and Review 02

- Published [chapter 05](05-kubernetes-detection/README.md) with K8S-001 through K8S-004. The API replay identified 90 distinct requests and four Pod UIDs behind a single reused name.
- Added [Review 02](reviews/02/README.md). COR-008 links the four Pod creates to mount process starts. COR-009 links a node identity to a forbidden Key Vault listing. The logs do not identify the calling Pod.
- Verified all [12 new queries](validation/ch05/native/README.md) on synthetic inputs in the Microsoft Kusto Emulator and Elasticsearch 9.6.0. Documented [Sigma conversion limits](validation/ch05/engine/README.md) and [identity checks](validation/review02/README.md).
- The series now contains 29 detections. The 23 earlier rule definitions are unchanged.

## 16 December 2026 · Detection Engineering Update — Rule Validation & Improvements

- Fixed the [tuned ES|QL query for COR-002](08-cross-domain-correlation/detections/AOF-COR-002/tuned/elastic.esql). For a deployment using that query, replace it and keep the existing trace and two-minute bucket keys. The original chapter query, KQL and Sigma definitions are unchanged.
- Added [23 regression cases](validation/tuning/native/cor002_controls.py). The previous query produced 15 groups on Elasticsearch 9.6.0. The fix returned the seven expected groups.
- Published [native results for all 23 detections](validation/2026-12-16/README.md) with the initial discrepancy, corrected output and a verifier for the saved synthetic responses.
- Documented [Sigma mappings and conversion limits](validation/2026-12-16/README.md#sigma-portability), including the two stages of CLD-004 and [291 sequence checks](validation/2026-12-16/sigma/README.md). Updated the [chapter checklist](validation/tuning/CHECKLIST.md) and [review template](reviews/TEMPLATE.md).

## 16 December 2026 · Chapter order and Review 01

- Moved [Endpoint Detection](04-endpoint-detection/README.md) from chapter 05 to 04 and [Cross-Domain Correlation](08-cross-domain-correlation/README.md) from chapter 04 to 08. Kubernetes, network and malware research now occupy chapters 05–07.
- Updated the chapter graphics, validation paths and navigation. The old chapter landing pages link to the new locations.
- Added [COR-003 through COR-007](reviews/01/README.md) in an independent review after chapter 04. The first 18 rules retain their IDs and query contents.
- Added [reproducible checks](validation/review/README.md) and a [recurring review](reviews/README.md) after each of chapters 04–07.
- COR-007 and COR-001 share 127 operations. Keep both definitions available and deduplicate by operation for joint reporting. A candidate match still needs investigation.

## Baseline · 16 December 2026

[Six existing detections received additional review context](https://github.com/ShanHolo/artex-detection-engineering/commit/1d645f3b237f4958e7b4b2aaf070e2669de8a1a9). That version contained 18 detections under the previous chapter numbering.
