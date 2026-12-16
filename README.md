# ARTEX Detection Engineering

**An eight-part defensive research series by ShanHolo**

<picture>
  <source media="(max-width: 640px)" srcset="assets/artex-method-mobile.png">
  <img src="assets/artex-method.png" width="100%" alt="Correlate Mizan Chain logs from IIS, Azure, Microsoft Entra ID, Windows and Linux. Compare event and ingestion times and test detection rules in KQL, ES|QL and Sigma.">
</picture>

After reading Renzon Cruz’s [Inside Mizan Chain: The Fintech I Built for ARTEX to Attack (Part 1)](https://agenticir.si/research/artex-vs-mizan-chain), I wondered how much of the simulated intrusion I could reconstruct from the logs alone. What would I have spotted? What would I have missed?

I started this **personal, not-for-profit project** to learn from others and collaborate with the cybersecurity community. I’ll share each detection in **KQL for Microsoft Sentinel**, **ES|QL for Elastic** and **Sigma** so you can test it and adapt it to your environment.

Thank you, Renzon ([@r3nzsec](https://x.com/r3nzsec)), for building Mizan Chain and sharing the dataset that made this series possible.

If you try a rule, I’d love to hear what it caught, what it missed or how you improved it. You’re welcome to open an issue or submit a pull request.

## Chapters

Chapter 01 starts with the customer portal that Cruz describes in [How it grew](https://agenticir.si/research/artex-vs-mizan-chain#how-it-grew).

| Chapter | Research area | Status |
|---|---|---|
| 01 | [Web Application Detection](01-web-application-detection/README.md) | [🟢 Published](validation/ch01/RESULTS.md) |
| 02 | [Azure & Microsoft Entra ID Detection Engineering](02-cloud-detection-engineering/README.md) | [🟢 Published](validation/ch02/RESULTS.md) |
| 03 | [Active Directory Detection](03-active-directory-detection/README.md) | [🟢 Published](validation/ch03/README.md) |
| 04 | [Endpoint Detection](04-endpoint-detection/README.md) | [🟢 Published](validation/ch04/README.md) |
| 05 | Kubernetes Detection | Planned |
| 06 | Network Detection | Planned |
| 07 | Malware & Forensic Research | Planned |
| 08 | [Cross-Domain Correlation](08-cross-domain-correlation/README.md) | [🟢 Published](validation/ch08/README.md) |

Select a chapter to read the investigation or its status to see the validation results. I moved Cross-Domain Correlation to the end of the series so readers can follow the evidence from each source first. The two original correlations are already available.

## Cross-Chapter Detection Reviews

When a new source changes how I read earlier evidence, I revisit the relevant rules. In [Review 01](reviews/01/README.md), I checked whether the VM process actually started after the sign-in. In 12 of 134 earlier matches, the process started before the first sign-in in the group or shared its timestamp.

| Review | Research area | Status |
|---|---|---|
| 01 | [Endpoint, Web, Cloud & Active Directory](reviews/01/README.md) | [🟢 Published · 5 new rules](validation/review/README.md) |
| 02 | Kubernetes & Previous Chapters | Planned |
| 03 | Network & Previous Chapters | Planned |
| 04 | Malware, Forensics & Previous Chapters | Planned |

[How I review the evidence](reviews/README.md) · [Change history](CHANGELOG.md)

## Detection Engineering Coverage

**23 detection rules · 5/8 chapters · 1/4 reviews**

The chapters contain 18 detections. Review 01 adds five experimental correlations that use a [normalized input stream](validation/review/README.md#input-contract). Each rule has KQL, ES|QL and Sigma files. I count each rule once across formats and versions.

## Validation

**16 December 2026 · [Detection Engineering Update — Rule Validation & Improvements](validation/2026-12-16/README.md)**

I tested the current 23 KQL and 23 ES|QL queries with synthetic events. One Elastic correlation linked a WAF detection to an HTTP 206 response for a ZIP file. I changed [COR-002](08-cross-domain-correlation/detections/AOF-COR-002/tuned/elastic.esql) to classify each event before grouping. On 23 additional cases, the revised query kept all seven expected groups and removed eight extras.

All **46 native queries** now have passing lab results. The [Sigma tests](validation/2026-12-16/README.md#sigma-portability) explain which mappings and checks are needed. A representative benign baseline and live alert delivery still need testing.

[Check the results for each rule](validation/README.md) · [Compare original and tuned detections](validation/tuning/README.md)

## Dataset and attribution

[Simulation replay](https://www.agenticir.si/embeds/artex-mizan-replay.html) · [Dataset v1.0.0](https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain)

Dataset by Renzon Cruz, Agentic Incident Response (2026), AIR-DS-2026-001, ARTEX vs Mizan Chain. Derived evidence summaries are shared with attribution under [CC BY-NC 4.0](https://creativecommons.org/licenses/by-nc/4.0/). The chapters include aggregate results and selected fields from the simulation. The full log exports stay outside this repository.
