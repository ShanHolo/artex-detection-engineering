# ARTEX Detection Engineering

**An eight-part defensive research series by ShanHolo**

<picture>
  <source media="(max-width: 640px)" srcset="assets/artex-method-mobile.png">
  <img src="assets/artex-method.png" width="100%" alt="Correlate Mizan Chain logs from IIS, Azure and Entra. Compare event and ingestion times and test detection rules in KQL, ES|QL and Sigma.">
</picture>

After reading Renzon Cruz’s [Inside Mizan Chain: The Fintech I Built for ARTEX to Attack (Part 1)](https://agenticir.si/research/artex-vs-mizan-chain), I wondered how much of the simulated intrusion I could reconstruct from the logs alone. What would I have spotted? What would I have missed?

I started this **personal, not-for-profit project** to learn from others and collaborate with the cybersecurity community. I’ll share each detection in **KQL for Microsoft Sentinel**, **ES|QL for Elastic** and **Sigma** so you can test it and adapt it to your environment.

Thank you, Renzon ([@r3nzsec](https://x.com/r3nzsec)), for building Mizan Chain and sharing the dataset that made this series possible.

If you try a rule, I’d love to hear what it caught, what it missed or how you improved it. You’re welcome to open an issue or submit a pull request.

## Chapters

Chapter 01 starts with the customer portal that Cruz describes in [How it grew](https://agenticir.si/research/artex-vs-mizan-chain#how-it-grew).

| Chapter | Research area | Status |
|---|---|---|
| 01 | [Web Application Detection](01-web-application-detection/README.md) | [Lab results and Sigma adaptations](validation/ch01/RESULTS.md) |
| 02 | [Azure & Microsoft Entra ID Detection Engineering](02-cloud-detection-engineering/README.md) | [Lab results and Sigma adaptations](validation/ch02/RESULTS.md) |
| 03 | Active Directory Detection | Planned |
| 04 | Cross-Domain Correlation | Planned |
| 05 | Endpoint Detection | Planned |
| 06 | Kubernetes Detection | Planned |
| 07 | Network Detection | Planned |
| 08 | Malware & Forensic Research | Planned |

Each chapter distinguishes event time, ingestion time and alert time. I’ll also assess whether the available files or memory artifacts support a YARA rule.

## Featured finding

<picture>
  <source media="(max-width: 640px)" srcset="assets/artex-arrival-order-mobile.png">
  <img src="assets/artex-arrival-order.png" width="100%" alt="Of 344 successful Azure Run Command requests, Elastic ingested Success first for 150 (43.6%), Start first for 186 (54.1%) and both at the same timestamp for 8 (2.3%). In one example, Success arrived at 19:49:39 UTC and Start at 19:51:03 UTC, 84 seconds later.">
</picture>

[Azure Run Command timeline](02-cloud-detection-engineering/README.md#2-key-findings) · [How two Microsoft Entra ID role assignments produced four audit records](02-cloud-detection-engineering/README.md#3-technical-evidence)

<details>
<summary>Chapter 01 · One request, three ingestion delays</summary>

<picture>
  <source media="(max-width: 640px)" srcset="assets/artex-delays-mobile.png">
  <img src="assets/artex-delays.png" width="100%" alt="Mizan Chain, Chapter 01. From event time to Elastic ingestion for one web request, the WAF took 30 seconds, Application Gateway 40 seconds and IIS 44 seconds.">
</picture>

[See the timestamps in Chapter 01](01-web-application-detection/README.md#3-technical-evidence)

</details>

## Dataset and attribution

[Simulation replay](https://www.agenticir.si/embeds/artex-mizan-replay.html) · [Dataset v1.0.0](https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain)

Dataset by Renzon Cruz, Agentic Incident Response (2026), AIR-DS-2026-001, ARTEX vs Mizan Chain. Derived evidence summaries are shared with attribution under [CC BY-NC 4.0](https://creativecommons.org/licenses/by-nc/4.0/). Only aggregate observations are included here. The original logs stay with the data owner.
