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
| 03 | [Active Directory Detection](03-active-directory-detection/README.md) | [Lab results and Sigma adaptations](validation/ch03/README.md) |
| 04 | [Cross-Domain Correlation](04-cross-domain-correlation/README.md) | [Lab results and Sigma adaptations](validation/ch04/README.md) |
| 05 | [Endpoint Detection](05-endpoint-detection/README.md) | [Lab results and Sigma adaptations](validation/ch05/README.md) |
| 06 | Kubernetes Detection | Planned |
| 07 | Network Detection | Planned |
| 08 | Malware & Forensic Research | Planned |

Each chapter distinguishes event time, ingestion time and alert time. I’ll also assess whether the available files or memory artifacts support a YARA rule.

## Validation

The series now covers **18 detections**. All 26 original queries in chapters 01–04 passed lab tests on synthetic data. The 13 tuned versions and the five new endpoint detections passed offline checks. Native engine tests for these versions are pending.

[Check the results for each rule](validation/README.md) · [Compare original and tuned detections](validation/tuning/README.md)

## Dataset and attribution

[Simulation replay](https://www.agenticir.si/embeds/artex-mizan-replay.html) · [Dataset v1.0.0](https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain)

Dataset by Renzon Cruz, Agentic Incident Response (2026), AIR-DS-2026-001, ARTEX vs Mizan Chain. Derived evidence summaries are shared with attribution under [CC BY-NC 4.0](https://creativecommons.org/licenses/by-nc/4.0/). The chapters include aggregate results and selected fields from the simulation. The full log exports stay outside this repository.
