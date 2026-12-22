# ARTEX Detection Engineering

**An eight-part defensive research series by ShanHolo**

<picture>
  <source media="(max-width: 640px)" srcset="assets/artex-method-mobile.png">
  <img src="assets/artex-method.png" width="100%" alt="Correlate Mizan Chain logs from IIS, Azure, Microsoft Entra ID, Windows, Linux, Kubernetes and Zeek. Compare event and ingestion times with disk and memory snapshots. Test detection rules in KQL, ES|QL and Sigma and scan files with 10 YARA signatures.">
</picture>

After reading Renzon Cruz’s [Inside Mizan Chain: The Fintech I Built for ARTEX to Attack (Part 1)](https://agenticir.si/research/artex-vs-mizan-chain), I wondered how much of the simulated intrusion I could reconstruct from the logs alone. What would I have spotted? What would I have missed?

I started this **personal, not-for-profit project** to learn from others and collaborate with the cybersecurity community. I’ve shared each detection in **KQL for Microsoft Sentinel**, **ES|QL for Elastic** and **Sigma** so you can test it and adapt it to your environment.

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
| 05 | [Kubernetes Detection](05-kubernetes-detection/README.md) | [🟢 Published](validation/ch05/README.md) |
| 06 | [Network Detection](06-network-detection/README.md) | [🟢 Published](validation/ch06/README.md) |
| 07 | [Malware & Forensic Research](07-malware-forensic-research/README.md) | [🟢 Published](validation/ch07/README.md) |
| 08 | [Cross-Domain Correlation](08-cross-domain-correlation/README.md) | [🟢 Published](validation/ch08/README.md) |

Select a chapter to read the investigation or its status to see the validation results. I moved Cross-Domain Correlation to the end of the series so readers can follow the evidence from each source first. Chapter 08 contains the two original cross-domain correlations.

## Cross-Chapter Detection Reviews

When a new source changes how I read earlier evidence, I revisit the relevant rules. [Review 01](reviews/01/README.md) compared cloud sign-ins with processes on the VM. In [Review 02](reviews/02/README.md), I followed four Pod UIDs to the node. Defender recorded each mount process before the scheduler binding. Linux audit placed all four after it.

In [Review 03](reviews/03/README.md), I followed the same requests across sensors. One POST reached the server just before a shell started, even though its IIS timestamp placed it later. The review also examines replication, certificate enrollment and Kubernetes Secret reads.

In [Review 04](reviews/04/README.md), I followed two uploads from the network to execution, checked which versions of eight tools ran and revisited the timeline of an ASP.NET handler that had five versions across the exercise.

**[Review 05 · What the Logs Showed and What ARTEX Confirmed](reviews/05/README.md)**

When Renzon Cruz released [Part 2](https://www.agenticir.si/research/artex-vs-mizan-chain-part-2) and [dataset v1.1.0](https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain), I went back to the original defender logs. Review 03 followed certificate request 9 to issuance. Which certificate actually led to a Kerberos ticket? **Request 12.** Its first authentication attempt failed.

I also revisited two Azure Run Command operations on the domain controller and checked which of two new application credentials appeared in subsequent sign-ins.

| Review | Research area | Status |
|---|---|---|
| 01 | [Endpoint, Web, Cloud & Active Directory](reviews/01/README.md) | [🟢 Published · 5 new rules](validation/review/README.md) |
| 02 | [Kubernetes & Previous Chapters](reviews/02/README.md) | [🟢 Published · 2 new rules](validation/review02/README.md) |
| 03 | [Network & Previous Chapters](reviews/03/README.md) | [🟢 Published · 3 new rules](validation/review03/README.md) |
| 04 | [Malware, Forensics & Previous Chapters](reviews/04/README.md) | [🟢 Published · 4 new rules](validation/review04/README.md) |
| 05 | [What the Logs Showed and What ARTEX Confirmed](reviews/05/README.md) | [🟢 Published · 3 experimental correlations](validation/review05/README.md) |

[How I review the evidence](reviews/README.md) · [Change history](CHANGELOG.md)

## Detection Engineering Coverage

**8 chapters · 5 published reviews · 45 detections · 10 YARA signatures**

The eight chapters contain **28 detections**. Reviews 01–05 add **17 correlations**, including the three experimental rules in [Review 05](reviews/05/README.md). Each detection counts once across KQL, ES|QL and Sigma. The [YARA signatures](07-malware-forensic-research/yara/artex-web01.yar) scan files and are counted separately.

See how I prepared the evidence for [Review 01](validation/review/README.md#input-contract), [Review 02](validation/review02/README.md#input-contract), [Review 03](validation/review03/README.md#input-contract), [Review 04](validation/review04/README.md#input-contract) and [Review 05](validation/review05/README.md#input-contract).

## Validation

**45 KQL and 45 ES|QL queries passed their synthetic tests** across five runs in the Microsoft Kusto Emulator and Elasticsearch 9.6.0. The latest run covered the three new correlations.

- **22 December 2026** · [Review 05](validation/review05/README.md). Offline replay linked two VM operations, one certificate request and one application credential. In a separate [synthetic test](validation/review05/native/README.md), both engines returned the eight expected groups per rule. Use the [Review 05 Sigma adapter](validation/review05/engine/sigma.md) to preserve event order, unique records and time limits.
- **18 December 2026** · [Chapter 07 and Review 04](validation/ch07/native/README.md). Both engines returned the expected records for seven new detections. The [YARA checks](validation/ch07/yara.md) matched 18 upload paths with 12 distinct hashes. None of the 52 synthetic inputs or 289 reference files matched.
- **18 December 2026** · [Chapter 06 and Review 03](validation/ch06/native/README.md). Both engines returned the expected records for the three network rules and three correlations. The [Sigma checks](validation/ch06/engine/README.md) explain why the correlations require hand-written KQL and extra grouping checks.
- **18 December 2026** · [Chapter 05 and Review 02](validation/ch05/native/README.md). Both engines returned the expected records for the six new rules. The tests cover duplicate events, request identities and timing boundaries.
- **16 December 2026** · [Results for the first 23 rules](validation/2026-12-16/README.md), including the [COR-002 correction](validation/2026-12-16/README.md#cor-002-regression).

The [earlier Sigma mappings](validation/2026-12-16/README.md#sigma-portability) and [Kubernetes conversion checks](validation/ch05/engine/README.md) explain where extra processing is required. A representative benign baseline and live alert delivery still need testing.

[Check the results for each rule](validation/README.md) · [Compare original and tuned detections](validation/tuning/README.md)

## AI & LLM Evaluation Benchmark

The v2.0 benchmark covers the original 42 detections across eight chapters and Reviews 01–04. It asks a practical question.

**If an AI agent can carry out an intrusion, how well can another AI agent investigate it?**

I built the [ARTEX Detection Engineering Benchmark](https://huggingface.co/datasets/ShanHolo/artex-detection-engineering-benchmark) so analysts and researchers can test how an AI assistant interprets queries, correlates events and draws conclusions from evidence.

[![From Mizan Chain evidence to 42 detection rules and 390 evaluation questions](assets/artex-benchmark.png)](https://huggingface.co/datasets/ShanHolo/artex-detection-engineering-benchmark)

[![Hugging Face · ARTEX Benchmark v2.0](assets/artex-hf-badge.png)](https://huggingface.co/datasets/ShanHolo/artex-detection-engineering-benchmark)

### Benchmark coverage

| Evaluation area | Questions | What does the assistant have to decide? |
|---|---:|---|
| Event matching | 290 | Which events meet the rule’s timing and grouping conditions? |
| Query interpretation | 84 | What does this KQL or ES\|QL query detect? |
| Incident investigation | 16 | Which conclusion or next action does the evidence support? |
| **Total** | **390** | |

### What difference can one millisecond make?

In [Review 02](reviews/02/README.md), I correlated pod creation, node binding and a mount process. The rule requires a span of **less than two seconds**. A span of 1,999 ms qualifies. At 2,000 ms, the same sequence falls outside the window. An approved deployment can also match. Can the assistant explain why a match alone doesn’t establish malicious intent?

### Explore the dataset

| Resource | Access |
|---|---|
| Hugging Face dataset | [Read the dataset card and scoring guide](https://huggingface.co/datasets/ShanHolo/artex-detection-engineering-benchmark) |
| Evaluation challenges | [Try the 390 questions](https://huggingface.co/datasets/ShanHolo/artex-detection-engineering-benchmark/viewer/challenges/test) |
| Reference answers | [Check the answers and explanations](https://huggingface.co/datasets/ShanHolo/artex-detection-engineering-benchmark/viewer/answers/test) |
| Dataset files | [Download the six Parquet tables](https://huggingface.co/datasets/ShanHolo/artex-detection-engineering-benchmark/tree/main/data) |

For a fair test, show the model only the question and its choices. Keep the answer key separate and use the [offline scoring script](https://huggingface.co/datasets/ShanHolo/artex-detection-engineering-benchmark/blob/main/tools/score.py) to compare results.

### Community participation

If you try the benchmark, I’d love to hear which model you tested, where it struggled and what you learned. [Share your results on GitHub Issues](https://github.com/ShanHolo/artex-detection-engineering/issues) and include a question ID so others can reproduce the example.

> [!NOTE]
> The benchmark measures multiple-choice decisions on controlled examples. It does not measure autonomous incident response or detection performance in production.

I’ve released this independent, non-commercial benchmark under [CC BY-NC 4.0](https://creativecommons.org/licenses/by-nc/4.0/). It builds on Renzon Cruz’s original research.

## Dataset and attribution

[Simulation replay](https://www.agenticir.si/embeds/artex-mizan-replay.html) · [Cruz’s dataset · original evidence v1.0.0 and update v1.1.0](https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain)

Dataset by Renzon Cruz, Agentic Incident Response (2026), AIR-DS-2026-001, ARTEX vs Mizan Chain. Derived evidence summaries are shared with attribution under [CC BY-NC 4.0](https://creativecommons.org/licenses/by-nc/4.0/). The chapters include aggregate results and selected fields from the simulation. The full log exports stay outside this repository.
