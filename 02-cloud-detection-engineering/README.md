# Azure & Microsoft Entra ID Detection Engineering

**ARTEX Detection Engineering · Chapter 02/08**  
ShanHolo · Mizan Chain simulation · 6–7 December 2026 · UTC

## 1. Overview

**Why did Elastic see success before the start?**

The first Azure Run Command record I saw in Elastic said `Success`. The matching `Start` arrived **84 seconds later**. I wanted to know how often a detection that waited for the start record would have to look back for the result.

In [How it grew](https://agenticir.si/research/artex-vs-mizan-chain#how-it-grew), Renzon Cruz describes how Mizan Chain grew into an Azure environment. I followed the trail from [the web portal](../01-web-application-detection/README.md) to the Azure activity and Microsoft Entra audit logs.

## 2. Key findings

![Azure recorded a start at 19:43:37.270 and success at 19:44:09.490. Elastic ingested success at 19:49:39 and the start at 19:51:03. Of 344 pairs, 150 arrived in reverse order, 186 in order and 8 together.](figures/01-arrival-order.png)

For **150 of 344 successful requests (43.6%)**, Elastic ingested the result first. I matched the records by correlation ID and ordered them by event time. The success rule can fire on the result alone. A later start record can supply context.

A five-minute lookback would also be risky here. **314 of 344** success records reached Elastic more than five minutes after the event. Measure the delay in your own environment, allow overlapping searches and deduplicate matches. These timestamps tell us when Elastic received the records. Alert delivery time remains unknown.

## 3. Technical evidence

The 1,643 Run Command records cover **649 requests across 11 VMs**. At the end of the exercise, 344 had succeeded, 304 had failed and one was still open. That request failed at 01:17:18 UTC, outside the window. A successful Azure operation alone cannot establish what ran inside the guest.

In Entra, the counting problem changed. Two users received Global Administrator in the simulation. Each assignment generated a direct grant and a separate Privileged Identity Management (PIM) notice. **All four records had different correlation IDs.**

![Two direct Global Administrator grants at 23:00:19 and 23:21:53. The corresponding PIM notices followed 77 and 65 seconds later. Elastic received those notices 511 and 510 seconds after the grants.](figures/02-role-pairs.png)

I paired each grant with its notice using the tenant, recipient and role template. Each combination had a single pair in this window. Rule 004 selects the notice alone and covers any role.

## 4. Detection rules

| ID | Signal | Exercise matches | Queries |
|---|---|---:|---|
| 001 | Successful VM Run Command action | 344 events | [KQL](detections/AOF-CLD-001/sentinel.kql) · [ES\|QL](detections/AOF-CLD-001/elastic.esql) · [Sigma](detections/AOF-CLD-001/sigma.yml) |
| 002 | Failures on at least two VMs in one subscription and UTC minute | 9 groups | [KQL](detections/AOF-CLD-002/sentinel.kql) · [ES\|QL](detections/AOF-CLD-002/elastic.esql) · [Sigma](detections/AOF-CLD-002/sigma.yml) |
| 003 | Successful storage SAS or key listing operation | 28 events | [KQL](detections/AOF-CLD-003/sentinel.kql) · [ES\|QL](detections/AOF-CLD-003/elastic.esql) · [Sigma](detections/AOF-CLD-003/sigma.yml) |
| 004 | Permanent role assignment outside PIM | 2 notices | [KQL](detections/AOF-CLD-004/sentinel.kql) · [ES\|QL](detections/AOF-CLD-004/elastic.esql) · [Sigma](detections/AOF-CLD-004/sigma.yml) |
| 005 | Application certificate or secret management | 3 events | [KQL](detections/AOF-CLD-005/sentinel.kql) · [ES\|QL](detections/AOF-CLD-005/elastic.esql) · [Sigma](detections/AOF-CLD-005/sigma.yml) |

All five signals also appeared before the exercise in at least one export. Check the caller, resource owner and approved maintenance before escalating. I found no file or memory artifact in these four log exports that would support a meaningful YARA rule.

## 5. Validation

The local replay found the same matching events in Azure and Elastic. All ten native queries passed **52 synthetic cases** in the Kusto emulator and Elasticsearch. The Sigma conversions needed extra work.

One invisible character mattered. All three Entra events for rule 005 ended with a space in the operation name. A case-insensitive exact match missed all three until I trimmed the field. The Kusto converter also needed a manual aggregation for rule 002.

[Lab results and Sigma adaptations](../validation/ch02/RESULTS.md) · [Evidence, field mappings and limitations](VALIDATION.md) · [Reproduce the tests](../validation/ch02/README.md)

## 6. MITRE ATT&CK and sources

For investigation, I mapped the VM activity to [Cloud Administration Command](https://attack.mitre.org/techniques/T1651/), the grants to [Additional Cloud Roles](https://attack.mitre.org/techniques/T1098/003/) and the application changes to [Additional Cloud Credentials](https://attack.mitre.org/techniques/T1098/001/). These mappings describe possible behaviors. The storage events alone show no subsequent use of a key or SAS.

Thank you to Renzon Cruz for building Mizan Chain and sharing [AIR-DS-2026-001 v1.0.0](https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain) under [CC BY-NC 4.0](https://creativecommons.org/licenses/by-nc/4.0/). This chapter is part of my independent, not-for-profit learning project.

[Previous · Web Application Detection](../01-web-application-detection/README.md) · [Series index](../README.md) · Next chapter planned for Active Directory detection.
