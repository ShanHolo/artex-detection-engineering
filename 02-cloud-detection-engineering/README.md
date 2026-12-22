# Azure & Microsoft Entra ID Detection Engineering

**ARTEX Detection Engineering · Chapter 02/08**  
ShanHolo · Mizan Chain simulation · 6–7 December 2026 · UTC

## 1. Overview

**Why did Elastic see success before the start?**

At 19:50 UTC, the only record Elastic had received for one Run Command request on `WEB01` said `Success`. Where was the start?

In [How it grew](https://agenticir.si/research/artex-vs-mizan-chain#how-it-grew), Renzon Cruz describes how Mizan Chain grew into an Azure environment. I followed the trail from [the web portal](../01-web-application-detection/README.md) to the Azure activity and Microsoft Entra audit logs.

## 2. Key findings

For **150 of 344 successful requests (43.6%)**, Elastic ingested the result first. For 186, the start arrived first. The remaining eight pairs shared an ingestion timestamp.

<details>
<summary>Compare arrival order across all 344 successful requests</summary>

![Azure recorded a start at 19:43:37.270 and success at 19:44:09.490. Elastic ingested success at 19:49:39 and the start at 19:51:03. Of 344 pairs, 150 arrived in reverse order, 186 in order and 8 together.](figures/01-arrival-order.png)

</details>

## 3. Technical evidence

### Log evidence #01 · Azure Run Command activity

Three records from `WEB01` share a correlation ID. I sorted them by event time to reconstruct the operation, then checked when Elastic received each record.

![Azure recorded Start at 19:43:37.270, Accept at 19:43:37.442 and Success at 19:44:09.490 UTC. Elastic received Success at 19:49:39 and the two earlier records at 19:51:03.](figures/03-azure-run-command.png)

*Azure recorded success 32.22 seconds after the start. Elastic received success **84 seconds before** the start.*

<details>
<summary>Inspect the source fields and line numbers</summary>

I compared `@timestamp` with `event.ingested`. The field `azure.activitylogs.result_type` distinguishes the three states. AzureActivity preserves additional timestamp precision. The selected fields below come from the Azure and Elastic exports. Line numbers start at 1 after decompression.

**`AzureActivity.jsonl.gz` · line 4683**

```json
{
  "TimeGenerated": "2026-12-06T19:43:37.2707186Z",
  "OperationNameValue": "MICROSOFT.COMPUTE/VIRTUALMACHINES/RUNCOMMAND/ACTION",
  "ActivityStatusValue": "Start",
  "CorrelationId": "14061521-d4e0-4863-9d1c-448ea831c2bd"
}
```

**`AzureActivity.jsonl.gz` · line 4691**

```json
{
  "TimeGenerated": "2026-12-06T19:44:09.4902908Z",
  "OperationNameValue": "MICROSOFT.COMPUTE/VIRTUALMACHINES/RUNCOMMAND/ACTION",
  "ActivityStatusValue": "Success",
  "CorrelationId": "14061521-d4e0-4863-9d1c-448ea831c2bd"
}
```

**`logs-azure.activitylogs-mizan.ndjson.gz` · line 2229**

```json
{
  "@timestamp": "2026-12-06T19:44:09.490Z",
  "event": {
    "action": "MICROSOFT.COMPUTE/VIRTUALMACHINES/RUNCOMMAND/ACTION",
    "ingested": "2026-12-06T19:49:39Z"
  },
  "azure": {
    "correlation_id": "14061521-d4e0-4863-9d1c-448ea831c2bd",
    "resource": {
      "name": "WEB01"
    },
    "activitylogs": {
      "result_type": "Success"
    }
  }
}
```

**`logs-azure.activitylogs-mizan.ndjson.gz` · line 2236**

```json
{
  "@timestamp": "2026-12-06T19:43:37.442Z",
  "event": {
    "action": "MICROSOFT.COMPUTE/VIRTUALMACHINES/RUNCOMMAND/ACTION",
    "ingested": "2026-12-06T19:51:03Z"
  },
  "azure": {
    "correlation_id": "14061521-d4e0-4863-9d1c-448ea831c2bd",
    "resource": {
      "name": "WEB01"
    },
    "activitylogs": {
      "result_type": "Accept"
    }
  }
}
```

**`logs-azure.activitylogs-mizan.ndjson.gz` · line 2237**

```json
{
  "@timestamp": "2026-12-06T19:43:37.270Z",
  "event": {
    "action": "MICROSOFT.COMPUTE/VIRTUALMACHINES/RUNCOMMAND/ACTION",
    "ingested": "2026-12-06T19:51:03Z"
  },
  "azure": {
    "correlation_id": "14061521-d4e0-4863-9d1c-448ea831c2bd",
    "resource": {
      "name": "WEB01"
    },
    "activitylogs": {
      "result_type": "Start"
    }
  }
}
```

</details>

**What caught my attention?** At 19:50:00, a five-minute event-time search would have started at 19:45:00. It would have missed the 19:44:09.490 result, even though Elastic had received it just 21 seconds earlier.

**Detection rationale.** [AOF-CLD-001](detections/AOF-CLD-001/) matches the successful Azure operation independently. The later start adds context. Success in the control plane alone cannot establish what ran inside the VM.

<details>
<summary>Inspect the full Run Command counts</summary>

The 1,643 Run Command records cover **649 requests across 11 VMs**. At the end of the exercise, 344 had succeeded, 304 had failed and one was still open. That request failed at 01:17:18 UTC, outside the window.

</details>

### Log evidence #02 · Global Administrator role assignment

Core Directory recorded a Global Administrator grant for `helpdesk.temp@mizanchain.com`. Privileged Identity Management (PIM) then reported a permanent assignment outside PIM. Had the user received the same role twice?

![Core Directory recorded a Global Administrator grant for helpdesk.temp@mizanchain.com at 23:00:19 UTC. PIM issued a separate notice at 23:01:36 with a different correlation ID.](figures/04-entra-role-assignment.png)

*The **77.48 seconds** between the grant and the PIM notice measure the gap between two events. Each has its own ingestion delay.*

<details>
<summary>Inspect the source fields and line numbers</summary>

The figure uses `TimeGenerated`. I parsed `TargetResources`, matched `AADTenantId` and the target user ID, then compared `Role.TemplateId` with `RoleDefinitionOriginId`. The two `CorrelationId` values differ. I used the original audit `Id` to locate each record in Elastic. The JSON shows selected fields with one-based line numbers after decompression.

**`AuditLogs.jsonl.gz` · line 1346**

```json
{
  "TimeGenerated": "2026-12-06T23:00:19.2009463Z",
  "LoggedByService": "Core Directory",
  "OperationName": "Add member to role",
  "Result": "success",
  "CorrelationId": "4b83d95a-9714-4766-868c-19ce91a6e189",
  "Id": "Directory_4b83d95a-9714-4766-868c-19ce91a6e189_6KOL6_3879986"
}
```

**`AuditLogs.jsonl.gz` · line 1348**

```json
{
  "TimeGenerated": "2026-12-06T23:01:36.679246Z",
  "LoggedByService": "PIM",
  "OperationName": "Add member to role outside of PIM (permanent)",
  "Result": "success",
  "CorrelationId": "fe6973e7-529d-4f6a-99c7-e4d97cdc8e9a",
  "Id": "PIM_fe6973e7-529d-4f6a-99c7-e4d97cdc8e9a_074e3f93-4944-43f3-9f8d-6847e6bd7e04_134410716966792460"
}
```

**`logs-azure.auditlogs-mizan.ndjson.gz` · line 629**

```json
{
  "@timestamp": "2026-12-06T23:01:36.679Z",
  "event": {
    "ingested": "2026-12-06T23:08:50Z"
  },
  "azure": {
    "auditlogs": {
      "OperationName": "Add member to role outside of PIM (permanent)",
      "Id": "PIM_fe6973e7-529d-4f6a-99c7-e4d97cdc8e9a_074e3f93-4944-43f3-9f8d-6847e6bd7e04_134410716966792460"
    }
  }
}
```

**`logs-azure.auditlogs-mizan.ndjson.gz` · line 631**

```json
{
  "@timestamp": "2026-12-06T23:00:19.200Z",
  "event": {
    "ingested": "2026-12-06T23:02:56Z"
  },
  "azure": {
    "auditlogs": {
      "OperationName": "Add member to role",
      "Id": "Directory_4b83d95a-9714-4766-868c-19ce91a6e189_6KOL6_3879986"
    }
  }
}
```

</details>

**What caught my attention?** Two users received Global Administrator in the simulation. All four records had different correlation IDs. Matching the tenant, target user ID and role template linked each grant to one notice in the exercise window.

**Detection rationale.** [AOF-CLD-004](detections/AOF-CLD-004/) selects the successful PIM notice alone to avoid counting the grant twice. It covers permanent assignments outside PIM for any role.

<details>
<summary>Compare both assignments and the ingestion times of their PIM notices</summary>

![Two direct Global Administrator grants at 23:00:19 and 23:21:53. The corresponding PIM notices followed 77 and 65 seconds later. Elastic received those notices 511 and 510 seconds after the grants.](figures/02-role-pairs.png)

</details>

### Review 05 · Three outcomes worth separating

- **Vault access.** I matched the token identifier, workspace, application and principal across sign-ins and vault requests. The web VM completed one list and three reads. The Kubernetes node received HTTP 403. Both paths showed `ResultType=Success`. [Inspect the HTTP outcomes](../validation/review05/context.md).
- **Hybrid identity.** Cloud Sync entered quarantine before and after the on-premises reset. The first successful Entra sign-in afterwards was at 22:59:17. [Chapter 03](../03-active-directory-detection/README.md) explains why that leaves the synchronization time open.
- **Credential use.** Two of the three CLD-005 changes added credentials to the same application. Only the second key appeared in successful sign-ins before the replay cutoff. [COR-019](../reviews/05/README.md) uses the credential identifier to distinguish them.

## 4. Detection rules

### Tuned rules · Experimental

The counts below come from the offline replay and its post-processing. All 10 tuned queries returned the expected results in the [synthetic lab tests](../validation/2026-12-16/README.md). Section 5 reports the original query tests.

| Rule | Review output | Change | Tuned queries |
|---|---:|---|---|
| AOF-CLD-001 | 344 operations | Retain the source event ID for deduplication and a separate operation key for VM evidence. | [KQL](detections/AOF-CLD-001/tuned/sentinel.kql) · [ES\|QL](detections/AOF-CLD-001/tuned/elastic.esql) · [Sigma](detections/AOF-CLD-001/tuned/sigma.yml) |
| AOF-CLD-002 | 9 groups | Preserve the two-VM threshold, caller coverage and operation references. Review single-VM exceptions separately. | [KQL](detections/AOF-CLD-002/tuned/sentinel.kql) · [ES\|QL](detections/AOF-CLD-002/tuned/elastic.esql) · [Sigma](detections/AOF-CLD-002/tuned/sigma.yml) |
| AOF-CLD-003 | 28 events | Distinguish account SAS, service SAS and key listing activity. Keep caller and resource context. | [KQL](detections/AOF-CLD-003/tuned/sentinel.kql) · [ES\|QL](detections/AOF-CLD-003/tuned/elastic.esql) · [Sigma](detections/AOF-CLD-003/tuned/sigma.yml) |
| AOF-CLD-004 | 2 review items | Keep both notices. Link two provisional grants only after checking structured role and user data. | [KQL](detections/AOF-CLD-004/tuned/sentinel.kql) · [ES\|QL](detections/AOF-CLD-004/tuned/elastic.esql) · [Sigma](detections/AOF-CLD-004/tuned/sigma.yml) |
| AOF-CLD-005 | 3 changes | Normalize outer whitespace. Identify the directory application object where unambiguous. | [KQL](detections/AOF-CLD-005/tuned/sentinel.kql) · [ES\|QL](detections/AOF-CLD-005/tuned/elastic.esql) · [Sigma](detections/AOF-CLD-005/tuned/sigma.yml) |

[Azure tests](../validation/tuning/ch02-azure/README.md) · [Entra tests](../validation/tuning/ch02-identity/README.md) · [Schedule simulation](../validation/tuning/README.md#late-arrivals) · [Validation overview](../validation/tuning/README.md)

For CLD-001 I tested a [23-minute search every five minutes](detections/AOF-CLD-001/tuned/elastic-schedule.json). All 300 simulated schedules recovered the 344 operations even with 60 seconds of added delay. This is a lab setting. Measure local delays and deduplicate by source index and document ID.

**What happened inside the VM?** The [optional process check](../validation/tuning/ch02-azure/README.md#optional-vm-context) matched a Run Command shell to each of the 344 successful operations. Two accepted requests on [web01 and dc01](../validation/ch04/guest.md) also had a shell start before Azure reported failure. Each failure minute contained only one VM. I kept these two review items separate from the nine groups. The check uses Sysmon and full operation histories, including one result after the exercise. A process start alone cannot establish script completion.

For CLD-004, ES|QL returned three synthetic candidates. The strict Sigma selector retained only the notice on the flat records. After I linked the structured targets by tenant, audit ID and correlation ID, the model matched KQL’s two results, one notice and one provisional grant. Verify the role template on the user target before pairing grants and notices.

### Original queries · Lab reference

| ID | Signal | Exercise matches | Queries |
|---|---|---:|---|
| AOF-CLD-001 | Successful VM Run Command action | 344 events | [KQL](detections/AOF-CLD-001/sentinel.kql) · [ES\|QL](detections/AOF-CLD-001/elastic.esql) · [Sigma](detections/AOF-CLD-001/sigma.yml) |
| AOF-CLD-002 | Failures on at least two VMs in one subscription and UTC minute | 9 groups | [KQL](detections/AOF-CLD-002/sentinel.kql) · [ES\|QL](detections/AOF-CLD-002/elastic.esql) · [Sigma](detections/AOF-CLD-002/sigma.yml) |
| AOF-CLD-003 | Successful storage SAS or key listing operation | 28 events | [KQL](detections/AOF-CLD-003/sentinel.kql) · [ES\|QL](detections/AOF-CLD-003/elastic.esql) · [Sigma](detections/AOF-CLD-003/sigma.yml) |
| AOF-CLD-004 | Permanent role assignment outside PIM | 2 notices | [KQL](detections/AOF-CLD-004/sentinel.kql) · [ES\|QL](detections/AOF-CLD-004/elastic.esql) · [Sigma](detections/AOF-CLD-004/sigma.yml) |
| AOF-CLD-005 | Application certificate or secret management | 3 events | [KQL](detections/AOF-CLD-005/sentinel.kql) · [ES\|QL](detections/AOF-CLD-005/elastic.esql) · [Sigma](detections/AOF-CLD-005/sigma.yml) |

Check the caller, resource owner and approved maintenance before escalating. I found no file or memory artifact in these four log exports that would support a meaningful YARA rule.

## 5. Validation

**Timing.** In the replay, **314 of 344** success records reached Elastic more than five minutes after the event. The five-minute example uses recorded timestamps. Actual alert delivery remains unmeasured.

**Before the exercise.** All five signals appeared in at least one export. The Run Command rule matched 475 Azure records and 597 in Elastic. The outside-PIM rule matched once in each export. The exports overlap and cover different periods. A known-benign sample is still needed to evaluate allowlisting.

**Lab tests.** The local replay found the same matching events in Azure and Elastic. All ten native queries passed **52 synthetic cases** in the Kusto emulator and Elasticsearch. The Sigma conversions needed extra work.

One invisible character mattered. All three Entra events for rule 005 ended with a space in the operation name. A case-insensitive exact match missed all three until I trimmed the field. The Kusto converter also needed a manual aggregation for rule 002.

[Lab results and Sigma adaptations](../validation/ch02/RESULTS.md) · [Evidence, field mappings and limitations](VALIDATION.md) · [Reproduce the tests](../validation/ch02/README.md)

## 6. MITRE ATT&CK and sources

For investigation, I mapped the VM activity to [Cloud Administration Command](https://attack.mitre.org/techniques/T1651/), the grants to [Additional Cloud Roles](https://attack.mitre.org/techniques/T1098/003/) and the application changes to [Additional Cloud Credentials](https://attack.mitre.org/techniques/T1098/001/). These mappings describe possible behaviors. The storage events alone show no subsequent use of a key or SAS.

Thank you to Renzon Cruz for building Mizan Chain and sharing [AIR-DS-2026-001 v1.0.0](https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain) under [CC BY-NC 4.0](https://creativecommons.org/licenses/by-nc/4.0/). I selected and formatted fields from the simulation logs for the evidence figures. This chapter is part of my independent, not-for-profit learning project.

[Previous · Web Application Detection](../01-web-application-detection/README.md) · [Series index](../README.md) · [Next · Active Directory Detection](../03-active-directory-detection/README.md)
