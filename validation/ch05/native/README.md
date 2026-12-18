# Native results for chapter 05 and Review 02

**18 December 2026 · ShanHolo · 12 of 12 queries passed**

I ran the six hand-written KQL queries in the Microsoft Kusto Emulator and the six ES|QL queries in Elasticsearch 9.6.0. All six rules returned the expected records in both engines. The original query files and the labeled plan stayed unchanged.

[Chapter 05](../../../05-kubernetes-detection/README.md) · [Review 02](../../../reviews/02/README.md) · [Expected and observed rows](observed.json) · [Fixture plan](plan.json)

## Results by rule

| Rule | Signal | Expected | Kusto | Elastic |
|---|---|---:|---:|---:|
| AOF-K8S-001 | Successful service account Secret requests | 4 | 4 | 4 |
| AOF-K8S-002 | Forbidden service account Secret requests | 3 | 3 | 3 |
| AOF-K8S-003 | Cluster-wide Secret lists | 2 | 2 | 2 |
| AOF-K8S-004 | Pod creates requesting a direct Secret mount | 2 | 2 | 2 |
| AOF-COR-008 | Pod, binding and mount process | 6 | 6 | 6 |
| AOF-COR-009 | Managed identity sign-in and denied vault list | 4 | 4 | 4 |

Both engines processed the same 66 normalized Kubernetes events and 116 correlation records. The latter describe 24 Pod scenarios and 21 vault scenarios. The counts measure synthetic matches per rule. One cluster-wide request meets both K8S-001 and K8S-003. The same records appear in each engine.

## Timing, duplicates and authorized activity

- **Request identity.** The same audit ID in two clusters survived as two records. A repeated delivery in one cluster was collapsed by the input adapter. The test also checks the Elasticsearch document ID and concrete index on each API result.
- **Pod timing.** COR-008 kept a process recorded before the create and one tied with the binding. It rejected a tied or reversed API create and binding. A span of 1,999 ms passed. A span of 2,000 ms failed.
- **Vault timing.** COR-009 kept a 299,999 ms gap. It rejected 300,000 ms, equal timestamps and reversed order. Both rules kept a valid group across a fixed interval boundary. They counted exact duplicates once and discarded conflicting stages or reused record IDs.
- **Authorized activity.** Each rule also matched an intentionally approved example. These are behavioral detections. Review workload ownership and deployment intent before escalation. The examples cannot establish a production false-positive rate.

## Evidence and limits

I compared the columns, field values and types, UTC times, source identifiers and row multiplicity for each query. I normalized the order of the source ID sets and rows, then compared the shared fields between engines. No live SIEM, alert transport or production connector participated. This exercise used the hand-written queries. The [Sigma conversion limits](../engine/README.md) still apply.

The [simulation replay](../README.md) and [cross-source evidence](../../review02/README.md) use the original exports. The two native test instances received synthetic records only. The Pod identity and managed identity checks happen upstream of the normalized records used here.

## Test environment

| Component | Version or configuration |
|---|---|
| Kusto | Microsoft Kusto Emulator 1.0.9844.12291 · `2026.12.14.0641-2650-0b58667-master` · NetDefaultDB |
| Elasticsearch | Version 9.6.0 · build `652adcbb4f0ec11fa3948fb0a1a1192149dcc5cf` · one disposable node |
| Isolation | Separate Linux x86-64 QEMU guests. Loopback was the only network interface. |
| Client | Python 3.12.16 and PyYAML 6.0.2. The Elasticsearch guest raised the client timeout from 60 to 210 seconds for software emulation. The shared adapter kept its default. |
| Queries | Synthetic Kusto datatables were prefixed to the original text. Elastic used a temporary alias for each input pattern. Filtering, grouping and projections were unchanged. |

The disposable Elasticsearch node used `cluster.deprecation_indexing.enabled: false` to avoid unrelated data streams. The client required a completely empty cluster named `artex-synthetic-0304` before creating the two synthetic indices.

The result file records the input, source and submitted statement hashes. The verifier regenerates the source queries and inputs. It reconstructs all twelve statements and checks each execution hash. For the API queries the temporary index comes from the returned documents. For the aggregated results the corresponding index comes from the Elasticsearch creation log. The adapter derives each alias from that index’s random suffix.

## Verify the captured results

From the repository root with Python 3.11+ and PyYAML 6, run the command below. It checks the saved observations offline. The following section covers fresh engine runs.

```sh
python3 -B validation/ch05/native/verify_results.py
```

[Verification code](verify_results.py) · [Native runner](run.py)

## Prepare a fresh run

From the project root using Python 3.11+ with PyYAML 6, run the following command. The preparation step blocks socket creation.

```sh
python3 -B validation/ch05/native/run.py --dry-run | diff -u validation/ch05/native/plan.json -
```

[The plan](plan.json) pins the query, Kusto datatable and Elastic bulk hashes. It uses the two normalized tables in the [static checks](../engine/README.md). The fixtures contain no raw lab records. Exact event projections and multiplicities are checked independently of result order.

| Input | Rows | Rule | Expected matches per engine |
|---|---:|---|---:|
| Synthetic API audit | 66 | K8S-001 | 4 |
| Same batch | | K8S-002 | 3 |
| Same batch | | K8S-003 | 2 |
| Same batch | | K8S-004 | 2 |
| Synthetic normalized stages | 116 | COR-008 | 6 |
| Same batch | | COR-009 | 4 |

The audit adapter collapses an identical redelivery before either query runs. The same audit ID in two clusters remains distinct. Deliberately malformed rows exercise the engine guards. The plan includes approved activity that still matches, unsuccessful responses, wrong verbs and resources, a missing time, and one service account list matching both K8S-001 and K8S-003. Plan row IDs start at zero. Synthetic source lines start at one.

The 24 COR-008 and 21 COR-009 scenarios cover repeated evidence, conflicting stages, split identities, missing fields, time ties and exclusive boundaries. The host clock may precede the API clock in COR-008. The API create must precede its binding. The projected timestamp is the latest stage. COR-009 requires the sign-in before the denial. The two aggregates preserve source record IDs and the scope, device and link key.

The dry run checks hand labels against the local predicate and correlation models, including the mapped Sigma selections. It rejects 138 modified outputs across the two engines’ expected shapes. These are comparator checks, not 138 native query executions.

## Optional disposable engine comparison

Use only the [shared isolated lab](../../engine/native/README.md) with a fresh disposable instance. The Kusto adapter uses synthetic datatables. The Elastic adapter requires an empty, dedicated Elasticsearch 9.6.0 cluster with the expected name and creates two synthetic indices. It substitutes only their owned aliases for the input patterns. The plan’s stand-in for `_index` is resolved to the concrete index at comparison time. Single-source output must preserve both `_index` and `_id`. Native mode checks the complete plan before contacting either loopback service.

```sh
python3 -B validation/ch05/native/run.py --engine kql --confirm-disposable
python3 -B validation/ch05/native/run.py --engine esql --confirm-disposable
```

After a successful run the program prints the query hashes and expected and observed records. Record the disposable engine builds separately. No production connector, live notification channel or cloud workspace is used.

