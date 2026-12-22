# Review 05 · Evidence and validation

[Article](../../reviews/05/README.md) · [Original baseline](https://github.com/ShanHolo/artex-detection-engineering/tree/f151f50f19a348f0eb2219b7142bbce02792b959) · [Offline results](replay.json) · [Native tests](native/README.md) · [Sigma conversion](engine/sigma.md)

**What changed.** [Renzon Cruz’s Part 2](https://www.agenticir.si/research/artex-vs-mizan-chain-part-2) and [AIR-DS-2026-001 v1.1.0](https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain) prompted this review. The case checks below read the original v1.0.0 defender exports. I used the published analysis for the agent-side perspective. I did not replay the new ARTEX archives. The benchmark on Hugging Face stays tied to its original 42-rule scope.

## Replay results

| Rule | Earlier unit retained | New unit | Rows entering correlation | Complete groups |
|---|---|---|---:|---:|
| [COR-017](ad.md) | 3 failed right checks, one linked by COR-010 | VM operation overlapping successful replication access | 6 | 2 |
| [COR-018](ad.md) | 4 distinct CA requests | Request with a successful type 16 ticket | 5 | 1 |
| [COR-019](cloud.md) | 3 audit changes across 2 applications | Added password credential with an observed sign-in | 3 | 1 |

The earlier rule files and their results are unchanged. The new rules count different things, so a net change in matched events would have no common denominator. The two operations and two confirmed uses are investigative leads. Do not count them as four separate incidents.

[Web transfers](web.md) · [Cloud Sync and Key Vault](context.md) · [Kubernetes](k8s.md)

## Input contract

Use the [directory](ad.py) and [cloud](cloud.py) adapters to prepare the case data. Replace the lab inventory and identifiers for local deployments. The three languages use the same normalized event model as [Review 04](../review04/README.md#input-contract). Sending unprocessed SecurityEvent or AuditLogs rows directly to these queries will not work.

| Stream | Device and link | Required stage order | Strict time span |
|---|---|---|---|
| `dcrepl` | Controller and full VM operation key | `command`, `process`, `replication` | < 120 s |
| `cert` | CA host and certificate request key | `issued`, `ticket` | < 1 h |
| `appkey` | Application and tenant-scoped credential key | `added`, `used` | < 1 h |

- Use `ArtexEvidence_CL` in Kusto, `artex-evidence-*` in Elastic, or Sigma product `artex` and service `evidence`. Supply single-valued, nonblank, trimmed, case-sensitive strings for `Scope`, `Device`, `LinkId`, `RecordId`, `Stream` and `Stage`. Map them as keywords in Elastic. Use a positive UTC epoch millisecond integer for `EventMs`.
- Partition by tenant or exercise in `Scope`. Build stable source-qualified record IDs. Reconcile the full VM lifecycle and reject overlapping matches before producing an operation. Resolve CA identity before comparing serials. For applications, compare the password key delta and verify the tenant, client, service principal and credential ID. Preserve unresolved evidence separately.
- Select the earliest qualifying use in the source adapter. Require one distinct row per stage, distinct source IDs and nondecreasing millisecond times. Match exact repeats once. Reject conflicting stage rows. A tie is allowed at this precision after source ordering has been checked.
- The time bounds are proposed hunting windows. Keep complete keys across overlapping searches and update existing matches on late delivery. Recompute the first-use selection if an earlier event arrives. Partition complete groups before Elastic’s 10,000-row cap. Record ingestion and notification time separately. `TimeGenerated` in query output is the final stage’s event time.
- Sigma `temporal` selectors need the same additional checks for order, cardinality, duplicate handling and the exclusive upper boundary. The YAML alone cannot guarantee equivalence across backends.

## What was tested

The [208 synthetic rows](fixtures.json) include authorized behavior, repeated delivery, absent or conflicting stages, swapped order, tied times, separate scopes, field reuse and values immediately inside and outside each window. [The offline checker](check.py) compares a Python model reading the Sigma selections with an independent SQLite grouping model and the labeled keys. Each returned eight expected groups per rule. It also checks selected clauses in all six reviewed queries and the ten YAML documents. [Saved checks](synthetic.json) include source hashes.

The [20 directory tests](test_ad.py) and [12 application and portal tests](test_cloud.py) cover source preparation and counting. The [native plan](native/plan.json) includes a separate comparator test with 31 invalid result variants. The [saved engine results](native/observed.json) contain eight groups per rule in both Kusto and Elasticsearch. The [verifier](native/verify_results.py) compares grouping keys, timestamps, source record IDs and row multiplicities.

All ten Sigma documents passed the schema checks. I also tested [conversion on both backends](engine/sigma.md). Both engines matched all seven selectors. The standard Kusto backend cannot generate the three temporal correlations. The standard ES|QL queries returned 16 extra groups and missed three on these examples. The [project adapter](engine/render.py) reproduced all six tested queries byte for byte.

**Operational limits.** Routine replication, approved enrollment and authorized secret rotation can match. This exercise cannot estimate a production false-positive rate. It does not measure live alert delivery.

## Reproduce the checks

Use Python 3.11+, PyYAML 6 and SQLite. Run from the repository root. Static and synthetic checks require no raw data.

```sh
R=validation/review05
python3 -B "$R/test_ad.py"
python3 -B "$R/test_cloud.py"
python3 -B "$R/check.py" | diff -u "$R/synthetic.json" -
python3 -B "$R/native/run.py" --dry-run | diff -u "$R/native/plan.json" -
python3 -B "$R/native/verify_results.py"
python3 -B "$R/engine/render.py" | diff -u "$R/engine/rendered.json" -
python3 -B "$R/engine/test_render.py"
```

For the remaining checks, follow the [Sigma and language tests](engine/sigma.md#reproduce-the-checks) and [disposable lab procedure](native/README.md#run-in-disposable-labs).

For offline replay, set `DATASET` to the extracted dataset root. Keep the optional per-event files private. The scripts verify the compressed source digests before reading them. The original comparison interval runs from 6 December 2026 18:46:01 UTC inclusive to 7 December 00:05:04 exclusive. The CA and Cloud Sync checks use earlier context. Later Pod observations are reported separately. Cruz dates the last lab request to 00:01:15 and the task close to 00:09:23. The later reporting session falls outside this replay.

```sh
R=validation/review05
PRIVATE=$(mktemp -d)
python3 -B "$R/ad.py" --dataset "$DATASET" --facts "$PRIVATE/ad.json" | diff -u "$R/ad.json" -
python3 -B "$R/cloud.py" --dataset "$DATASET" --facts "$PRIVATE/cloud.json" | diff -u "$R/cloud-results.json" -
python3 -B "$R/check.py" --facts "$PRIVATE/ad.json" "$PRIVATE/cloud.json" | diff -u "$R/replay.json" -
for name in web context k8s
do
    python3 -B "$R/$name.py" --dataset "$DATASET" | diff -u "$R/$name.json" -
done
```

[Dataset and attribution](../../README.md#dataset-and-attribution)
