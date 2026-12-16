# Review 01 · Reproduce the five correlations

[Article and queries](../../reviews/01/README.md) · [Results](results.json) · [Synthetic controls](checks.json) · [Engine reports](engine/README.md)

## What I tested

I replayed the same simulation used in chapters 01–04 and 08. The adapters check source exports against their manifests and construct candidate sequences. The local evaluator reads the stage selectors and ordering from the Sigma files. A separate SQLite model compares the resulting group keys and times.

| Rule | Strict span | Unit and reference set | Matches | Source checks |
|---|---:|---|---:|---|
| COR-003 | < 3 h | 346 accepted operations with a unique guest shell | 2 | [Azure and Sysmon](cloud.md) |
| COR-004 | < 5 min | 190 IIS shell starts before path and worker checks | 9 | [IIS and endpoint](portal.md) |
| COR-005 | < 60 s | 3 failed directory checks | 1 | [Network logon and process](directory.md) |
| COR-006 | < 60 s | 4 distinct certificate requests | 1 | [Receipt and issuance](directory.md) |
| COR-007 | < 5 min | 344 successful operations with a guest shell | 183 | [Identity and VM](cloud.md) |

These are lab windows. COR-003 allows enough time for the observed late outcome on `dc01`. The two shorter AD windows are deliberately restrictive. There is no independent labeled baseline to estimate precision or recall.

**221 offline controls.** The five rule suites cover 154 sequence cases. Another 67 checks test cloud identity, file paths, worker identity, network ownership, session keys and certificate linkage. The sequence cases include exact boundary times, ties, conflicting stages, duplicates, isolation by scope, reversed delivery and a late first stage. Each rule also matched an authorized example with the same evidence pattern. Use owner, scope and change records when reviewing a match. No blanket exclusions are enabled.

**Language checks.** All five KQL files passed type analysis, all five ES|QL files parsed, and all 22 Sigma documents passed schema and parsing checks. These are five correlations and 17 supporting selectors. Both stock pySigma converters rejected ordered correlation. Use the hand-written queries or a compatible Sigma backend with the controls below.

**Native results.** All ten hand-written queries matched their expected groups on the [two synthetic batches](native/README.md). A separate adapter applied the Sigma selectors with the key, time and identity checks below. It matched the expected outcomes in 291 scenarios. Live alert delivery remains untested.

## Input contract

These queries read a **normalized stream**. Map the source fields with the [cloud](cloud.py), [IIS](portal.py) and [directory](directory.py) adapters before using them. The adapters target this specific lab. A live deployment needs the environment's site and asset mappings, event keys, identity scope and a processor for late input. Sending unrelated raw exports straight to these queries will not reproduce the results.

Use `ArtexEvidence_CL` in Sentinel or `artex-evidence-*` in Elastic. For Sigma, map product `artex` and service `evidence` to this stream. Map timestamps from `EventMs` to the backend event clock. Ingest unique source events in their own evidence context. Use the dedicated source ID within each candidate to collapse exact repeated reads.

| Field | Kusto / Elastic | Meaning |
|---|---|---|
| Scope | string / keyword | Isolated exercise or organization. Use one trusted scope per adapter run |
| Stream | string / keyword | guest, portal, directory, certificate or identity |
| Device | string / keyword | Source endpoint after verified mapping |
| LinkId | string / keyword | SHA-256 of the stable per-case key, scoped by stream, organization and device |
| Stage | string / keyword | One observed step listed in the [catalog](catalog.py) |
| EventMs | long / long | UTC event time, Unix milliseconds, truncated |
| RecordId | string / keyword | Source-scoped event reference. Line numbers apply to the pinned exports only |

The same source record may supply context for more than one candidate. For each rule, keep exactly one distinct record per stage within the group. Reject incomplete keys, reused record IDs, conflicting steps, ties and the exact upper time limit. Sigma temporal ordering alone can be less restrictive. Apply [the same checks](run.py) when counting backend results. The local interpreter implements only these five Sigma definitions.

Use event time to order stages. Keep ingestion and alert delivery timestamps separate. Revisit complete candidate histories when a result arrives late. Update one review item per rule, scope, device and link ID. Split large ES|QL searches by complete candidate keys before the 10,000-row cap. Partial sequences can change a result. For joint reporting on COR-001 and COR-007, compare resource ID and correlation ID within the same tenant using the source adapter.

## Reproduce

From the repository root with Python 3.11+ and PyYAML 6, run the checks below. Set `DATASET` to the extracted [AIR-DS-2026-001 v1.0.0](../../README.md#dataset-and-attribution) directory. Only the first command operates without the dataset. Keep the temporary evidence and individual findings private.

```sh
python3 -B validation/review/check.py
WORK="$(mktemp -d)"
python3 -B validation/review/run.py --dataset "$DATASET" --verify --export "$WORK/evidence.jsonl"
python3 -B validation/review/check.py --events "$WORK/evidence.jsonl"
python3 -B validation/review/run.py --events "$WORK/evidence.jsonl" --findings
```

The exercise starts at 18:46:01 UTC on 6 December 2026 and ends just before 00:05:04 on 7 December. For the Azure cohort I also read later outcomes for starts in the exercise. Hash verification and the scope restrictions help keep the replay reproducible. Allow for several passes over the compressed exports. See the [earlier regression checks](../README.md#reproduce-the-checks) and [language test instructions](engine/README.md).
