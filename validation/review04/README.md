# Review 04 · File versions, execution and listeners

[Article](../../reviews/04/README.md) · [Chapter 07 checks](../ch07/README.md) · [Replay results](results.json) · [Group tests](test_review.md)

The four adapters produced **38 facts across 20 candidate keys**. Thirteen groups met every condition. The two transfers in COR-013 also appear among the eight file versions in COR-014. These counts measure different observations and overlap.

| Rule and stream | Stages in order | Span | Facts | Complete / candidates |
|---|---|---:|---:|---:|
| [COR-013](webfile.md) · `webfile` | `transfer` → `write` → `execute` | < 300 s | 13 | 2 / 9 |
| [COR-014](ntfs.md) · `file` | `close` → `process` | < 300 s | 16 | 8 / 8 |
| [COR-015](linux.md) · `linux` | `shell` → `python` → `accept` | < 60 s | 3 | 1 / 1 |
| [COR-016](../ch07/disk.json) · `revision` | `initial` → `latest` → `snapshot` | < 24 h | 6 | 2 / 2 |

## Evidence behind each group

- [Web transfers](webfile.py) require a complete Zeek file record, a matching IIS worker write within five seconds and a unique first execution. Five bodies matched a file hash. Only two also matched the path and timing. [38 controls and evidence](webfile.json).
- [NTFS](ntfs.py) checks the active file reference, journal history, disk size and digest against 40 Defender starts. Each of eight versions contributes its first start. Prefetch and Amcache provide context. [42 controls and evidence](ntfs.json).
- [Linux](linux.py) checks the wrapper chain, process identity, socket and later snapshot. The confirmed peer was loopback. Three HTTP 404 responses on that port remain unattributed. [32 controls and evidence](linux.json).
- [Disk revisions](../ch07/disk.py) compare the first and latest accepted uploads at each full path. Two paths changed digest and matched the latest size and SHA-256 on disk. The [disk tests](../ch07/test_disk.py) cover 29 history cases and 32 classification cases.

The [packet check](versions.py) independently verifies the trace, size and digest of [five uploads](versions.json) to one handler path. Four deletion hashes help locate a [COR-004 request](webfile.md) between recorded replacements. That timing cannot establish which handler code served the request.

## Input contract

Use `ArtexEvidence_CL`, `artex-evidence-*` or Sigma product `artex` and service `evidence`. The source adapters establish identity before grouping. Supply nonblank strings for `Scope`, `Device`, `LinkId`, `Stream`, `Stage` and `RecordId`, plus a positive integer `EventMs` in UTC epoch milliseconds.

Keep each scope, device and link together. Collapse exact repeats, retain conflicts and require one distinct record per stage in nondecreasing order. Respect the stricter source timing checks. Revisit late arrivals and partition by complete keys before reaching the ES|QL output limit.

## Reproduce

Run from the repository root with Python 3.11+, PyYAML 6 and SQLite with JSON functions. Set `DATASET` to the local export. Follow [Chapter 07](../ch07/README.md) to prepare the disk inventory and revision facts in a private working directory `$TMP`, using `--disk "$TMP/disk.json"` and `--facts "$TMP/revision.json"`. Keep these arrays outside the repository.

```sh
R=validation/review04
python3 -B "$R/webfile.py" --repo . --dataset "$DATASET" --facts "$TMP/webfile.json" > "$TMP/web-report.json"
python3 -B "$R/ntfs.py" --repo . --dataset "$DATASET" --disk "$TMP/disk.json" --facts "$TMP/ntfs.json" > "$TMP/ntfs-report.json"
python3 -B "$R/linux.py" --repo . --dataset "$DATASET" --facts "$TMP/linux.json" > "$TMP/linux-report.json"
python3 -B "$R/versions.py" "$DATASET" > "$TMP/versions.json"
diff -u "$R/versions.json" "$TMP/versions.json"
python3 -B "$R/test_review.py" --repo . --facts "$TMP/webfile.json" "$TMP/ntfs.json" "$TMP/linux.json" "$TMP/revision.json" > "$TMP/review04.json"
diff -u "$R/results.json" "$TMP/review04.json"
```

The [offline comparison](test_review.py) checks two query models and a Sigma adapter. Across [93 synthetic cases](test_review.json) on 259 rows, the strict checks kept 23 groups. Unordered temporal matching kept 38. The verifier also tested 188 malformed inputs. Each rule matched one authorized example. The dataset lacks a labeled benign baseline.

[Native results](../ch07/native/observed.json) use synthetic inputs. The [converter checks](../ch07/engine/README.md) explain why the four Sigma correlations require additional processing. Live alert delivery remains unmeasured.

[Dataset and attribution](../../README.md#dataset-and-attribution)
