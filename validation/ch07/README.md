# Chapter 07 · Reproducing the forensic observations

[Article](../../07-malware-forensic-research/README.md) · [Results](results.json) · [Review 04](../review04/README.md) · [YARA](yara.md) · [Native query tests](native/README.md)

## What the counts mean

I compared three selections against 1,223 allocated upload files on WEB01 and 18 listening TCP sockets on LNX01. The [local comparison](tests.md) checked exact row identities across the query models, validated Sigma input and an independent decision model.

| Selection | Inputs | Selected | Main limitation |
|---|---:|---:|---|
| FOR-001 | 1,223 files | 15 | An ASP.NET directive and a handler extension do not establish that IIS served the file. |
| FOR-002 | 1,223 files | 14 | A header identifies PE structure. A renamed file can count twice at two paths. |
| FOR-003 | 18 listeners | 1 | A wildcard bind cannot establish reachability from a different host. |

The two file rules use the same inventory. It contained 1,148 distinct SHA-256 values across 94,074,177 bytes. I saw 52 initial ASP.NET directives. Fifteen also had an ASHX or ASPX suffix. One of the 16 paths with those suffixes lacked a recognized directive. The other 37 directive-bearing files are outside FOR-001. [Review the inventory subset](disk.json).

## Input contract

Prepare `ArtexForensics_CL` for KQL, `artex-forensics-*` for ES\|QL or product `artex` and service `forensics` for Sigma. Keep exact lowercase category values in keyword columns. Use `TimeGenerated` in UTC, mapped to `@timestamp` in Elastic. Prevalidate nonempty `Scope`, `Device`, `RecordId` and `Reference`, a positive integer `SourceLine` and a valid observation time. Resolve duplicates by scoped device and record ID before selection. Reject conflicting identities. Keep partitions within the ES\|QL limit of 10,000 output rows.

| Field | FOR-001 | FOR-002 | FOR-003 |
|---|---|---|---|
| Artifact | disk | disk | socket |
| Location | upload | upload | temporary |
| ItemKind | handler | executable | script |
| ContentClass | aspnet | pe | python |
| State | allocated | allocated | wildcard_listen |

For FOR-002, executable describes file content. The suffix is unrestricted. A file named `.exe` still needs a PE header. The checks include MZ and PE signatures, offsets, section count, optional-header magic and table bounds. They are a triage filter. They do not load a binary. The ASP.NET check covers a leading Page or WebHandler directive with an optional UTF-8 BOM. Different encodings and prepended content may fall outside this check.

## Local checks without the dataset

Use a trusted copy of the complete repository and Python 3.11+ with PyYAML 6. The [checker](check.py) verifies the saved results, source hashes and synthetic selection logic, including the earlier regression checks. It does not start a search service. Reproduce the [language and Sigma checks](engine/README.md), [native executions](native/README.md) or [YARA scans](yara.md) separately.

```sh
python3 -B validation/ch07/check.py
```

## Rebuild the inputs from AIR-DS-2026-001

Use an isolated offline lab with the original dataset, Zstandard and Sleuth Kit. The test used Sleuth Kit 4.15.0. Set `DATASET` to the dataset root and `TMP` to a fresh private work directory outside the checkout with at least 129 GiB free. Reserve additional space for reports. Treat the disk, memory and extracted metadata as sensitive. Do not mount the image or run recovered files.

1. [Verify and prepare the image](diskprep.py). The reader checks the ZIP, compressed member and logical VHD hashes before publishing the sparse, read-only image of 136,367,309,312 bytes. Use a private work directory on a filesystem that supports hard links. A failed verification leaves the destination available for retry.
2. [Read the NTFS partition](disk.py) at sector 237568. Resolve the upload directory to entry 150124. Inspect allocated, unnamed data streams, excluding deleted entries and alternate streams. The observation time is the snapshot time, 7 December 2026 at 07:31:47.882091 UTC. The line number is the one-based recursive listing position. The local 24-row inventory for the NTFS join covers just ASHX, ASPX and EXE paths. The observation array contains every scanned file.
3. [Read Linux triage](../review04/linux.md). Socket time is the end of the collection query. Review 04 checks the earlier events independently.

```sh
umask 077
V=validation/ch07
python3 -B "$V/diskprep.py" "$DATASET" "$TMP/web01.raw"
python3 -B "$V/disk.py" --dataset "$DATASET" --image "$TMP/web01.raw" \
  --disk "$TMP/disk.json" --observations "$TMP/files.json" --facts "$TMP/revision.json" > "$TMP/disk-report.json"
diff -u "$V/disk.json" "$TMP/disk-report.json"
python3 -B validation/review04/linux.py --dataset "$DATASET" --repo . \
  --observations "$TMP/sockets.json" > "$TMP/socket-report.json"
diff -u validation/review04/linux.json "$TMP/socket-report.json"
python3 -B "$V/tests.py" --observations "$TMP/files.json" "$TMP/sockets.json" > "$TMP/forensic-results.json"
diff -u "$V/results.json" "$TMP/forensic-results.json"
python3 -B "$V/test_disk.py"
```

The [61 adapter controls](test_disk.py) cover 32 content classifications and 29 path histories. COR-016 uses the portal’s accepted upload history during the exercise, one full case-folded path at a time. For the two changed paths, the latest upload’s size and SHA-256 agree with the snapshot. Reject ambiguous timestamps, unchanged endpoints and mismatched versions. The [memory search](memory.md) adds context only. Each [Review 04 group](../review04/README.md) has its own identity requirements.

These results describe a single simulated environment. A maintenance service or approved tool can match. I applied no automatic allowlist. Production false-positive rates and alert delivery remain unmeasured.

[Dataset and attribution](../../README.md#dataset-and-attribution)
