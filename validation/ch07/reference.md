# WEB01 reference controls

The [aggregate summary](reference-summary.json) describes 289 distinct control files from the same compromised host. They have no benign or malicious labels. Their location and file format do not establish provenance. Use the results to spot unexpected matches in this sample. A false-positive rate would require an independently labelled baseline.

## Scope

- Read allocated, unnamed NTFS data attributes from the Windows partition at sector 237568. The reader calls Sleuth Kit `fls` and `icat` against the raw image. It never mounts the partition, writes sample bytes to disk or executes them.
- Sample 128 EXEs and 128 DLLs directly under `Windows/System32`, between 8 KiB and 1 MiB inclusive. Check the DOS and PE signatures, executable flag and bounds of the optional and section headers.
- Check every .aspx or .ashx file up to 128 KiB under the .NET v4.0.30319 `ASP.NETWebAdminFiles` and `Config` trees in Framework and Framework64. These directories contained 66 ASPX entries and no ASHX entries. After removing 33 duplicate pages, 33 distinct ASPX files remained.
- Exclude application, upload and user directories by selecting only these Windows paths. Verify disjointness with case files separately using their SHA-256 values.

Within each category the reader orders candidates by SHA-256 of their case-folded relative path. It keeps one instance per distinct content digest across all categories. The reported corpus fingerprint hashes each selected category label, a zero byte and the binary content digest in selection order. The public summary contains only aggregate results.

## Reproduction

Use the verified WEB01 VHD from AIR-DS-2026-001. Its SHA-256 is `d32549d9ee7756a17926751593e7ccee106ace8cff656e33fdcbc1a78f2b83b0`. Verify the image before running. The reader checks the expected byte length and leaves full-image verification to the preparation step.

With Python 3.11+ and Sleuth Kit on PATH, run from this directory. The reference run used Sleuth Kit 4.15.0.

```sh
python3 -B test_reference.py
python3 -B reference.py "$WEB01_IMAGE" --check reference-summary.json
```

The Python API `reference(image_path)` yields `(label, bytes)` pairs in memory. Consume the full iterator so the reader can enforce its counts and finish the aggregate digest.
