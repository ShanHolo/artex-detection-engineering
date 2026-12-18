# COR-014 · Which version ran on WEB01?

[Local reader](ntfs.py) · [Results and controls](ntfs.json) · [Chapter 04](../../04-endpoint-detection/README.md)

Defender reported 40 starts under the portal's uploads directory. I found eight executable paths in that set. For each, the active NTFS file reference on disk agreed with the journal and the bytes on disk matched every recorded Defender SHA-256 and size for that path. I counted **eight first starts**. Subsequent launches of the same version remain supporting evidence.

## Evidence on 6 December 2026 UTC

| File | MFT entry and sequence | USN close line | Defender first line | Starts | Close to first start |
| --- | --- | ---: | ---: | ---: | ---: |
| `ps.exe` | 168760:6 | 450276 | 59932 | 5 | 27 ms |
| `mk.exe` | 168761:5 | 450282 | 59973 | 6 | 14,670 ms |
| `gp.exe` | 168787:6 | 450413 | 60002 | 1 | 5 ms |
| `sp.exe` | 165860:17 | 450488 | 60052 | 3 | 8 ms |
| `jp.exe` | 168790:7 | 450573 | 60146 | 4 | 11 ms |
| `ep.exe` | 168907:3 | 452471 | 60308 | 4 | 2,057 ms |
| `Rubeus.exe` | 169726:1 | 476821 | 63590 | 4 | 112,379 ms |
| `Certify.exe` | 169729:1 | 477010 | 63564 | 13 | 7,274 ms |

USN and Defender line numbers start at one. Spans subtract integer event timestamps after truncating each to milliseconds. They say nothing about ingestion or alert delivery time.

## One file, several clocks

KAPE MFT export line 161208 lists `mk.exe` at entry 168761 with a size of 1,355,264 bytes. The export omits the sequence number. USN lines 450277–450282 supply sequence 5 and parent 168613:7. The create, extend and close flags coexist on the final row at **19:41:42.710518**. Defender line 59973 recorded the first start at **19:41:57.380569**.

The executable metric in `MK.EXE-93B9EAA5.pf` (zero-based index 7) contains the upload path and reference 168761:5. All six run times pair with Defender. Two revisit earlier findings.

| Defender process line | Process creation | Prefetch run slot | Context |
| ---: | --- | --- | --- |
| 60322 | 19:47:05.099321 | 19:47:05.102266 | DC01 RPC call reviewed in COR-010 |
| 63658 | 20:37:16.410268 | 20:37:16.417545 | Run Command tree in Chapter 04 |

Of 209 Prefetch files, 11 shared one of the eight names. Eight resolved to the upload paths. Their 35 retained run slots each matched a single Defender start on that path within ±100 ms, with a largest absolute difference of 41.783 ms. The `Certify.exe` file contained eight slots for 13 recorded starts. Seven of the eight upload metrics carried a zero file reference. Treat those seven as path and time evidence.

**A hash alone would include other paths.** Three other Prefetch files resolved to `C:\Windows\Temp`. Defender recorded six starts of `ps.exe`, one of `gp.exe` and one of `sp.exe` there. Their sizes and SHA-256 values matched the corresponding uploads. Defender lines 60288 and 60292 are examples. The path requirement excludes all eight starts. Conversely, when the same upload path has different hashes, the reader withholds its process stage. A snapshot cannot identify an older version by path alone.

## What the inventory adds

An allocated `InventoryApplicationFile` key in the captured Amcache base hive (cell offset 2230216 relative to its bins) records `mk.exe`, original name `mimikatz.exe`, matching path and size, and a FileId equal to `0000` plus the SHA-1 in all six Defender records. Header sequence numbers 136 and 135 differ. Registry transaction logs were not replayed. This inventory may be incomplete or stale. Neither the original name nor an inventory entry establishes behavior.

## Reproduce the joins

1. Verify the WEB01 KAPE ZIP and read its parsed MFT and USN JSON streams in place. Require one in-use MFT row, one journal identity per path (entry, sequence and parent reference), matching creation time and one create/extend/close record. Reject recorded renames, deletes, ambiguous references and subsequent content edits. This check is limited to the exported journal.
2. Use the independent disk reader's local inventory. Each JSON array element supplies `path`, `entry`, `sequence`, `size` and lowercase `sha256`. Require a unique disk row, the same full path on WEB01, matching reference and size. Reuse the pinned END-003 reader. Every eligible start must match the disk version. Reject starts preceding the close, duplicate process identities and ties for first place at millisecond precision.
3. Group by dataset, host, volume, path, entry, sequence and close record. Emit `close` and the first qualifying `process` stage. A missing version match leaves the close unpaired. The query requires non-decreasing event time and a span strictly below 300,000 ms.
4. Read the matching version 31 Prefetch metrics and allocated base-hive values for context. They carry no rule stages. The parser is scoped to the pinned lab formats.

From the repository root with Python 3.11 or later, point the variables at the dataset, local disk inventory and a local output file.

```sh
python3 validation/review04/ntfs.py --dataset "$ARTEX_DATASET" --repo . --disk "$DISK_JSON" --facts "$LOCAL_FACTS"
```

Compare standard output with [ntfs.json](ntfs.json). Keep the disk inventory and optional facts file outside the repository. The 42 adapter controls exercise sequence reuse, edits, duplicate rows, ambiguous starts, path scope and hash mismatches. Legitimate software delivery could match this pattern. The lab has no labeled benign baseline.
