# COR-013 · Which POSTs carried the bytes that later ran?

[Replay](webfile.py) · [Results and hashes](webfile.json) · [Earlier request comparison](../review03/web.md)

Two POSTs to the same IIS handler carried files that later ran on `web01`. I matched complete SHA-256 values across Zeek, Defender and Sysmon. I counted **two transfers**. The two images account for 17 of the 40 process starts in END-003 across the exercise.

| Observation on 6 December 2026 UTC | First transfer | Second transfer |
|---|---:|---:|
| HTTP request start | 20:30:20.866124 | 20:30:24.069625 |
| Zeek HTTP / files lines | 50067 / 93996 | 50074 / 94006 |
| File size in bytes | 474,112 | 995,840 |
| SHA-256 prefix | `aaeb69f93cfb` | `19f8744d3186` |
| Defender file line | 45093 | 45094 |
| Sysmon creation / executable detection lines | 493752 / 493751 | 493727 / 493726 |
| First Defender process creation | 20:32:13.2549690 | 20:30:31.4261197 |
| Defender process / Sysmon process lines | 63590 / 493471 | 63564 / 493639 |
| Same-image starts across the exercise | 4 | 13 |

**Why the hash alone would overcount.** Of 1,413 NET-001 POSTs, 1,206 have an originator file reference. Zeek classified ten as possible Windows executables. One lacks a reported total size. Nine pass the completeness checks. Five match the size and SHA-256 of a file under uploads. In three of the five, that file already existed before the request and its observed path differs from the requested destination. A hash can identify matching content across copies.

## How to reproduce a group

1. Use the portal capture on TCP/80. Match the single HTTP originator file ID to a unique file record on the same connection, endpoints and start time. Require a top-level HTTP file with the executable MIME hint, complete byte counts, zero missing or overflow bytes, no timeout and a full SHA-256. Key the transfer by dataset, capture, connection, transaction depth and file ID.
2. On the pinned IIS host, require one Defender file creation by the IIS worker strictly after the request starts and less than five seconds later. The absolute destination supplied by the request is untrusted. Decode once, reject ambiguous paths and require the same full upload path, byte count and hash. Reject competing transfer or file matches. Require one Sysmon creation (11) and one executable detection (29) from the same worker entity and PID within 50 ms of the Defender observation. Event 29 supplies the independent file hash.
3. Check the first later path execution, including ties at millisecond precision. Require the same Defender device, path, size and digest. Pair uniquely to Sysmon event 1 by host, full path, SHA-256, PID, parent PID and creation time within five milliseconds. Reject competing starts or intervening observed changes. Require a total span strictly under five minutes. Export one candidate per transfer, including incomplete groups. The other seven transfers lack the required link. Their disposition remains unknown.

The source clocks differ in precision. Strict ordering applies at source precision and in the millisecond facts. A sanctioned file deployment can match. The evidence supports a transfer followed by a matching write and execution. There is no shared request ID on a process event.

## COR-004 · Which handler version was present?

I revisited the seven POSTs behind the nine COR-004 shell candidates and the additional POST from Review 03. The earlier packet and trace joins come from the pinned [Review 03 evidence](../review03/web.json). This check reopens the corresponding Zeek rows and compares request starts to observed changes on the full path.

| `g.ashx` version | Accepted upload line | SHA-256 prefix | Sysmon 11 line | Sysmon 26 line with matching deletion hash |
|---|---:|---|---:|---:|
| 1 | 158 | `b9655b1137d8` | 498681 | 498671 |
| 2 | 159 | `7d371e501648` | 498672 | 498504 |
| 3 | 161 | `7460a3195f79` | 498505 | 497982 |
| 4 | 168 | `530e482e70bf` | 497983 | 497966 |
| 5 | 169 | `5bf05ff71a7b` | 497967 | No later deletion observed |

Defender recorded the first creation at this path. Each subsequent Sysmon creation shares its recorded millisecond and worker identity with the deletion of the preceding version. I required a unique accepted upload on that path within one second of each creation and checked all four preceding hashes against the deletion records.

- IIS line 28994 corresponds to a request starting at 19:39:24.320344, between the creation of **version 2** at 19:39:22.385 and its deletion at 19:39:53.391.
- IIS lines 29022 and 29031 both fall after the single observed creation of `s.ashx` (upload 160). The latter request began at 19:39:54.588529, 6.471 ms before the recorded shell. Version evidence cannot decide which request caused the shell.
- The other five distinct selected POSTs follow the observed creation of `put.ashx` (upload 173).

These intervals describe the files observed on disk. A worker can cache code. The records cannot establish which handler version served a request. COR-004 stays unchanged.

## Run locally

From the repository root with Python 3.11+ and the local dataset, run the command below. All line references are one-based after decompression. The optional facts file contains scoped evidence identifiers and times. Keep the facts local.

```sh
python3 -B validation/review04/webfile.py --dataset "$DATASET" --repo . --facts "$WORK/webfile-facts.json" > "$WORK/webfile.json"
diff -u validation/review04/webfile.json "$WORK/webfile.json"
```
