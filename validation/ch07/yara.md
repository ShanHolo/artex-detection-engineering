# YARA · What matched and what I checked

[Ten file signatures](../../07-malware-forensic-research/yara/artex-web01.yar) · [Per-file results and SHA-256](yara.json) · [Replay](test_yara.py)

I used the disk sample to design the rules and then replayed it to check coverage. That measures whether the rules recognize these particular files. It cannot tell me how many unseen variants they will catch.

| Source | Files or test inputs | Paths or inputs matched |
|---|---:|---:|
| WEB01 allocated uploads | 1,223 | 18 |
| Same host · [comparison files](reference.md) | 289 | 0 |
| [Inert controls](safe_controls.md) | 42 | 0 |
| One marker glossary per signature | 10 | 0 |
| **Scans per engine** | **1,564** | **18** |

## How I reduced accidental matches

- The nine PE rules require a parsed Windows PE, a size between 1 KiB and 16 MiB and a combination of tool-specific symbols. Five also check the original filename in the version resource. A filename on disk or a reference in a log cannot satisfy these rules by itself.
- The handler rule looks for a WebHandler directive near the start of a file under 256 KiB and a combination of request handling, shell, standard stream and response markers. A diagnostic handler that contains all of them may also match. YARA checks for strings and structure. It cannot establish data flow.
- I ran the same bytes through yara-python 4.5.4 and a C scanner built with YARA 4.6.0. Both compilers treated warnings as errors. I compared the complete set of rule names for **each** buffer. Neither engine received the original path as an input to matching.
- The 18 hits resolve to nine distinct PE hashes and three distinct handler hashes. The 289 comparison files share no SHA-256 with any upload. They include 128 System32 EXEs, 128 DLLs and 33 ASPX pages. There were no ASHX files in the selected framework directories.

## How I would triage a hit

I’d first check the full digest, owner, deployment path and approved change record. For a tool, I’d look for process telemetry tied to that version. For a handler, I’d compare the request time with creation and replacement events. Approved testing tools can be correctly identified during legitimate work. The sample contains no representative, independently labeled benign baseline. I made no automatic exclusions.

## Reproduce

Use the verified image from the [chapter procedure](README.md) and a local Python 3.11+ environment with yara-python 4.5.4. The optional prefix points to an installed YARA 4.6.0 distribution with `bin/yarac`, `include` and `lib`. Dual scanning also requires a C compiler and a loadable libyara. Use a disposable, offline analysis machine.

```sh
python3 -B validation/ch07/test_yara.py
python3 -B validation/ch07/test_yara.py --image "$TMP/web01.raw" --yara-prefix "$YARA_PREFIX" > "$TMP/yara.json"
diff -u validation/ch07/yara.json "$TMP/yara.json"
```

The first command runs just the synthetic checks with the Python binding. The second verifies the complete image before scanning. Only the scanner and the trusted signatures are compiled. The reader sends each file to both scanners in memory. All case files stay inside the local analysis environment.
