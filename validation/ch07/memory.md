# WEB01 · A limited memory check

[Results](memory.json) count name strings in the complete physical memory acquisition. [The scanner](memory.py) checks the byte length and SHA-256 against the fingerprint for `Memory Dumps/web01-PhysicalMemory.raw` before printing any results. It requires Python 3.9+ and the local dataset.

```sh
python3 -B memory.py --controls
python3 -B memory.py --dataset "$DATASET_ROOT"
```

The scanner makes one sequential pass with overlapping blocks. It counts each anchor by its starting byte, folds ASCII case, and checks ASCII and UTF-16LE independently. The 32 controls include odd alignment, names split across blocks and misleading suffixes. The output excludes offsets and surrounding bytes.

All four handlers and the eight executable names from END-003 appeared in customer upload path strings. The four handlers also appeared in UTF-16LE strings consistent with ASP.NET cache filenames.

| Handler | Upload path, ASCII | Upload path, UTF-16LE | Cache name, UTF-16LE |
|---|---:|---:|---:|
| g.ashx | 607 | 246 | 27 |
| e.ashx | 64 | 53 | 12 |
| put.ashx | 3284 | 4349 | 9 |
| s.ashx | 167 | 122 | 15 |

- `filename` counts delimited names. `customer_path` requires the preceding `uploads/kyc/CUS-777777/` components, allowing either slash direction. A path can contribute to both counts.
- `cache_name` requires the handler followed by a dot, 6–16 hexadecimal characters and `.compiled`. `app_web_name` and `flattened_name` test separate ASP.NET naming patterns. A missing category means zero matches to its specific pattern.
- `upload_path` checks the same customer path against the eight executable names documented for END-003 in Chapter 04. `worker_name` checks the delimited name `w3wp.exe`.

Matching offline Windows kernel symbols were unavailable. Strings can persist in memory from logs, cached files and other processes. One file or event may leave many copies of its name. This check cannot establish which handler version was present in a worker, whether any module loaded, or which request launched a process.
