# YARA specificity checks

[The generator](safe_controls.py) yields 42 distinct, inert byte strings in memory. Each has a descriptive label and an expected result of zero matches. Scan the bytes directly. Keep each label with any unexpected match for review.

| Fixtures | Count | What they test |
|---|---:|---|
| ASHX handler templates | 6 | Directive syntax, casing, encodings and common health checks |
| ASPX pages | 6 | Static status, error and help markup, including a namespace import |
| Source references | 6 | Isolated type names, comments and diagnostic messages |
| Documentation and telemetry | 6 | Escaped markup, a three-name glossary, web logs and ordinary prose |
| Inventories, indexes and catalogs | 9 | Filename, UTF-16LE symbol and mixed-case label for each of Certify, Rubeus and Mimikatz |
| Malformed MZ prefixes | 3 | One UTF-16LE product name each, invalid header offset and no PE signature |
| Other benign bytes | 6 | A text archive, counters, byte table and three format fragments |

Run `python3 -B safe_controls.py` to check uniqueness and print the counts and fingerprint. The SHA-256 digest covers each UTF-8 label followed by its sample bytes in generator order. Each field starts with its length as a four-byte unsigned big-endian integer.

`674c0979b7d21b05d42d9a907623704c939f378cd63115fb4ed32c62641a34bc`

The four marker layouts repeat across three products to isolate naming and encoding effects. They are related checks. A clean run describes this small, curated set only. It cannot estimate a production false-positive rate or demonstrate accuracy on valid Windows executables.
