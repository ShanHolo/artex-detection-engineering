# Chapter 07 · Selection checks

[Reference tests](tests.py) · [Native fixtures](native/run.py) · [Static checks](engine/README.md)

I checked which **individual observations** each rule selected. Matching totals can hide a missed record and an unrelated extra hit. The local test compares the exact positions of all positives against an independent Python decision model. The same record ID can appear on a different device or in a different scope.

| Input | Rows | FOR-001 | FOR-002 | FOR-003 | Unmatched |
| --- | ---: | ---: | ---: | ---: | ---: |
| Labelled native fixture | 54 | 4 | 4 | 4 | 42 |
| Independent controls | 12 | 1 | 1 | 1 | 9 |
| Disk metadata combinations | 18 | 2 | 6 | 0 | 10 |

The disk test calls [the observation builder](disk.py) with three assigned content classes and six filename endings. A PE classification must reach FOR-002 with `.exe`, `.bin`, `.aspx`, `.ashx`, `.txt` or no extension. A text file named `.exe` fails the content test. FOR-001 requires both an ASP.NET directive classification and a handler extension. These cases test the mapping of an existing classification. They do not test executable behavior or PE loader compatibility.

## Why the adapter matters

The reader checks the actual KQL and ES|QL source, equality filters, input guards and output columns. It accepts the narrow query syntax used in these three files and stops on an unsupported clause. It also reads each Sigma YAML file and evaluates its five literal selection fields with case-insensitive string matching.

**Each bare Sigma selection would include seven additional fixture rows** under that comparison. One has a mixed-case classification. The other six have a missing scope, device, record ID, reference, valid line number or timestamp. Apply the source contract before running Sigma. After this check, all three local selections agree with the labelled positives. A backend with different case handling needs its own parity check.

The batch validator requires the expected field set, nonblank identifiers, lowercase classifications, a positive signed 64-bit source line and a UTC timestamp. It rejects 46 malformed input controls and two duplicate batches, one with an identical row and one with conflicting evidence. These controls are separate from the table.

## Reproduce

Use Python 3.11 or later with PyYAML. From the repository root, run the tests alone or add local observation arrays from the disk and Linux readers.

```sh
python3 validation/ch07/tests.py
python3 validation/ch07/tests.py --observations disk/observations.json linux/observations.json
```

The second command also compares every supplied observation against the reference model. It prints aggregate counts and fails on an invalid observation, a duplicate scoped record, a changed selection or an ES|QL result exceeding the current limit. Keep the underlying observations local.

This is a local rule comparison. Engine execution, Sigma conversion and source acquisition have separate checks. An approved download or maintenance listener can still match. These controls cannot establish a benign-traffic false-positive rate.
