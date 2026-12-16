# Chapter 04 · Lab results and Sigma adaptations

[Endpoint Detection](../../04-endpoint-detection/README.md) · [Field mappings](../../04-endpoint-detection/VALIDATION.md) · [Validation index](../README.md)

## Exercise replay

Each source has its own counts. **Before / during / after** refer to the exercise window in [the methodology](../../04-endpoint-detection/VALIDATION.md#scope-and-clocks). The earlier periods lack benign labels.

| Rule | Defender XDR | Elastic | Unit and evidence |
|---|---:|---:|---|
| END-001 | 8 / 16 / 0 | 14 / 23 / 0 | [File events across 16 paths during the exercise](../../04-endpoint-detection/replay-results.json) |
| END-002 | 0 / 22 / 0 | 0 / 190 / 0 | [Direct interpreter children of IIS](../../04-endpoint-detection/VALIDATION.md#matching-processes) |
| END-003 | 0 / 40 / 0 | 0 / 40 / 0 | [40 paired process starts and 8 hashes](../../04-endpoint-detection/observed-sha256.csv) |
| END-004 | 337 / 32 / 0 | 550 / 346 / 0 | [Shell starts under the VM extension](guest.md) |
| END-005 | 16 / 7,796 / 0 | 41 / 9,495 / 0 | [Linux shell hunt under postgres](linux.md) |

## Checks and limitations

| Check | Result | Scope |
|---|---|---|
| [Synthetic cases](tests-results.json) | 81 cases, 46 shared across formats | 57 KQL, 63 ES\|QL and 53 Sigma inputs evaluated against each of five selectors. All 865 comparisons matched the expected results. |
| [Filter omissions](tests.py) | 50/50 detected | The model removed one condition at a time. Separate tests check reused PIDs, repeated reads, missing fields, timestamps and window edges. |
| [Authorized examples](tests-results.json) | 5 of 10 matched | Each rule has one approved match and one quiet control. These examples cannot establish a false-positive rate. |
| [KQL](engine/kql-results.json) | 5/5 | Static output types verified on two table schemas, including datetime `TimeGenerated`. |
| [ES\|QL](engine/esql-results.json) | 5/5 | Elasticsearch 9.6.0 grammar and document identifiers. A live cluster must verify field types. |
| [Sigma](engine/sigma-results.json) | 5/5 | Schema and parsing. Both stock converters emitted output for 4 of 5 rules. |
| [Native lab](native/README.md) | 10/10 passed | The Kusto emulator and Elasticsearch 9.6.0 returned all expected rows and projected fields. |

The [offline models](tests.py) cover the scalar predicates and normalized Sigma selections in these files. They assume the correct input stream and do not implement a full query engine. The replay uses separate Python implementations. No live alert was delivered or timed.

## Sigma adaptations

On the [synthetic inputs](../2026-12-16/README.md), renaming fields alone recovered 3 of 16 expected XDR matches and 5 of 15 Elastic matches. With source-specific path and identity mapping, the local Sigma model recovered all 16 and 15 with no extras.

Map full Windows paths before applying suffix tests. Route Sysmon 11 to file creation and Sysmon 1 to process creation. Preserve uploader and child process identities. Check case handling in the destination. For END-005 both tested converters rejected `|cased`. Use the hand-written KQL or ES|QL query until a pipeline preserves exact case, successful execution and the effective account. [Engine checks and reproduction](engine/README.md)

## Reproduce

Run from the repository root with Python 3.11+ and PyYAML 6. The first command verifies the saved report hashes, reruns the synthetic controls, checks the observed hash inventory and reproduces the native test plan. The second also verifies seven compressed inputs and compares all three replays with the saved reports. Point it to the extracted [dataset root](../../README.md#dataset-and-attribution).

```sh
python3 -B validation/ch04/check.py
python3 -B validation/ch04/check.py --dataset "/path/to/air-ds-2026-001-artex-mizan-chain"
```

[Web and executable replay](../../04-endpoint-detection/replay.py) · [Azure and guest replay](guest.py) · [Linux replay](linux.py) · [Native checks](native/README.md)
