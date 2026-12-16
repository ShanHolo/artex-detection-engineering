# Ordered Sigma correlations in Review 01

[Validation update](../README.md) · [Review 01](../../../reviews/01/README.md) · [Input contract](../../review/README.md#input-contract)

The strict model agreed with the expected results in **291 synthetic cases** for COR-003 through COR-007. A simplified model returned **82 additional groups**. This difference illustrates the cost of dropping checks in these fixtures. It does not measure a production false-positive rate or the behavior of any stock converter.

## Reproduce offline

Use Python 3.11+ with PyYAML 6. Run from the repository root. No dataset or engine is required.

```sh
python3 -B validation/2026-12-16/sigma/check_review.py
```

[The checker](check_review.py) uses the [Review 01 parser](../../review/run.py) to read stage order, grouping, stream and time limits from each pinned YAML file. It compares [SQLite stage joins](ordered.py) with the existing Python interpreter and [conditional aggregation](../../review/check.py). The comparisons cover group keys, stage times, the final event time and source IDs.

| Rule | Original cases | [Additional cases](cases.py) | Strict agreement | Extra groups if simplified |
|---|---:|---:|---:|---:|
| COR-003 | 12 | 45 | 57/57 | 16 |
| COR-004 | 12 | 45 | 57/57 | 16 |
| COR-005 | 12 | 48 | 60/60 | 17 |
| COR-006 | 12 | 48 | 60/60 | 17 |
| COR-007 | 12 | 45 | 57/57 | 16 |

Both models group normalized rows by `Scope`, `Device` and `LinkId`, collapse exact repeats and require increasing event times. The strict profile excludes the exact time limit, rejects empty identifiers and requires one distinct source record per stage with no competing stage records. The simplified profile accepts the time limit, allows competing stages and omits the identifier checks. Tests include ties, reversed arrival, repeated records and groups split across devices.

## Optional native comparison

The [original lab](../../review/native/README.md) covers 60 cases in 209 rows. The commands below run the five authored queries on the additional 231 cases only. Use a fresh [disposable lab](../../engine/native/README.md#optional-native-checks) for each engine. Follow the emulator licensing requirements and use the loopback adapter. Each command runs the offline checks first.

```sh
python3 -B validation/2026-12-16/sigma/check_review.py --engine kql --confirm-disposable
python3 -B validation/2026-12-16/sigma/check_review.py --engine esql --confirm-disposable
```

Each rule returns 18 groups from 14 positive scenarios. Some scenarios contain two valid groups. The extra batch contains 933 rows. The SHA-256 covers the rows, expected output and case labels serialized as sorted, compact JSON with a final newline.

```text
f2aa69c3a6655ed657c138e501479d9b05712a1fee6045b2e8c268145dd20720
```

The adapter uses the Review 01 mappings. It models missing Kusto strings as empty strings and missing clocks as typed nulls. Elastic uses a new lab-owned alias and preserves nulls. These comparisons assume complete candidate groups. Scheduled alert delivery and performance on routine activity need separate measurements.
