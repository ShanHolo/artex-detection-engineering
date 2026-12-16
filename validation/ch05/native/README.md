# Chapter 05 · Native lab preflight

**Native execution is pending.** The [plan](plan.json) lists expected matches for synthetic inputs. The [fixture builder](fixtures.py) labels each example independently of the query text. The [runner](run.py) checks the [SHA-256 digests](queries.json) of all ten queries before use.

| Input batch | Rows | END-001 | END-002 | END-003 | END-004 | END-005 |
|---|---:|---:|---:|---:|---:|---:|
| Defender XDR tables for KQL | 35 | 3 | 5 | 3 | 2 | 3 |
| Sysmon and auditd for ES\|QL | 40 | 3 | 5 | 3 | 2 | 2 |

One process matches both END-002 and END-003. The Linux batch includes three accepted Defender path formats and two distinct Elastic records with the same executable. Other cases cover lookalike directories, mixed case, benign activity, missing parent names, PID reuse across hosts and times, and failures recorded by auditd.

## Verify the plan offline

Run with Python 3.11+ from the repository root. No dataset or third-party packages are required.

```sh
python3 -B validation/ch05/native/run.py --dry-run
python3 -B validation/ch05/native/check.py
python3 -B validation/engine/native/check_guards.py
```

The self-test checks the generated inputs and simulates result comparisons. For every query, it rejects a missing row, a duplicate replacing another row, an added column, and the loss or alteration of any projected field. This includes the output time, host and Elastic document identity. Only a native run can verify the actual output.

## Optional engine execution

Use the [shared lab instructions](../../engine/native/README.md#optional-native-checks) on a fresh isolated runner. After accepting the Microsoft emulator license, use Kusto on loopback port 8080. For the Elastic run use an empty disposable Elasticsearch 9.6.0 instance named `artex-synthetic-0304` on loopback port 9200. Choose the command for the prepared instance.

```sh
python3 -B validation/ch05/native/run.py --engine kql --confirm-disposable
python3 -B validation/ch05/native/run.py --engine esql --confirm-disposable
```

The adapter uses in-memory Kusto tables with `Timestamp` and process identifiers, or two new Elastic indices with generated names and aliases. Discard the isolated instance after use. This lab checks query output only. Sigma pipelines, workspace mappings, live alert delivery and production false-positive rates need separate validation.
