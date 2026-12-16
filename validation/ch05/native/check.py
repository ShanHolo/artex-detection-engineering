"""Offline checks for the chapter 05 test harness. No engine execution."""
import json
import sys
from unittest.mock import patch

sys.dont_write_bytecode = True
import run


def rejected(rule, rows, wanted, why):
    try:
        run.verify(rule, rows, wanted)
    except ValueError:
        return
    raise RuntimeError(f"{rule} accepted {why}")


def test(engine):
    plan, tables, queries = run.prepare(engine)
    dry = json.loads((run.HERE / "plan.json").read_text())
    run.check(plan in dry["plans"], f"Outdated plan for {engine}")
    owned = None
    if engine == "esql":
        owned = {f"logs-{s}-artex{i}": f"artex-fixture-{i}" for i, s in enumerate(tables)}
        for stream, (mapping, data) in tables.items():
            raw = data.splitlines()
            run.check(len(raw) == plan["input_rows"][stream] * 2, "Broken NDJSON")
            for i, (header, body) in enumerate(zip(raw[::2], raw[1::2], strict=True)):
                run.check(json.loads(header) == {"create": {"_id": str(i)}}, "Unexpected write or ID")
                row = json.loads(body)
                for k, v in row.items():
                    kind = mapping["properties"][k]["type"]
                    cls = {"keyword": str, "date": str, "long": int, "boolean": bool}[kind]
                    run.check(type(v) is cls, f"Bad fixture mapping for {k}")
    else:
        for query in queries.values():
            run.check(query.startswith("let ") and " = datatable(" in query, "Missing datatable")
    labels = run.expected(engine, owned)
    for rule, rows in labels.items():
        spec = plan["expected"][rule]
        run.check(spec["rows"] == len(rows) >= 2, f"{rule} label count")
        run.verify(rule, list(reversed(rows)), rows)
        rejected(rule, rows[1:], rows, "omission")
        rejected(rule, [rows[1], *rows[1:]], rows, "duplicate replacing a different row")
        rejected(rule, [rows[0] | {"unexpected": "field"}, *rows[1:]], rows, "extra column")
        for field in spec["checked_columns"]:
            reduced = {k: v for k, v in rows[0].items() if k != field}
            rejected(rule, [reduced, *rows[1:]], rows, "missing " + field)
            val = rows[0][field]
            if field in {"@timestamp", "event.ingested", "TimeGenerated", "ProcessCreationTime"}:
                changed = "2026-01-15T13:00:00Z"
            else:
                changed = val + 1 if type(val) is int else "changed"
            rejected(rule, [rows[0] | {field: changed}, *rows[1:]], rows, "changed " + field)
    return len(queries)


if __name__ == "__main__":
    with patch("socket.socket", side_effect=AssertionError("Network forbidden")):
        total = sum(test(k) for k in ("kql", "esql"))
    print(f"Checked {total} comparisons. Omitted, duplicated and altered outputs rejected.")
