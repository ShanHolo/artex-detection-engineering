"""Offline self-tests for the fixture builder and comparator. No network."""
import json
import sys
from unittest.mock import patch

sys.dont_write_bytecode = True
import run
from fixtures import iso


def test(engine):
    plan, tables, queries, labels = run.prepare(engine)
    dry = json.loads((run.HERE / "plan.json").read_text())
    run.check(plan in dry["plans"], f"Outdated plan: {engine}")
    if engine == "esql":
        for stream, (mapping, data) in tables.items():
            raw = data.splitlines()
            run.check(len(raw) == plan["input_rows"][stream] * 2, "Broken NDJSON")
            for header, body in zip(raw[::2], raw[1::2]):
                run.check(set(json.loads(header)) == {"create"}, "Unexpected write")
                run.check(json.loads(body).keys() <= mapping["properties"].keys(), "Missing field")
    else:
        for query in queries.values():
            run.check(query.startswith("let ") and " = datatable(" in query, "Missing input")
    for rule, (cols, expected) in labels.items():
        rows = [dict(zip(cols.split(), vals, strict=True)) for vals in expected]
        if rule == "WEB-002":
            rows[0].update(SourceExamples=list(range(8)), PathExamples=list(range(8)))
        if rule == "COR-001":
            rows[0]["FirstRunAfterSignIn"] = iso(1001)
        run.verify(rule, rows, labels[rule])
        try:
            run.verify(rule, rows[1:], labels[rule])
        except ValueError:
            continue
        raise RuntimeError(f"Undetected omission: {rule}")
    return len(queries)


if __name__ == "__main__":
    with patch("socket.socket", side_effect=AssertionError("Network forbidden")):
        total = sum(test(k) for k in ("kql", "esql"))
    print(f"Checked {total} input plans and rejected {total} simulated result omissions.")
