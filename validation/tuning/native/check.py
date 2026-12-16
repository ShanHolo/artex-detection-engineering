"""Offline self-tests for the fixture builder and comparator. No network."""
import json
import sys
from unittest.mock import patch

sys.dont_write_bytecode = True
import run
from fixtures import iso


def reject(rule, rows, expectation, error):
    try:
        run.verify(rule, rows, expectation)
    except ValueError:
        return
    raise RuntimeError(f"Undetected {error}: {rule}")


def projected_value(engine, column, value):
    if column in run.TIME_FIELDS:
        return iso(value)
    if column in run.SET_FIELDS:
        # The order of values in aggregate sets is not guaranteed.
        shuffled = list(reversed(value))
        return json.dumps(shuffled) if engine == "kql" else shuffled
    return value


def test(engine):
    plan, tables, queries, labels = run.prepare(engine)
    dry = json.loads((run.HERE / "plan.json").read_text())
    run.check(plan in dry["plans"], f"Outdated plan: {engine}")
    if engine == "esql":
        for stream, (mapping, data) in tables.items():
            raw = data.splitlines()
            run.check(len(raw) == plan["input_rows"][stream] * 2, "Broken NDJSON")
            for i, (header, body) in enumerate(zip(raw[::2], raw[1::2])):
                run.check(json.loads(header) == {"create": {"_id": str(i)}}, "Unexpected write or ID")
                run.check(json.loads(body).keys() <= mapping["properties"].keys(), "Missing field")
        owned = {f"logs-{s}-artex{i}": f"artex-fixture-{i}" for i, s in enumerate(tables)}
        labels = run.expected(False, owned)
    else:
        for query in queries.values():
            run.check(query.startswith("let ") and " = datatable(" in query, "Missing input")
    for rule, (cols, expected) in labels.items():
        rows = [{c: projected_value(engine, c, v)
                 for c, v in zip(cols.split(), vals, strict=True)} for vals in expected]
        if rule == "WEB-002":
            rows[0].update(SourceExamples=list(range(8)), PathExamples=list(range(8)))
        run.verify(rule, rows, labels[rule])
        reject(rule, rows[1:], labels[rule], "omission")
        if rule == "WEB-003":
            merged = [dict(rows[0], Requests=4), *rows[2:]]
            reject(rule, merged, labels[rule], "merged IIS sites")
            reject(rule, [rows[0], rows[0], *rows[2:]], labels[rule], "duplicate IIS site")
        for field in cols.split():
            value = rows[0][field]
            if field in run.SET_FIELDS:
                wrong = ["unexpected", "unexpected"]
            elif field in run.TIME_FIELDS:
                wrong = iso(9999)
            else:
                wrong = value + 1 if isinstance(value, int) else "unexpected"
            reject(rule, [rows[0] | {field: wrong}, *rows[1:]], labels[rule], f"wrong {field}")
            missing = {k: v for k, v in rows[0].items() if k != field}
            reject(rule, [missing, *rows[1:]], labels[rule], f"missing {field}")
    return len(queries)


if __name__ == "__main__":
    with patch("socket.socket", side_effect=AssertionError("Network forbidden")):
        total = sum(test(k) for k in ("kql", "esql"))
    print(f"Checked {total} input plans and rejected {total} simulated result omissions.")
