"""Plan the endpoint fixtures offline or compare results on a disposable lab."""
import argparse
from collections import Counter
from datetime import datetime
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
LAB = ROOT / "validation/engine/native"
RULES = ROOT / "04-endpoint-detection/detections"

from fixtures import COLUMNS, SCHEMAS, cases

# The shared harness renders typed datatables and create-only Elastic batches.
spec = importlib.util.spec_from_file_location("baseline", LAB / "run.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
check = base.check


def table(name, rows):
    fields = SCHEMAS[name]
    header = ", ".join(f"{key}:{kind}" for key, kind in fields.items())
    body = ",\n".join(", ".join(base.render(kind, row[key]) for key, kind in fields.items())
                      for row in rows)
    return f"let {name} = datatable({header})[\n{body}\n];\n"


def index(rows):
    mapping, payload = base.elastic_payload(rows)
    for field in ("process.pid", "process.parent.pid"):
        if field in mapping["properties"]:
            mapping["properties"][field]["type"] = "long"
    if "auditd.log.success" in mapping["properties"]:
        mapping["properties"]["auditd.log.success"]["type"] = "boolean"
    return mapping, payload


def expected(engine, owned=None):
    """Project hand-labelled synthetic rows. No query predicates are evaluated."""
    inputs, labels = cases(engine)
    out = {}
    for rule, (stream, row_ids) in labels.items():
        name = stream
        if engine == "esql" and owned is not None:
            matches = [v for k, v in owned.items() if k.startswith(f"logs-{stream}-artex")]
            check(len(matches) == 1, f"Missing or ambiguous index for {stream}")
            name = matches[0]
        columns = COLUMNS[engine][rule].split()
        out[rule] = []
        for i in row_ids:
            row = inputs[stream][i].copy()
            if engine == "kql":
                row["TimeGenerated"] = row["Timestamp"]
            else:
                row.update(_index=name, _id=str(i))
            out[rule].append({k: row[k] for k in columns})
    return out


def verify(rule, observed, wanted):
    """Compare exact output rows in any order, retaining duplicates."""
    fields = list(wanted[0])

    def item(row):
        check(row.keys() == wanted[0].keys(), f"{rule} unexpected output columns")
        values = []
        for k in fields:
            value = row[k]
            if k in {"@timestamp", "event.ingested", "TimeGenerated", "Timestamp",
                     "ProcessCreationTime", "InitiatingProcessCreationTime"}:
                check(isinstance(value, str), f"{rule} invalid {k}")
                value = datetime.fromisoformat(value)
                check(value.tzinfo is not None, f"{rule} missing timezone for {k}")
            values.append((type(value), value))
        return tuple(values)

    check(Counter(map(item, observed)) == Counter(map(item, wanted)),
          f"{rule} result mismatch, received {len(observed)} rows")


def prepare(engine):
    kql = engine == "kql"
    inputs, labels = cases(engine)
    data = {n: (table(n, r) if kql else index(r)) for n, r in inputs.items()}
    files = json.loads((HERE / "queries.json").read_text())
    queries = {}
    for path in sorted(RULES.glob("AOF-END-*/" + ("sentinel.kql" if kql else "elastic.esql"))):
        rid = path.parent.name
        raw = path.read_bytes()
        check(sha256(raw).hexdigest() == files.get(path.relative_to(ROOT).as_posix()),
              f"Review modified query {rid}")
        query = raw.decode("utf-8")
        stream = labels[rid][0]
        if kql:
            queries[rid] = data[stream] + query
        else:
            check(f"logs-{stream}-*" in query, f"Unexpected target in {rid}")
            queries[rid] = query
    check(set(queries) == set(labels) == set(COLUMNS[engine]), "Query set changed")
    plan = {"engine": engine, "input_rows": {k: len(v) for k, v in inputs.items()},
            "expected": {rid: {"rows": len(ids), "checked_columns": COLUMNS[engine][rid].split()}
                         for rid, (_, ids) in labels.items()}}
    return plan, data, queries


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--dry-run", action="store_true")
    modes.add_argument("--engine", choices=("kql", "esql"))
    parser.add_argument("--confirm-disposable", action="store_true")
    args = parser.parse_args()
    if args.dry_run:
        print(json.dumps({"status": "expected outputs only, no engines contacted",
                          "plans": [prepare(e)[0] for e in ("kql", "esql")]}, indent=2))
        return
    if not args.confirm_disposable:
        parser.error("Use --confirm-disposable only for a dedicated fresh loopback lab")
    plan, data, queries = prepare(args.engine)
    sys.path.insert(0, str(LAB))
    from local_lab import Elastic, Kusto
    lab = Kusto() if args.engine == "kql" else Elastic()
    lab.prepare(data, plan["input_rows"])
    labels = expected(args.engine, getattr(lab, "owned", None))
    plan["observed"] = {}
    for rule, query in queries.items():
        result = lab.query(query)
        verify(rule, result, labels[rule])
        plan["observed"][rule] = len(result)
    print(json.dumps({"status": "passed", **plan}, indent=2))


if __name__ == "__main__":
    main()
