"""Generate an offline plan, or verify tuned query outputs in a fresh loopback lab."""
import argparse
from datetime import datetime
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASELINE = ROOT / "validation/engine/native"
from fixtures import ACTOR, BASE, OTHER, SUB, TENANT, TRACE, fixtures

# Reuse the published, guarded lab without importing deployment settings.
spec = importlib.util.spec_from_file_location("base_run", BASELINE / "run.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
check = base.check
SCHEMAS = {k: v.copy() for k, v in base.SCHEMAS.items()}
SCHEMAS["SecurityEvent"].update(SubjectDomainName="string", SubjectUserSid="string",
                                TargetDomainName="string", EventData="string")
SCHEMAS["AzureActivity"].update(SubscriptionId="string", _ResourceId="string",
                               CorrelationId="string", EventDataId="string", Caller="string")
SCHEMAS["AuditLogs"] = dict(Id="string", CorrelationId="string", AADTenantId="string",
                            OperationName="string", Result="string", TargetResources="dynamic")
SCHEMAS["W3CIISLog"] = dict(Computer="string", sSiteName="string", cIP="string",
                          csMethod="string", csUriStem="string", scStatus="string", scBytes="long")


def table(name, rows):
    fields = {"TimeGenerated": "datetime", **SCHEMAS[name]}
    cols = ", ".join(f"{key}:{kind}" for key, kind in fields.items())
    body = ",\n".join(", ".join(base.render(k, r[f]) for f, k in fields.items()) for r in rows)
    prefix = f"let {name} = datatable({cols})[\n{body}\n]"
    if name == "W3CIISLog":
        for host, end in [("hit", 999), ("below", 998)]:
            prefix += f"""
| union (range n from 0 to {end} step 1
| project TimeGenerated=datetime(2026-01-15T12:01:00Z) + n * 1ms,
    Computer="{host}", sSiteName="example", cIP=strcat("192.0.2.", tostring(1+n%10)),
    csMethod="POST", csUriStem=strcat("/p/", tostring(n%10)), scStatus="200", scBytes=long(300))"""
    return prefix + ";\n"


def index(rows):
    mapping, payload = base.elastic_payload(rows)
    for name, kind in {"source.ip": "ip", "http.response.body.bytes": "long"}.items():
        if name in mapping["properties"]:
            mapping["properties"][name]["type"] = kind
    return mapping, payload


def expected(kql):
    """Output projection and hand-labelled rows for a shared synthetic batch."""
    audit = "Id" if kql else "azure.auditlogs.Id"
    return {
        "WEB-001": ("ResponseKind", [("OK",), ("Partial Content",)]),
        "WEB-002": ("Requests", [(1000,)]),
        "WEB-003": ("Requests", [(2,), (1,), (1,), (1,)]),
        "AD-001": ("KeyState AuditRows", [("complete", 2), ("incomplete", 1), ("incomplete", 1)]),
        "AD-002": ("AuditResult ContextState", [("success", "check_4738"),
                   ("failure", "insufficient_keys"), ("unknown", "check_4738")]),
        "AD-003": ("KeyState FailureRows NamePattern", [("complete", 2, "dollar_suffix"),
                   ("incomplete", 1, "dollar_suffix"), ("incomplete", 1, "dollar_suffix")]),
        "CLD-001": ("TenantKey CallerObjectKey CorrelationKey",
                   [(TENANT, ACTOR, f"row{ms}") for ms in (999, 1000, 1001, 2300)] +
                   [(TENANT, OTHER, "row300000")]),
        "CLD-002": ("SubKey VMCount FailureRows KnownCallerRows", [(SUB, 2, 3, 3)]),
        "CLD-003": ("StorageOperation", [("listAccountSas",), ("listServiceSas",), ("listKeys",)]),
        "CLD-004": (audit + " Stage", [("audit1", "provisional"), ("audit2", "notice")] if kql
                   else [("audit1", "needs_template_check"), ("audit2", "notice"),
                         ("audit3", "needs_template_check")]),
        "CLD-005": (audit + " ApplicationObjectId", [("audit5", ACTOR), ("audit6", "")]),
        "COR-001": ("TenantKey PrincipalKey SignInRows RunRows RunsAfterSignIn FirstRunAfterSignIn",
                    [(TENANT, ACTOR, 2, 4, 2, 1001)]),
        "COR-002": ("TraceKey WafRows WafSeconds IISRows", [(TRACE.replace("-", ""), 3, 2, 1)]),
    }


def compact(name):
    return name.lower().replace("_", "")


def verify(rule, rows, expectation):
    columns, want = expectation
    observed = []
    for row in rows:
        rec = {compact(k): v for k, v in row.items()}
        if rule == "COR-001":
            instant = datetime.fromisoformat(rec["firstrunaftersignin"])
            rec["firstrunaftersignin"] = round((instant - BASE).total_seconds() * 1000)
        if rule == "WEB-002":
            for key in ("pathexamples", "sourceexamples"):
                vals = rec[key]
                if isinstance(vals, str):
                    vals = json.loads(vals)
                check(isinstance(vals, list) and len(set(vals)) == 8, f"Invalid {key} sample")
        observed.append(tuple(rec[compact(col)] for col in columns.split()))
    check(sorted(observed) == sorted(want), f"{rule} output mismatch ({len(rows)} rows)")


def prepare(engine):
    kql = engine == "kql"
    inputs = fixtures()[0 if kql else 1]
    tables = {n: (table(n, r) if kql else index(r)) for n, r in inputs.items()}
    counts = {n: len(r) + (1999 if n == "W3CIISLog" else 0) for n, r in inputs.items()}
    labels = expected(kql)
    pinned = json.loads((HERE / "queries.json").read_text())
    queries = {}
    filename = "sentinel.kql" if kql else "elastic.esql"
    for path in sorted(ROOT.glob("0[1234]-*/detections/AOF-*/tuned/" + filename)):
        rid = path.parent.parent.name.removeprefix("AOF-")
        raw = path.read_bytes()
        check(hashlib.sha256(raw).hexdigest() == pinned[path.relative_to(ROOT).as_posix()],
              f"Review modified query {rid}")
        query = raw.decode()
        if kql:
            prefix = "".join(t for n, t in tables.items() if n in query)
            check(bool(prefix), f"No fixture for {rid}")
            query = prefix + query
        queries[rid] = query
    check(set(queries) == set(labels) and len(queries) == 13, "Missing queries")
    plan = {"engine": engine, "input_rows": counts, "expected": {
        rid: {"rows": len(vals), "checked_columns": cols.split()} for rid, (cols, vals) in labels.items()}}
    return plan, tables, queries, labels


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--dry-run", action="store_true")
    modes.add_argument("--engine", choices=["kql", "esql"])
    parser.add_argument("--confirm-disposable", action="store_true")
    args = parser.parse_args()
    if args.dry_run:
        print(json.dumps({"status": "plan only, no engines contacted",
                          "plans": [prepare(e)[0] for e in ("kql", "esql")]}, indent=2))
        return
    if not args.confirm_disposable:
        parser.error("Use --confirm-disposable only for a dedicated fresh loopback lab")
    plan, tables, queries, labels = prepare(args.engine)
    sys.path.insert(0, str(BASELINE))
    from local_lab import Elastic, Kusto
    lab = Kusto() if args.engine == "kql" else Elastic()
    lab.prepare(tables, plan["input_rows"])
    plan["observed"] = {}
    for rule, query in queries.items():
        rows = lab.query(query)
        verify(rule, rows, labels[rule])
        plan["observed"][rule] = len(rows)
    plan["status"] = "passed"
    print(json.dumps(plan, indent=2))


if __name__ == "__main__":
    main()
