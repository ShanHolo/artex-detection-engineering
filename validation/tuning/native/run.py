"""Generate an offline plan, or verify tuned query outputs in a fresh loopback lab."""
import argparse
from datetime import datetime, timedelta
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
                                TargetDomainName="string", EventData="string",
                                SubjectLogonId="string", TargetLogonId="string", TargetUserSid="string",
                                LogonType="string", IpAddress="string")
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


SET_FIELDS = {"GuestKeys", "OperationRefs", "ReviewSources"}
TIME_FIELDS = {"FirstRunAfterSignIn", "TimeGenerated", "Bucket5m", "LastEvent",
               "LastRun", "FirstWaf", "LastIIS", "ReceiptReviewFrom"}


def expected(kql, owned=None):
    """Output projection and hand-labelled rows for a shared synthetic batch."""
    audit = "Id" if kql else "azure.auditlogs.Id"
    grouping = ("Computer sSiteName csUriStem TimeGenerated" if kql else
                "host.name iis.access.site_name url.path Bucket5m")
    path = "/Uploads/Example.ashx"
    trace = TRACE.replace("-", "")
    labels = {
        "WEB-001": ("ResponseKind", [("OK",), ("Partial Content",), ("OK",)]),
        "WEB-002": ("Requests", [(1000,)]),
        "WEB-003": (grouping + " Requests", [
            ("w1", "example", path, 0, 2), ("w1", "Second", path, 0, 2),
            ("w1", "example", path, 300000, 1),
            ("", "example", path, 0, 1), ("", "example", path, 0, 1),
            ("w1", "", path, 0, 1), ("w1", "", path, 0, 1)]),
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
        "COR-002": ("TraceKey WafRows WafSeconds IISRows FirstWaf LastIIS",
                    [(trace, 3, 2, 1, 1010, 1000), (trace, 1, 1, 1, 121000, 122000)]),
    }

    def add_columns(rule, names, values):
        cols, rows = labels[rule]
        labels[rule] = (cols + " " + names, [r + v for r, v in zip(rows, values, strict=True)])

    add_columns("WEB-003", "EvidenceHost EvidenceSite EvidencePath",
                [(host.lower() if site else "", site.lower() if host else "", path.lower())
                 for host, site, *_ in labels["WEB-003"][1]])
    add_columns("CLD-001", "GuestKey", [(f"/synthetic/vm1|row{ms}",)
                                        for ms in (999, 1000, 1001, 2300, 300000)])
    add_columns("CLD-002", "KeyedFailureRows GuestKeys",
                [(3, ("/synthetic/vm1|row10", "/synthetic/vm1|row11", "/synthetic/vm2|row12"))])
    add_columns("AD-001", "ContextState",
                [("check_4886",), ("insufficient_keys",), ("insufficient_keys",)])
    add_columns("AD-003", "KnownSessionRows", [(2,), (0,), (0,)])
    add_columns("COR-001", "LinkableRows OperationRefs",
                [(2, ("/synthetic/vm1|row1001", "/synthetic/vm1|row2300"))])
    if kql:
        add_columns("AD-001", "ReceiptState",
                    [("unique_receipt",), ("insufficient_keys",), ("insufficient_keys",)])
        add_columns("AD-003", "MatchedSourceRows ReviewSources",
                    [(2, ("10/192.0.2.3", "11/192.0.2.3")), (0, ()), (0, ())])
        add_columns("AD-001", "LastEvent TimeGenerated", [(2, 2), (3, 3), (4, 4)])
        add_columns("AD-003", "LastEvent TimeGenerated", [(11, 11), (12, 12), (13, 13)])
        add_columns("COR-001", "LastRun TimeGenerated", [(2300, 2300)])
        add_columns("COR-002", "TimeGenerated", [(1010,), (122000,)])
    else:
        add_columns("AD-001", "ReceiptReviewFrom", [(-299999,), (-299997,), (-299996,)])
        # Bulk create uses zero-based document IDs. The live lab owns one index per stream.
        for rule, stream, ids in [("WEB-001", "iis.access", ("0", "1", "4")),
                                  ("AD-002", "system.security", ("5", "6", "7"))]:
            name = stream
            if owned is not None:
                matches = [idx for alias, idx in owned.items() if alias.startswith(f"logs-{stream}-artex")]
                check(len(matches) == 1, f"Expected one fixture index for {stream}")
                name = matches[0]
            add_columns(rule, "_index _id", [(name, doc) for doc in ids])
    return labels


def compact(name):
    return name if name in ("TimeGenerated", "_index", "_id") else name.lower().replace("_", "")


def verify(rule, rows, expectation):
    columns, want = expectation
    observed = []
    for row in rows:
        rec = {compact(k): v for k, v in row.items()}
        for col in columns.split():
            key = compact(col)
            check(key in rec and rec[key] is not None, f"{rule} missing {col}")
            if col in SET_FIELDS:
                values = rec[key]
                if isinstance(values, str):  # Kusto can serialize dynamic arrays as JSON.
                    values = json.loads(values)
                check(isinstance(values, list) and all(isinstance(v, str) for v in values),
                      f"{rule} invalid {col}")
                rec[key] = tuple(sorted(values))
            if col in TIME_FIELDS:
                instant = datetime.fromisoformat(rec[key])
                rec[key] = (instant - BASE) / timedelta(milliseconds=1)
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
    if args.engine == "esql":
        labels = expected(False, lab.owned)
    plan["observed"] = {}
    for rule, query in queries.items():
        rows = lab.query(query)
        verify(rule, rows, labels[rule])
        plan["observed"][rule] = len(rows)
    plan["status"] = "passed"
    print(json.dumps(plan, indent=2))


if __name__ == "__main__":
    main()
