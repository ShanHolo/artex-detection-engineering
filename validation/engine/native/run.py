"""Generate native-engine fixtures offline or use a guarded disposable loopback lab."""
import argparse
from collections import defaultdict
from datetime import datetime, timedelta
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
CHAPTERS = ("03-active-directory-detection", "04-cross-domain-correlation")
PINNED = json.loads((HERE / "queries.json").read_text())
SCHEMAS = {
    "SecurityEvent": {
        "EventID": "int", "Computer": "string", "EventRecordId": "string",
        "Requester": "string", "RequestId": "string", "TargetUserName": "string",
        "TargetSid": "string", "SubjectUserName": "string", "ObjectServer": "string",
        "AccessMask": "string", "Properties": "string", "Keywords": "string"},
    "AADServicePrincipalSignInLogs": {
        "AADTenantId": "string", "ServicePrincipalId": "string", "ResultType": "string"},
    "AzureActivity": {
        "Claims_d": "dynamic", "OperationNameValue": "string", "ActivityStatusValue": "string"},
    "AGWFirewallLogs": {"Action": "string", "TransactionId": "string"},
    "MizanIIS_CL": {"Method": "string", "Status": "long", "UriStem": "string", "TraceId": "string"},
}


def load(chapter):
    spec = importlib.util.spec_from_file_location(chapter, ROOT / "validation" / chapter / "tests.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[chapter] = mod
    spec.loader.exec_module(mod)
    return mod


def check(ok, message):
    if not ok:
        raise ValueError(message)


def stamp(text):
    return int(round(datetime.fromisoformat(text).timestamp() * 1000))


def batch(engine):
    """Separate scenarios by 10 aligned minutes so keys and buckets cannot cross."""
    ad, cor = load("ch03"), load("ch04")
    kql = engine == "kql"
    inputs = defaultdict(list)
    expected = {"AD-001": [], "AD-002": [], "AD-003": []}
    source = "SecurityEvent" if kql else "system.security"
    for number, case in enumerate(ad.fixtures(), 1):
        row = case["azure" if kql else "elastic"]
        if row is None:
            continue
        time = cor.iso(cor.BASE + timedelta(seconds=number))
        if kql:
            row.update(TimeGenerated=time, Computer="LAB1", EventRecordId=str(number),
                       RequestId=str(number), SubjectUserName="lab", TargetSid="fixture")
        else:
            row["@timestamp"] = time
            row["winlog"].update(computer_name="LAB1", record_id=number)
            row["winlog"]["event_data"].update(RequestId=str(number), SubjectUserName="lab",
                                                TargetSid="fixture")
        inputs[source].append(row)
        if case["expected"]:
            expected[f"AD-{case['expected']:03d}"].append((number,))
    cases = {"AD": len(inputs[source])}
    for i, minutes in [(1, 5), (2, 2)]:
        rid = f"COR-{i:03d}"
        expected[rid] = []
        scenarios = cor.cases(i)
        cases[rid] = len(scenarios)
        for j, case in enumerate(scenarios):
            start = cor.BASE + timedelta(minutes=j * 10)
            streams = cor.native_rows(i, case, "Azure" if kql else "Elastic", base=start)
            for name, rows in streams.items():
                inputs[name].extend(rows)
            check(all(0 <= e.ms < 600000 for e in case.rows), "Scenario overlap")
            if not case.expected:
                continue
            # Every row in the positive fixtures participates in its own group.
            groups = defaultdict(lambda: ([], []))
            for e in case.rows:
                ids = ((e.tenant.lower(), e.principal.lower()) if i == 1
                       else (e.trace.replace("-", "").lower(),))
                t = stamp(cor.iso(start)) + e.ms
                bucket = t - t % (minutes * 60000)
                groups[(bucket, *ids)][int(e.kind in ("run", "iis"))].append(t)
            check(len(groups) == case.expected, f"Unexpected groups: {case.label}")
            for key, (a, b) in groups.items():
                expected[rid].append((*key, min(a), max(b), len(a), len(b)))
    return dict(inputs), expected, cases


def render(k, value):
    if k == "string":
        return json.dumps(value or "")
    if k == "dynamic":
        return "dynamic(" + json.dumps(value) + ")"
    if k == "datetime":
        return f"datetime({value})"
    return str(int(value))


def table(name, rows):
    fields = {"TimeGenerated": "datetime", **SCHEMAS[name]}
    header = ", ".join(f"{key}:{kind}" for key, kind in fields.items())
    body = ",\n".join(", ".join(render(k, r.get(f)) for f, k in fields.items()) for r in rows)
    return f"let {name} = datatable({header})[\n{body}\n];\n"


def flatten(row, prefix=""):
    result = {}
    for k, v in row.items():
        name = prefix + k
        if isinstance(v, dict):
            result.update(flatten(v, name + "."))
        else:
            result[name] = v
    return result


def elastic_payload(rows):
    flat = [flatten(r) for r in rows]
    types = {"@timestamp": "date", "event.ingested": "date", "winlog.record_id": "long",
             "http.response.status_code": "integer"}
    properties = {k: {"type": types.get(k, "keyword")} for k in sorted(set().union(*flat))}
    mapping = {"dynamic": "strict", "subobjects": False, "properties": properties}
    lines = []
    for i, doc in enumerate(flat):
        lines.extend([json.dumps({"create": {"_id": str(i)}}), json.dumps(doc)])
    return mapping, ("\n".join(lines) + "\n").encode()


def normalize(rid, row):
    r = {k.lower(): v for k, v in row.items()}
    if rid.startswith("AD"):
        return (int(r["eventrecordid" if "eventrecordid" in r else "winlog.record_id"]),)
    if rid == "COR-001":
        return (stamp(r["bucket5m"]), r["tenantkey"], r["principalkey"],
                stamp(r["firstsignin"]), stamp(r["lastrun"]), int(r["signinrows"]), int(r["runrows"]))
    return (stamp(r["bucket2m"]), r["tracekey"], stamp(r["firstwaf"]), stamp(r["lastiis"]),
            int(r["wafrows"]), int(r["iisrows"]))


def prepare(engine):
    rows, expected, cases = batch(engine)
    if engine == "kql":
        data = {n: table(n, entries) for n, entries in rows.items()}
    else:
        data = {n: elastic_payload(entries) for n, entries in rows.items()}
    texts = {}
    for rid in expected:
        name = "sentinel.kql" if engine == "kql" else "elastic.esql"
        p = ROOT / CHAPTERS[int(rid.startswith("COR"))] / "detections" / ("AOF-" + rid) / name
        raw = p.read_bytes()
        check(sha256(raw).hexdigest() == PINNED[p.relative_to(ROOT).as_posix()], f"Review changed query {p}")
        text = raw.decode("utf-8")
        if engine == "kql":
            text = "".join(t for n, t in data.items() if n in text) + text
        texts[rid] = text
    check(len(texts) == 5 and len(rows) == 5, "Incorrect plan")
    info = {"scenarios": cases, "input_rows": {k: len(v) for k, v in rows.items()},
            "expected_total_by_query": {k: len(v) for k, v in expected.items()}}
    return data, texts, expected, info


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--dry-run", action="store_true")
    modes.add_argument("--engine", choices=["kql", "esql"])
    parser.add_argument("--confirm-disposable", action="store_true")
    args = parser.parse_args()
    if args.dry_run:
        print(json.dumps({"status": "plan only, no engine contacted",
                          **{e: prepare(e)[-1] for e in ("kql", "esql")}}, indent=2))
        return
    if not args.confirm_disposable:
        parser.error("Live runs require an isolated disposable instance and --confirm-disposable")
    data, queries, expected, info = prepare(args.engine)
    from local_lab import Elastic, Kusto
    lab = Kusto() if args.engine == "kql" else Elastic()
    lab.prepare(data, info["input_rows"])
    for rid, text in queries.items():
        got = sorted(normalize(rid, r) for r in lab.query(text))
        check(got == sorted(expected[rid]), f"Mismatch for {rid}, got {len(got)} rows")
    print(json.dumps({"engine": args.engine, "status": "native checks passed", **info}, indent=2))


if __name__ == "__main__":
    main()
