"""Regression controls for the tuned COR-002 ES|QL query."""
import argparse
import json
import sys
from unittest.mock import patch

sys.dont_write_bytecode = True
import run
from fixtures import iso

WAF = "azure.application_gateway"
IIS = "iis.access"


def fixtures():
    """Each case owns a trace. Labels are independent of the query predicates."""
    events = {WAF: [], IIS: []}
    names, expected = {}, {}

    def case(name, match=False, *, action="Detected", method="GET", code=200,
             path="/backups/sample.sql", web=1000, waf=(1010,), key=None, split=False):
        trace = key if key is not None else f"a{len(names) + 1:031x}"
        names[trace] = name
        raw = trace[:8] + "-" + trace[8:] if len(trace) == 32 else trace
        for ms in waf:
            events[WAF].append({"@timestamp": iso(ms), "event.dataset": WAF,
                                "event.action": action, "mizan.trace_id": trace.upper()})
        if web is not None:
            events[IIS].append({"@timestamp": iso(web), "event.dataset": IIS,
                                "http.response.status_code": code, "url.path": path,
                                "http.request.method": method,
                                "mizan.trace_id": "b" + trace[1:] if split else raw})
        if match:
            expected[trace] = dict(TraceKey=trace, Bucket2m=iso(web // 120000 * 120000),
                                   FirstWaf=iso(min(waf)), LastIIS=iso(web), WafRows=len(waf),
                                   WafSeconds=len({ms // 1000 for ms in waf}), IISRows=1)

    case("standard", True)
    case("waf_before_iis", True, web=1040)
    case("mixed_case", True, action="dEtEcTeD", method="gEt", path="/BACKUPS/Test.SQL")
    case("same_time", True, web=1010)
    case("same_second_and_double", True, waf=(1111, 1111, 1120, 2222))
    case("last_millisecond_in_bucket", True, web=119999)
    case("adjacent_buckets", web=120000, waf=(119999,))
    case("both_at_new_bucket", True, web=120000, waf=(120000,))
    case("waf_matched", action="Matched")
    case("waf_blocked", action="Blocked")
    case("206_only", code=206)
    case("zip_only", path="/backups/sample.sql.zip")
    case("206_zip", code=206, path="/backups/sample.sql.zip")
    case("unrelated_directory", path="/reports/sample.sql")
    case("post", method="POST")
    case("404", code=404)
    case("missing_iis", web=None)
    case("missing_waf", waf=())
    case("split_trace", split=True)
    case("short_trace", key="c" * 31)
    case("long_trace", key="d" * 33)
    case("invalid_trace", key="x" * 32)
    case("empty_trace", key="")
    run.check(len(names) == len(set(names.values())) == 23 and len(expected) == 7,
              "Unexpected COR-002 case count")
    return events, names, expected


def verify(rows, expected):
    """Compare every field, including types and multiplicity, in any result order."""
    seen = set()
    for row in rows:
        key = row.get("TraceKey")
        run.check(isinstance(key, str) and key in expected, "Unexpected COR-002 trace")
        run.check(key not in seen, "Duplicate COR-002 group")
        seen.add(key)
        target = expected[key]
        run.check(row.keys() == target.keys(), "Unexpected COR-002 columns")
        for field, value in target.items():
            run.check(type(row[field]) is type(value) and row[field] == value,
                      f"Wrong {field} for {key}")
    run.check(seen == expected.keys(), "Missing COR-002 group")


def self_test(names, expected):
    rows = list(expected.values())
    verify(rows[::-1], expected)

    def reject(altered):
        try:
            verify(altered, expected)
        except ValueError:
            return
        raise RuntimeError("Comparator accepted an altered result")

    reject(rows[1:])
    reject(rows + rows[:1])
    reject([rows[1], *rows[1:]])
    reject([rows[0] | {"IISRows": True}, *rows[1:]])
    for field in rows[0]:
        reject([{k: v for k, v in rows[0].items() if k != field}, *rows[1:]])
        reject([rows[0] | {field: "wrong"}, *rows[1:]])
    for trace in names.keys() - expected.keys():
        reject([*rows, rows[0] | {"TraceKey": trace}])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--dry-run", action="store_true")
    mode.add_argument("--engine", choices=["esql"])
    parser.add_argument("--confirm-disposable", action="store_true")
    args = parser.parse_args()
    if args.engine and not args.confirm_disposable:
        parser.error("Use --confirm-disposable only for a dedicated fresh loopback lab")
    with patch("socket.socket", side_effect=AssertionError("Offline preflight")):
        query = run.prepare("esql")[2]["COR-002"]
        events, names, expected = fixtures()
        counts = {key: len(rows) for key, rows in events.items()}
        run.check(counts == {WAF: 25, IIS: 22}, "Unexpected input counts")
        inputs = {key: run.index(rows) for key, rows in events.items()}
        self_test(names, expected)
    if args.dry_run:
        print(json.dumps({"status": "offline checks passed, no engine contacted",
                          "counts": counts, "names": names, "expected": expected}, indent=2))
        return
    sys.path.insert(0, str(run.BASELINE))
    from local_lab import Elastic
    lab = Elastic()
    lab.prepare(inputs, counts)
    rows = lab.query(query)
    verify(rows, expected)
    print(f"PASS COR-002 ES|QL · {len(names)} scenarios, {len(rows)} groups")


if __name__ == "__main__":
    main()
