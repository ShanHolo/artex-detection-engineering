"""Model AOF-CLD-001 to 003 with synthetic defaults and optional offline replay."""
import argparse
from collections import Counter, defaultdict
from datetime import timedelta
from pathlib import Path
import gzip
import hashlib
import json

from guest_context import activity, pair, processes
from azure_events import AZ_CLAIM, END, ES_CLAIM, OPS, RC, RULES, START, check, parse

CHAPTER = Path(__file__).resolve().parents[3] / "02-cloud-detection-engineering"


def evaluate(records):
    groups = defaultdict(list)
    singles = {1: [], 3: []}
    for rec in records:
        t, op, result, sub, vm = rec[:5]
        if op == RC and result == "success":
            singles[1].append(rec)
        elif op == RC and result == "failure" and vm and sub:
            groups[sub, t.replace(second=0, microsecond=0)].append(rec)
        elif op in OPS and result == "success":
            singles[3].append(rec)
    matched = {k: v for k, v in groups.items() if len({r[4] for r in v}) >= 2}
    counts = [len(singles[1]), len(matched), len(singles[3])]
    report = {"counts": counts, "storage_classes": dict(Counter(OPS[r[1]] for r in singles[3]))}
    rows2 = [r for g in matched.values() for r in g]
    report["failure_groups"] = {
        "contributing_rows": len(rows2),
        "largest_vm_count": max((len({r[4] for r in g}) for g in matched.values()), default=0),
        "rows_with_caller": sum(bool(r[6] and r[7]) for r in rows2),
        "groups_with_multiple_known_callers": sum(
            len({r[6:8] for r in g if r[6] and r[7]}) > 1 for g in matched.values()),
    }
    for i, events in singles.items():
        ids = [r[-1] for r in events if r[-1]]
        known = [r[6:8] for r in events if r[6] and r[7]]
        report[RULES[i-1]] = {
            "rows_with_caller": len(known), "distinct_tenant_caller_pairs": len(set(known)),
            "distinct_resources": len({r[4] for r in events if r[4]}),
            "rows_without_local_key": len(events) - len(ids),
            "distinct_local_keys": len(set(ids)),
            "repeat_key_rows": len(ids) - len(set(ids)),
            "replayed_twice_kept_with_exact_id_dedup": len(set(ids)) + 2 * (len(events) - len(ids))}
    signatures = {i: Counter(r[:-1] for r in events)
                  for i, events in [(1, singles[1]), (2, rows2), (3, singles[3])]}
    return report, signatures


def fixture(elastic, *, t="2026-01-15T12:00:00Z", op=RC, result="Success", sub="lab",
            vm="vm1", cid="op1", tenant="tenant", caller="app", eid="event1", index="idx"):
    if elastic:
        return {"_index": index, "_id": eid, "_source": {
            "@timestamp": t, "event": {"action": op, "outcome": result},
            "azure": {"subscription_id": sub, "resource": {"id": vm}, "tenant_id": tenant,
                      "correlation_id": cid, "activitylogs": {"identity": {
                          "claims": {ES_CLAIM + "objectidentifier": caller}}}}}}
    return {"TimeGenerated": t, "OperationNameValue": op, "ActivityStatusValue": result,
            "SubscriptionId": sub, "_ResourceId": vm, "CorrelationId": cid, "EventDataId": eid,
            "Claims_d": {AZ_CLAIM+"tenantid": tenant, AZ_CLAIM+"objectidentifier": caller}}


def synthetic():
    a, b, c = OPS
    fail = {"result": "failure"}
    other = {"result": "Failed", "vm": "vm2"}
    tests = [
        ("automation_approved", [{}], [1, 0, 0], True),
        ("signed_off_rollout", [fail, other], [0, 1, 0], True),
        ("approved_storage_admin", [{"op": c}], [0, 0, 1], True),
        ("ordinary_read", [{"op": RC[:-6]+"read"}], [0, 0, 0], True),
        ("single_vm_retry", [fail, fail], [0, 0, 0], True),
        ("storage_read", [{"op": c.replace("listkeys/action", "read")}], [0, 0, 0], True),
        ("case_and_synonym", [{"op": RC.upper(), "result": "sUcCeEdeD"}], [1, 0, 0], False),
        ("nonterminal", [{"result": "Start"}, {"result": "Accept"}], [0, 0, 0], False),
        ("missing_context", [{"caller": None, "tenant": None, "cid": None, "vm": None}], [1, 0, 0], False),
        ("same_correlation_distinct_events", [{}, {"eid": "event2"}], [2, 0, 0], False),
        ("repeat_delivery", [{}, {}], [2, 0, 0], False),
        ("retain_missing_event_id", [{"eid": None}], [1, 0, 0], False),
        ("different_subscription", [fail, dict(other, sub="lab2")], [0, 0, 0], False),
        ("blank_resource", [fail, dict(other, vm="   ")], [0, 0, 0], False),
        ("blank_subscription", [dict(fail, sub=""), dict(other, sub="")], [0, 0, 0], False),
        ("normalized_duplicate", [fail, dict(other, vm=" VM1 ", sub=" LAB ")], [0, 0, 0], False),
        ("different_callers", [fail, dict(other, caller="second"), fail], [0, 1, 0], False),
        ("no_caller", [dict(fail, caller=None), dict(other, tenant=None)], [0, 1, 0], False),
        ("last_ms", [fail, dict(other, t="2026-01-15T12:00:59.999Z")], [0, 1, 0], False),
        ("next_minute", [dict(fail, t="2026-01-15T12:00:59.999Z"),
                         dict(other, t="2026-01-15T12:01:00Z")], [0, 0, 0], False),
        ("mixed_outcome", [fail, dict(other, result="Success")], [1, 0, 0], False),
        ("storage_classes", [{"op": op.upper(), "eid": str(i)} for i, op in enumerate((a,b,c))], [0, 0, 3], False),
        ("storage_missing_caller", [{"op": b, "caller": None}], [0, 0, 1], False),
        ("storage_failure", [{"op": a, "result": "failed"}], [0, 0, 0], False),
        ("operation_suffix", [{"op": b+"/x"}], [0, 0, 0], False),
        ("adjacent_write", [{"op": RC.replace("/action", "/write")}], [0, 0, 0], False)]
    for name, rows, want, _ in tests:
        for elastic in [False, True]:
            report, _ = evaluate(parse(fixture(elastic, **r), elastic) for r in rows)
            check(report["counts"] == want, name)
            one, group = report[RULES[0]], report["failure_groups"]
            dedup = one["replayed_twice_kept_with_exact_id_dedup"]
            if name in ("same_correlation_distinct_events", "retain_missing_event_id"):
                check(dedup == 2, name)
            if name == "repeat_delivery":
                check(dedup == 1, name)
            if name == "missing_context":
                check(one["rows_with_caller"] == 0, name)
            if name == "different_callers":
                check(group["groups_with_multiple_known_callers"] == 1 and
                      group["contributing_rows"] == 3 and group["largest_vm_count"] == 2, name)
            if name == "no_caller":
                check(group["rows_with_caller"] == 0, name)
            if name == "storage_classes":
                check(report["storage_classes"] == {value: 1 for value in OPS.values()}, name)
    check(evaluate([parse(fixture(True), True), parse(fixture(True, index="other"), True)])[0][RULES[0]]["distinct_local_keys"] == 2,
          "Composite Elastic document identity")
    return {"scenarios_per_export": len(tests), "both_exports": "passed",
            "authorized_controls": sum(x[-1] for x in tests),
            "authorized_controls_matching": [n for n, _, v, benign in tests if benign and any(v)],
            "labels": [x[0] for x in tests], "elastic_index_scoping": "passed"}


def guest_cases():
    vm = "/subscriptions/lab/resourcegroups/g/providers/microsoft.compute/virtualmachines/vm1"
    start = START + timedelta(seconds=1)

    def event(offset, state, **changes):
        args = dict(vm=vm, result=state, t=(start + timedelta(seconds=offset)).isoformat(), eid=state)
        return parse(fixture(False, **{**args, **changes}), False)

    a, b, c = event(0, "Start"), event(1, "Accept"), event(3, "Success")
    failure = event(3, "Failure")
    p = ("vm1", start + timedelta(seconds=2), "p1", 1)
    other = [event(i, s, cid="other") for i, s in enumerate(("Start", "Accept", "Success"))]
    checks = [
        ("reversed_delivery", [c,b,a], [p], "success"),
        ("single_accepted_failure", [a,b,failure], [p], "failure"),
        ("no_accept", [a,failure], [p], None),
        ("missing_process", [a,b,c], [], None),
        ("overlap", [a,b,c,*other], [p], None),
        ("repeat_delivery", [a,a,b,c,c], [p], "success"),
        ("multiple_candidates", [a,b,c], [p, (*p[:2], "p2", 2)], None),
        ("same_entity_reused", [a,b,c], [p, ("vm1", START, "p1", 2)], None),
        ("host_collision", [a,b,c,event(0, "Start", vm=vm.replace("/g/", "/h/"))], [p], None),
        ("caller_change", [a,b,event(3, "Failure", caller="other")], [p], None),
        ("tenant_change", [a,b,event(3, "Success", tenant="other")], [p], None),
        ("no_operation_id", [a,b,event(3, "Success", cid="")], [p], None),
        ("invalid_key", [event(i, s, cid="op|2") for i, s in enumerate(("Start","Accept","Success"))], [p], None),
        ("conflicting_results", [a,b,c,failure], [p], None),
        ("before_accept", [a,b,c], [("vm1", start, "p", 3)], None),
        ("after_close", [a,b,c], [("vm1", END, "p", 4)], None),
        ("after_exercise_close", [a,b,event(36000,"Failure")], [p], "failure"),
    ]
    for name, rows, launches, expected in checks:
        got = pair(rows, launches)
        check([r["outcome"] for r in got.values()] == ([] if expected is None else [expected]), name)
    check(evaluate([a,b,failure])[0]["counts"] == [0,0,0], "single-VM threshold")
    return [case[0] for case in checks]


def guest_replay(root):
    launches = processes(root)
    azure, elastic = (pair(activity(root, source), launches) for source in (False, True))
    check(azure == elastic, "VM context source parity")
    check(len({row["sysmon_line"] for row in azure.values()}) == len(azure), "Process reuse")
    failure_minutes = defaultdict(set)
    for t, _, result, sub, vm, *_ in activity(root, False):
        if result == "failure" and sub and vm:
            failure_minutes[sub, t.replace(second=0, microsecond=0)].add(vm)
    failures = [r for r in azure.values() if r["outcome"] == "failure"]
    outside = sum(len(failure_minutes[key[0].split("/")[2], r["end_utc"].replace(second=0, microsecond=0)]) == 1
                  for key, r in azure.items() if r["outcome"] == "failure")
    check((len(azure), len(failures), outside) == (346, 2, 2), "Expected lab associations")
    return {"unique_successes_with_process": len(azure) - len(failures),
            "accepted_failures_with_process": len(failures),
            "failure_outcomes_after_exercise": sum(r["end_utc"] >= END for r in failures),
            "outside_multi_vm_threshold": outside, "both_cloud_exports_agree": True}


def replay(root):
    az, es = root / "Azure Logs", root / "ELK Logs/ELASTIC-LIVE-20261207"
    name, stream = "law-mizan-soc/AzureActivity.jsonl.gz", "logs-azure.activitylogs-mizan"
    sums = {v.split()[-1].removeprefix("*").removeprefix("./"): v.split()[0]
            for v in (az/"SHA256SUMS").read_text().splitlines() if v.strip()}
    sha = json.loads((es/"manifest.json").read_text())["streams"][stream]["sha256"]
    base = json.loads((CHAPTER/"replay-results.json").read_text())
    out = {"sha256_verified": 2, "order": RULES,
           "start_inclusive": START.isoformat(), "end_exclusive": END.isoformat()}
    parity = []
    for label, path, digest in [("Azure", az/name, sums[name]), ("Elastic", es/"events"/(stream+".ndjson.gz"), sha)]:
        with path.open("rb") as f:
            check(hashlib.file_digest(f, "sha256").hexdigest() == digest.lower(), "Bad input hash")
        elastic = label == "Elastic"
        periods = {"before": [], "run": [], "after": []}
        with gzip.open(path) as f:
            for raw in f:
                rec = parse(json.loads(raw), elastic)
                t = rec[0]
                periods["before" if t < START else "run" if t < END else "after"].append(rec)
        out[label] = {}
        for p, rows in periods.items():
            report, sig = evaluate(rows)
            expected = [base[label]["rules"][rid][p]["count"] for rid in RULES]
            check(report["counts"] == expected, label+" baseline coverage "+p)
            out[label][p] = report
            if p == "run":
                parity.append(sig)
    out["base_counts_all_periods"] = "passed"
    out["matched_rows_with_normalized_context_equal"] = {
        RULES[i-1]: parity[0][i] == parity[1][i] for i in [1,2,3]}
    check(all(out["matched_rows_with_normalized_context_equal"].values()), "Azure/Elastic context mismatch")
    out["vm_context"] = guest_replay(root)
    return out


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--dataset", type=Path)
    args = cli.parse_args()
    result = {"scope": "Offline predicate simulation only", "synthetic": synthetic()}
    result["synthetic"]["vm_context_checks"] = guest_cases()
    if args.dataset:
        result["replay"] = replay(args.dataset)
    print(json.dumps(result, indent=2, sort_keys=True))
