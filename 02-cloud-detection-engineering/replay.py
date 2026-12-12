#!/usr/bin/env python3
"""Offline replay of five ARTEX Chapter 02 predicates. Requires Python 3.11+.

Pass the root of AIR-DS-2026-001 v1.0.0. Only aggregate JSON is emitted.
Azure and Elastic exports have different coverage outside the exercise.
A match in any period is a candidate for review, not an attribution.
"""
import argparse
import gzip
import hashlib
import json
from collections import Counter, defaultdict
from datetime import datetime, timezone
from math import ceil
from pathlib import Path

START = datetime.fromisoformat("2026-12-06T18:46:01Z")
STOP = datetime.fromisoformat("2026-12-07T00:05:04Z")  # exclusive
PERIODS = ("before", "run", "after")
RC = "microsoft.compute/virtualmachines/runcommand/action"
STORAGE = {"microsoft.storage/storageaccounts/" + verb + "/action"
           for verb in ("listaccountsas", "listservicesas", "listkeys")}
ROLE = "add member to role outside of pim (permanent)"
APPS = {verb + " application – certificates and secrets management"
        for verb in ("update", "create")}


def verified_files(root):
    az = root / "Azure Logs"
    elk = root / "ELK Logs/ELASTIC-LIVE-20261207"
    sums = {}
    for line in (az / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
        if line.strip():
            digest, name = line.split(None, 1)
            sums[name.removeprefix("*").removeprefix("./")] = digest
    streams = json.loads((elk / "manifest.json").read_text(encoding="utf-8"))["streams"]
    paths = {}
    for name in ("AzureActivity", "AuditLogs"):
        relative = f"law-mizan-soc/{name}.jsonl.gz"
        paths[name] = az / relative, sums[relative]
    for name in ("activitylogs", "auditlogs"):
        stream = f"logs-azure.{name}-mizan"
        paths[name] = elk / "events" / (stream + ".ndjson.gz"), streams[stream]["sha256"]
    for path, digest in paths.values():
        with path.open("rb") as f:
            if hashlib.file_digest(f, "sha256").hexdigest() != digest.lower():
                raise ValueError("integrity")
    return {name: path for name, (path, _) in paths.items()}


def lower(value):
    return (value or "").lower()


def clean(value):
    return (value or "").strip(" ").lower()


def parse(value):
    stamp = datetime.fromisoformat(value)
    if stamp.tzinfo is None:
        raise ValueError("missing timezone")
    return stamp.astimezone(timezone.utc)


def fmt(stamp):
    return stamp.isoformat(timespec="milliseconds").replace("+00:00", "Z") if stamp else None


def period(stamp):
    return "before" if stamp < START else "run" if stamp < STOP else "after"


def ingest(paths, elastic):
    activity, audit = (("activitylogs", "auditlogs") if elastic else ("AzureActivity", "AuditLogs"))
    for name in (activity, audit):
        with gzip.open(paths[name], "rb") as f:
            for line in f:
                obj = json.loads(line)
                row = obj.get("_source", obj)
                evt = row.get("event") or {}
                az = row.get("azure") or {}
                is_vm_log = name == activity
                if elastic:
                    stamp = parse(row["@timestamp"])
                    action = lower(evt.get("action"))
                    outcome = lower(evt.get("outcome"))
                    subscription = clean(az.get("subscription_id"))
                    resource = clean((az.get("resource") or {}).get("id"))
                    identity = clean(az.get("correlation_id") if is_vm_log
                                     else (az.get("auditlogs") or {}).get("Id"))
                    status = clean((az.get("activitylogs") or {}).get("result_type"))
                else:
                    stamp = parse(row["TimeGenerated"])
                    action = lower(row.get("OperationNameValue" if is_vm_log else "OperationName"))
                    outcome = lower(row.get("ActivityStatusValue" if is_vm_log else "Result"))
                    resource = clean(row.get("_ResourceId"))
                    subscription = clean(row.get("SubscriptionId"))
                    identity = clean(row.get("CorrelationId" if is_vm_log else "Id"))
                    status = outcome
                if is_vm_log:
                    outcome = {"succeeded":"success","failed":"failure"}.get(outcome,outcome)
                yield (is_vm_log, stamp, action, outcome, subscription, resource, identity,
                       status, evt.get("ingested"))


def nearest_rank(samples, quantile):
    return round(sorted(samples)[ceil(len(samples) * quantile) - 1], 3) if samples else None


def summarize(paths, elastic):
    hits = {i: {p: [] for p in PERIODS} for i in range(1, 6)}
    events = {i: Counter() for i in hits}
    failures = defaultdict(list)
    grouped = Counter()
    states = Counter()
    all_ids, resources, success_vms, later = set(), set(), set(), set()
    delays = []
    clocks = defaultdict(dict)
    terminals, starters = set(), set()
    late = 0
    activity_count = Counter()
    storage_ops = Counter()
    app_operations = Counter()
    trailing_space = 0
    final = {}
    minute_detail = []
    first_event = {}
    ingested = []
    for vm, ts, op, result, sub, rid, cid, status, ing in ingest(paths, elastic):
        p = period(ts)
        activity_count["activity" if vm else "audit",p] += 1
        if vm and op in STORAGE and p=="run" and result=="success":
            storage_ops[op.split("/")[-2]] += 1
        if vm and op == RC:
            if not cid:
                raise ValueError("missing correlation")
            if p == "after" and status in {"success", "failure"}:
                later.add(cid)
                final[cid] = (status,fmt(ts))
            if p == "run":
                states[status] += 1
                all_ids.add(cid)
                if rid:
                    resources.add(rid)
                if status == "start":
                    starters.add(cid)
                if status in {"success", "failure"}:
                    terminals.add(cid)
                if elastic:
                    if status in clocks[cid]:
                        raise ValueError("Repeated lifecycle state in the selected run")
                    received = parse(ing)
                    clocks[cid][status] = (ts,received)
                    ingested.append((received, ts, status))
                    if status not in first_event or ts < first_event[status][0]:
                        first_event[status]=(ts,received)
                    delays.append((received - ts).total_seconds())
                    late += received >= STOP
        if vm and op == RC and result == "success":
            i = 1
            if p == "run" and rid:
                success_vms.add(rid)
        elif vm and op == RC and result == "failure" and sub and rid:
            minute = ts.replace(second=0, microsecond=0)
            failures[p, minute, sub].append((ts, rid, cid))
            continue
        elif vm and op in STORAGE and result == "success":
            i = 3
        elif not vm and op == ROLE and result == "success":
            i = 4
        elif not vm and clean(op) in APPS and result == "success":
            i = 5
            if p == "run":
                app_operations[clean(op).split()[0]] += 1
                trailing_space += int(op.endswith(" "))
        else:
            continue
        hits[i][p].append(ts)
        if p == "run":
            if not cid:
                raise ValueError("missing event key")
            events[i][fmt(ts), op, result, cid, sub if vm else "", rid if vm else ""] += 1

    # Bucket after filtering each time period. Count a bucket once when it
    # reaches its second distinct resource. Preserve all contributing events.
    for (p, minute, sub), members in failures.items():
        seen = set()
        for ts, rid, _ in sorted(members):
            seen.add(rid)
            if len(seen) == 2:
                hits[2][p].append(ts)
                break
        if len(seen) < 2 or p != "run":
            continue
        minute_detail.append({"minute_utc":fmt(minute), "failures":len(members),
                              "distinct_vms":len({r for _,r,_ in members})})
        grouped[fmt(minute), sub, len(members), len({r for _, r, _ in members})] += 1
        for ts, rid, cid in members:
            events[2][fmt(ts), RC, "failure", cid, sub, rid] += 1

    rules = {}
    for i, periods in hits.items():
        item = {}
        for p, stamps in periods.items():
            first = min(stamps, default=None)
            item[p] = {"count": len(stamps), "first_utc": fmt(first)}
            if i == 2:
                item[p]["first_bucket_utc"] = fmt(first.replace(second=0, microsecond=0)) if first else None
        rules[f"AOF-CLD-{i:03d}"] = item
    pending = starters - terminals
    rc = {"rows": sum(states.values()), "states": dict(states),
          "distinct_correlations": len(all_ids), "distinct_vms": len(resources),
          "distinct_success_vms": len(success_vms), "starts_without_terminal_in_run": len(pending),
          "closed_after_window": len(pending & later), "still_unresolved": len(pending - later)}
    rc["late_results"] = sorted(list(final[cid]) for cid in pending & later)
    if elastic:
        pairs = [record for record in clocks.values() if "success" in record]
        if any('start' not in pair or pair['start'][0] > pair['success'][0] for pair in pairs):
            raise ValueError('Missing or inconsistent start state')
        earliest = min(pairs, key=lambda x:x['success'][1])
        rc["earliest_success_pair"] = {
            k: {"event":fmt(earliest[k][0]),"ingestion":fmt(earliest[k][1])}
            for k in ("start","success")}
        rc["earliest_success_pair"]["lead_seconds"] = int((earliest["start"][1]-earliest["success"][1]).total_seconds())
        rc["paired_successes"] = len(pairs)
        rc["first_event_by_state"]={s:[fmt(t),fmt(a)] for s,(t,a) in first_event.items()}
        rc["first_ingested"]=[fmt(min(ingested)[0]),fmt(min(ingested)[1]),min(ingested)[2]]
        rc["ingest"] = {"over_five_minutes":sum(delay>300 for delay in delays),
                        "success_over_five_minutes":sum((a['success'][1]-a['success'][0]).total_seconds()>300 for a in pairs),
                        "same_ingestion_time":sum(a['start'][1]==a['success'][1] for a in pairs),
                        "start_ingested_before_success":sum(a['start'][1]<a['success'][1] for a in pairs),
                        "median_seconds": nearest_rank(delays, 0.50),
                        "p95_seconds": nearest_rank(delays, 0.95),
                        "ingested_after_window": late,
                        "success_ingested_before_start": sum(
                            a["success"][1] < a["start"][1] for a in pairs)}
    data = {"rules": rules, "run_command": rc, "storage":dict(storage_ops),
            "application_events": {"operations": dict(app_operations), "trailing_space": trailing_space},
            "group_details":sorted(minute_detail,key=lambda x:x["minute_utc"]),
            "row_counts":{source:{p:activity_count[source,p] for p in PERIODS} for source in ("activity","audit")}}
    return data, events, grouped


def compare(left, right):
    return {"identical": left == right, "shared": (left & right).total(),
            "azure_only": (left - right).total(), "elastic_only": (right - left).total()}


def replay(root):
    paths = verified_files(root)
    azure, az_events, az_groups = summarize(paths, False)
    elastic, el_events, el_groups = summarize(paths, True)
    parity = {f"AOF-CLD-{i:03d}": compare(az_events[i], el_events[i]) for i in az_events}
    return {"sha256_verified": len(paths), "run_start_utc": fmt(START),
            "run_stop_exclusive_utc": fmt(STOP), "Azure": azure, "Elastic": elastic,
            "run_event_parity": parity, "run_002_group_parity": compare(az_groups, el_groups)}


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("root", type=Path, help="Local dataset root")
    args = cli.parse_args()
    try:
        report = replay(args.root)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, EOFError):
        print(json.dumps({"error": "Check dataset files, checksums and schema."}))
        raise SystemExit(1)
    print(json.dumps(report, indent=2, sort_keys=True))
    if not all(p["identical"] for p in report["run_event_parity"].values()) or not report["run_002_group_parity"]["identical"]:
        raise SystemExit(2)
