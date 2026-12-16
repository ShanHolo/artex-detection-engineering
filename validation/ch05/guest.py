"""Reconcile endpoint creation records with Azure VM Run Command for AIR-DS-2026-001 v1.0.0."""
import argparse
from collections import Counter, defaultdict
from datetime import datetime, timedelta
import gzip
import hashlib
import json
from pathlib import Path

START = "2026-12-06T18:46:01Z"
END = "2026-12-07T00:05:04Z"
EXTENSION = "runcommandextension.exe"
OPERATION = "microsoft.compute/virtualmachines/runcommand/action"
AZURE = "Azure Logs/law-mizan-soc/AzureActivity.jsonl.gz"
DEFENDER = "Azure Logs/defender-xdr/hunting/DeviceProcessEvents.jsonl.gz"
SYSMON = "ELK Logs/ELASTIC-LIVE-20261207/events/logs-windows.sysmon_operational-mizan.ndjson.gz"


def utc(s):
    t = datetime.fromisoformat(s)
    if t.utcoffset() != timedelta(0):
        raise ValueError("Expected UTC")
    return t


def fmt(t):
    return t.isoformat(timespec="milliseconds").replace("+00:00", "Z")


T0, T1 = utc(START), utc(END)


def period(t):
    return "before" if t < T0 else ("exercise" if t < T1 else "after")


def counts():
    return {"before": 0, "exercise": 0, "after": 0}


def verified(root, rel, inputs):
    path = root / rel
    elastic = rel == SYSMON
    folder = path.parents[1] if elastic else path.parent
    manifest = json.loads((folder / "manifest.json").read_bytes())
    name = path.name.removesuffix(".ndjson.gz" if elastic else ".jsonl.gz")
    info = manifest["streams" if elastic else "tables"][name]
    with path.open("rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    if digest.lower() != info["sha256"].lower():
        raise ValueError(f"Digest mismatch for {name}")
    total = 0
    with gzip.open(path) as f:
        for total, line in enumerate(f, 1):
            yield total, json.loads(line)
    if total != info["docs" if elastic else "rows"]:
        raise ValueError(f"Row count mismatch for {name}")
    inputs[name] = {"sha256": digest, "rows": total}


def read_cloud(root, inputs):
    groups = defaultdict(dict)
    starts = counts()
    for line, r in verified(root, AZURE, inputs):
        if r["OperationNameValue"].lower() != OPERATION:
            continue
        key = (r["_ResourceId"].lower(), r["CorrelationId"].lower())
        status = r["ActivityStatusValue"].lower()
        t = utc(r["TimeGenerated"])
        if status == "start":
            starts[period(t)] += 1
        if status in groups[key] or not all(key):
            raise ValueError("Ambiguous operation or status")
        groups[key][status] = (t, line)
    windows = []
    hosts = defaultdict(set)
    for (resource, _), events in groups.items():
        if "start" not in events or period(events["start"][0]) != "exercise":
            continue
        name = resource.split("/")[-1]
        hosts[name].add(resource)
        result, = [k for k in ("success", "failure") if k in events]
        a, b = events["start"][0], events[result][0]
        if not a <= events.get("accept", (a,))[0] <= b:
            raise ValueError("Invalid lifecycle ordering")
        windows.append((name, a, b, result, events))
    if any(len(ids) != 1 for ids in hosts.values()):
        raise ValueError("Cloud VM name collision")
    return starts, windows


def read_defender(root, inputs, hosts):
    direct, ancestry, times = [], [], defaultdict(list)
    devices = defaultdict(set)
    hits = counts()
    for line, r in verified(root, DEFENDER, inputs):
        if r["ActionType"] != "ProcessCreated":
            continue
        host = r["DeviceName"].lower().split(".")[0]
        when = utc(r.get("Timestamp") or r["TimeGenerated"])
        phase = period(when)
        if phase == "exercise" and host in hosts:
            devices[host].add(r["DeviceId"])
            times[host].append(when)
        parent = (r.get("InitiatingProcessFileName") or "").lower()
        child = (r.get("FileName") or "").lower()
        if parent == EXTENSION and child == "cmd.exe":
            hits[phase] += 1
            if phase == "exercise":
                direct.append((host, r["ProcessId"], r["InitiatingProcessId"],
                               utc(r["ProcessCreationTime"]), line))
        if (phase == "exercise" and child == "powershell.exe" and parent == "cmd.exe"
                and (r.get("InitiatingProcessParentFileName") or "").lower() == EXTENSION):
            ancestry.append((host, r["InitiatingProcessId"], r["InitiatingProcessParentId"],
                             utc(r["InitiatingProcessCreationTime"]), line))
    if any(len(ids) != 1 for ids in devices.values()):
        raise ValueError("Defender host collision")
    coverage = {h: {"first_utc": fmt(min(v)), "last_utc": fmt(max(v)), "rows": len(v)}
                for h, v in times.items()}
    return hits, direct, ancestry, coverage


def read_sysmon(root, inputs):
    hits, rows = counts(), []
    devices = defaultdict(set)
    for line, doc in verified(root, SYSMON, inputs):
        r = doc["_source"]
        e = r["event"]
        if e.get("provider") != "Microsoft-Windows-Sysmon" or e.get("code") != "1":
            continue
        p = r.get("process", {})
        parent = p.get("parent", {})
        if (p.get("name") or "").lower() != "cmd.exe" or (parent.get("name") or "").lower() != EXTENSION:
            continue
        t = utc(r["@timestamp"])
        hits[period(t)] += 1
        if period(t) == "exercise":
            name = r["host"]["name"].lower().split(".")[0]
            devices[name].add(r["host"]["id"])
            rows.append((name, p["pid"], parent["pid"], t, line, p["entity_id"], utc(e["ingested"])))
    if any(len(ids) != 1 for ids in devices.values()):
        raise ValueError("Sysmon host collision")
    return hits, rows


def match_processes(rows, observations):
    # The same PID can be reused. Require host, both PIDs and a close creation timestamp.
    matches = defaultdict(list)
    unresolved = 0
    for host, pid, ppid, start, line in observations:
        choices = [r for r in rows if r[:3] == (host, pid, ppid)
                   and abs(r[3] - start) <= timedelta(milliseconds=5)]
        if len(choices) == 1:
            matches[choices[0][4]].append(line)
        else:
            unresolved += 1
    unique = {line: refs[0] for line, refs in matches.items() if len(refs) == 1}
    return unique, {"rows": len(observations), "unique_pairs": len(unique),
                    "no_unique_candidate": unresolved, "reused_candidates": len(matches) - len(unique)}


def reconcile(rows, windows, direct, ancestry):
    attached = defaultdict(list)
    ambiguous = unmatched = 0
    for row in rows:
        possible = [i for i, (name, a, b, _, _) in enumerate(windows)
                    if name == row[0] and a <= row[3] <= b]
        if len(possible) == 1:
            attached[possible[0]].append(row)
        elif possible:
            ambiguous += 1
        else:
            unmatched += 1
    totals, outcomes, examples = Counter(), Counter(), []
    for i, (name, start, end, result, events) in enumerate(windows):
        kind = ("accepted_" if "accept" in events else "no_accept_") + result
        totals[kind] += 1
        if len(attached[i]) != 1:
            continue
        outcomes[kind] += 1
        row = attached[i][0]
        if result == "failure":
            examples.append({"host": name, "azure_lines": {k: v[1] for k, v in events.items()},
                             "start_utc": fmt(start), "result_utc": fmt(end),
                             "result_in_exercise": end < T1, "sysmon_line": row[4],
                             "process_utc": fmt(row[3]), "ingested_utc": fmt(row[6]),
                             "defender_direct_line": direct.get(row[4]),
                             "defender_descendant_line": ancestry.get(row[4])})
    return {"operations_by_final_status": dict(totals), "unique_process_pairs":
            {k: outcomes[k] for k in totals}, "sysmon_without_window": unmatched,
            "sysmon_with_multiple_windows": ambiguous,
            "windows_with_multiple_candidates": sum(len(x) > 1 for x in attached.values()),
            "failures_with_process": sorted(examples, key=lambda x: x["start_utc"])}


def replay(root):
    inputs = {}
    starts, windows = read_cloud(root, inputs)
    mde, direct, descendants, coverage = read_defender(root, inputs, {w[0] for w in windows})
    counts_sysmon, rows = read_sysmon(root, inputs)
    links, linked = match_processes(rows, direct)
    contexts, contextual = match_processes(rows, descendants)
    return {
        "scope": "AOF-END-004, Python replay, one-based decompressed line numbers",
        "start_inclusive": START, "end_exclusive": END, "inputs": inputs,
        "run_command_starts": starts, "defender_direct": mde, "sysmon_direct": counts_sysmon,
        "exercise": {
            "sysmon_distinct_host_entity_ids": len(set((x[0], x[5]) for x in rows)),
            "sysmon_by_host": dict(Counter(x[0] for x in rows)),
            "defender_direct_by_host": dict(Counter(x[0] for x in direct)),
            "defender_process_created_coverage": coverage,
            "direct_to_sysmon": linked, "descendant_to_sysmon": contextual,
            "both_direct_and_descendant": len(links.keys() & contexts.keys()),
            "sysmon_without_either": dict(Counter(x[0] for x in rows
                                                 if x[4] not in links and x[4] not in contexts)),
            "azure": reconcile(rows, windows, links, contexts)
        }
    }


if __name__ == "__main__":
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("--dataset", type=Path, required=True)
    print(json.dumps(replay(args.parse_args().dataset), indent=2, sort_keys=True))
