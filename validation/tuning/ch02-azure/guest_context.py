"""Optional local VM context for CLD-001/002. Evidence keys are scoped to one lab."""
import argparse
from collections import Counter, defaultdict
from datetime import datetime
import gzip
import hashlib
import json
from pathlib import Path
import runpy

from azure_events import START, END, RC, check, parse

ENDPOINT = Path(__file__).resolve().parents[2] / "ch04"


def processes(root):
    # Reuse the exact END-004 filter and the host ID collision check.
    inputs = {}
    _, rows = runpy.run_path(str(ENDPOINT / "guest.py"))["read_sysmon"](root, inputs)
    pinned = json.loads((ENDPOINT / "guest-results.json").read_bytes())["inputs"]
    check(all(v == pinned[k] for k, v in inputs.items()), "Sysmon input mismatch")
    return [(host, when, entity, line) for host, _, _, when, line, entity, _ in rows]


def activity(root, elastic):
    if elastic:
        folder = root / "ELK Logs/ELASTIC-LIVE-20261207"
        stream = "logs-azure.activitylogs-mizan"
        path = folder / "events" / (stream + ".ndjson.gz")
        digest = json.loads((folder / "manifest.json").read_bytes())["streams"][stream]["sha256"]
    else:
        path = root / "Azure Logs/law-mizan-soc/AzureActivity.jsonl.gz"
        digest = json.loads((ENDPOINT / "guest-results.json").read_bytes())["inputs"]["AzureActivity"]["sha256"]
    with path.open("rb") as f:
        check(hashlib.file_digest(f, "sha256").hexdigest() == digest.lower(), "Bad input hash")
    with gzip.open(path) as f:
        for line in f:
            doc = json.loads(line)
            row = parse(doc, elastic)
            if row[1] != RC:
                continue
            if elastic:
                # The event outcome field is absent on Start and Accept in this export.
                status = doc["_source"]["azure"]["activitylogs"]["result_type"].lower()
                if status in ("start", "accept"):
                    row = (*row[:2], status, *row[3:])
            yield row


def pair(activity_rows, launches):
    """Match each complete accepted operation to at most one END-004 process, and vice versa."""
    groups, resources = defaultdict(set), defaultdict(set)
    for row in activity_rows:
        _, op, _, _, resource, cid, *_ = row
        if op != RC or not resource:
            continue
        if row[2] == "start" and START <= row[0] < END:
            resources[resource.rsplit("/", 1)[-1]].add(resource)
        groups[resource, cid].add(row)  # Collapse only exact repeats, including source identity.

    windows = defaultdict(list)
    for k, rows in groups.items():
        resource, cid = k
        host = resource.rsplit("/", 1)[-1]
        if len(resources[host]) != 1 or not host:
            continue
        statuses = {r[2]: r[0] for r in rows}
        final = set(statuses) & {"success", "failure"}
        # Ambiguous or open intervals can also overlap other operations. Block attribution.
        starts = [r[0] for r in rows if r[2] == "start"]
        # As in chapter 04, the cohort is defined by requests started inside the exercise.
        if not any(START <= t < END for t in starts):
            continue
        ends = [r[0] for r in rows if r[2] in final]
        start, end = min(starts), max(ends, default=END)
        identities = {(r[3], r[6], r[7]) for r in rows}
        sub, tenant, caller = next(iter(identities))
        eligible = (cid and "|" not in resource and "|" not in cid
                    and len(identities) == 1 and all(x.strip() for x in (sub, tenant, caller))
                    and resource.startswith(f"/subscriptions/{sub}/") and len(final) == 1
                    and set(statuses) == {"start", "accept"} | final and len(rows) == 3
                    and len({r[-1] for r in rows if r[-1]}) == 3
                    and START <= start < END and start <= statuses["accept"] <= end)
        windows[host].append((start, end, k, statuses, final, tenant, caller, eligible))

    candidates = defaultdict(list)
    launches = list(launches)
    entities = Counter((host, entity) for host, _, entity, _ in launches)
    for host, when, entity, line in launches:
        matches = [w for w in windows[host] if w[0] <= when <= w[1]]
        for w in matches:
            candidates[w[2]].append((w, when, entity, line, len(matches)))
    out = {}
    for key, hits in candidates.items():
        if len(hits) != 1:
            continue
        (start, end, _, statuses, final, tenant, caller, eligible), when, entity, line, count = hits[0]
        host = key[0].rsplit("/", 1)[-1]
        if (eligible and count == 1 and entity and entities[host, entity] == 1
                and statuses["accept"] <= when):
            out[key] = dict(outcome=next(iter(final)), start_utc=start, end_utc=end,
                            process_utc=when, sysmon_line=line, tenant=tenant, caller=caller)
    return out


def observed(root, elastic=False):
    return pair(activity(root, elastic), processes(root))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--dataset", required=True, type=Path)
    cli.add_argument("--elastic", action="store_true", help="Use Elastic for the cloud lifecycle")
    cli.add_argument("--failures-only", action="store_true")
    args = cli.parse_args()
    for key, item in sorted(observed(args.dataset, args.elastic).items()):
        if args.failures_only and item["outcome"] != "failure":
            continue
        print(json.dumps({"GuestKey": "|".join(key), **item}, default=datetime.isoformat))
