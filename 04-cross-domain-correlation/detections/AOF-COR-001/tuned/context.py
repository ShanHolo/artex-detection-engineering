"""Optional per-group VM evidence for AOF-COR-001. Times in UTC milliseconds."""
import argparse
from datetime import datetime, timedelta, timezone
import json
import sys

RESOLUTION = timedelta(milliseconds=1)


def millis(value):
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        value = datetime.fromisoformat(value)
    if value.tzinfo is None:
        raise ValueError("UTC offset required")
    return (value.astimezone(timezone.utc) - datetime(1970, 1, 1, tzinfo=timezone.utc)) // RESOLUTION


def contextualize(group, observed):
    """Attach counts to one query result. The input index contains only unique VM intervals."""
    refs = group.get("OperationRefs") or []
    if isinstance(refs, str):
        refs = json.loads(refs) if refs.lstrip().startswith("[") else [refs]
    first = millis(group["FirstSignIn"])
    bucket = millis(group["Bucket5m"])
    identity = group["TenantKey"], group["PrincipalKey"]
    evidence = []
    for ref in sorted(set(refs)):
        parts = tuple(ref.split("|"))
        if len(parts) != 2 or not all(parts) or not all(identity):
            continue
        row = observed.get(parts)
        if not row or row["outcome"] != "success" or (row["tenant"], row["caller"]) != identity:
            continue
        start, process, end = (millis(row[k + "_utc"]) for k in ("start", "process", "end"))
        if not (bucket <= first < end < bucket + 300_000 and start <= process <= end):
            continue
        if not millis(group["FirstRunAfterSignIn"]) <= end <= millis(group["LastRun"]):
            continue
        evidence.append({"operation": ref, "process_ms": process, "after_signin": process > first,
                         "sysmon_line": row["sysmon_line"]})
    return {**group, "ProcessEvidence": evidence,
            "ProcessesAfterSignIn": sum(e["after_signin"] for e in evidence),
            "ProcessesAtOrBeforeSignIn": sum(not e["after_signin"] for e in evidence)}


def index_rows(rows):
    """Exclude duplicate keys rather than choosing an arbitrary observation."""
    index = {}
    for row in rows:
        key = tuple(row["GuestKey"].split("|"))
        if len(key) == 2 and all(key):
            index[key] = row if key not in index else None
    return index


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--guest", type=argparse.FileType("r", encoding="utf-8"), required=True)
    records = index_rows(map(json.loads, cli.parse_args().guest))
    for group in map(json.loads, sys.stdin):
        print(json.dumps(contextualize(group, records)))
