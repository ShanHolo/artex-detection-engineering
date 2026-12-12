"""Reconcile successful Global Administrator grants in the two lab audit exports.

Run with Python 3.11+ and the local dataset root as the only argument.
All comparisons and intervals use UTC timestamps truncated to whole seconds.
No raw audit events, identities or matching keys are written to the report.
"""
import argparse
import gzip
import json
import sys
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID


START = datetime(2026, 12, 6, 18, 46, 1, tzinfo=UTC)
END = datetime(2026, 12, 7, 0, 5, 3, tzinfo=UTC)
DIRECT = "Add member to role"
PIM = "Add member to role outside of PIM (permanent)"


def _time(value):
    stamp = datetime.fromisoformat(value)
    if stamp.tzinfo is None:
        raise ValueError("A timestamp has no timezone.")
    return stamp.astimezone(UTC).replace(microsecond=0)


def _iso(stamp):
    return stamp.strftime("%Y-%m-%dT%H:%M:%SZ")


def _property(target, name):
    values = [p["newValue"] for p in target["modifiedProperties"]
              if p["displayName"] == name]
    if len(values) != 1:
        raise ValueError("Missing or ambiguous role metadata.")
    value = values[0].strip()
    return json.loads(value) if value.startswith('"') else value


def _key(audit, operation):
    targets = audit["TargetResources"]
    if isinstance(targets, str):
        targets = json.loads(targets)
    users = [t for t in targets if t["type"] == "User"]
    roles = [t for t in targets if t["type"] == "Role"]
    if not users:  # This check concerns user assignments, not groups.
        return None
    if len(users) != 1 or len(roles) != 1:
        raise ValueError("Ambiguous user or role target.")
    user, role = users[0], roles[0]
    if operation == DIRECT:
        label = _property(user, "Role.DisplayName")
        template = _property(user, "Role.TemplateId")
    else:
        label = role["displayName"]
        template = _property(role, "TemplateId")
    if label.strip().casefold() != "global administrator":
        return None
    # The role object and its template are different objects. Match the template
    # across services, scoped to a tenant and user. Never join on display names.
    return tuple(UUID(v.strip()).hex for v in (audit["AADTenantId"], user["id"], template))


def _record(event):
    when, ingested, _, _ = event
    result = {"event_utc": _iso(when)}
    if ingested is not None:
        result["ingested_utc"] = _iso(ingested)
        result["ingestion_lag_seconds"] = int((ingested - when).total_seconds())
    return result


def _scan(path, elastic):
    grants = defaultdict(list)
    notices = defaultdict(list)
    correlations, fingerprints = set(), set()
    with gzip.open(path, "rt", encoding="utf-8") as source:
        for line in source:
            doc = json.loads(line)
            doc = doc.get("_source", doc)
            audit = doc["azure"]["auditlogs"] if elastic else doc
            when = _time(doc["@timestamp"] if elastic else audit["TimeGenerated"])
            if not START <= when <= END or audit.get("Category") != "RoleManagement":
                continue
            op = audit.get("OperationName")
            if op not in (DIRECT, PIM) or audit.get("Result") != "success":
                continue
            key = _key(audit, op)
            if key is None:
                continue
            corr = UUID(audit["CorrelationId"].strip()).hex
            event_id = audit["Id"].strip().casefold()
            if not event_id:
                raise ValueError("Missing audit event key.")
            ingested = _time(doc["event"]["ingested"]) if elastic else None
            (grants if op == DIRECT else notices)[key].append((when, ingested, corr, event_id))
            correlations.add(corr)
            fingerprints.add((key, op, event_id, corr, when))

    pairs = []
    # A PIM notice is supporting evidence, not an additional grant. Retain all
    # unmatched rows in the counts. Do not select a nearest event when ambiguous.
    for key in grants.keys() & notices.keys():
        if len(grants[key]) != 1 or len(notices[key]) != 1:
            continue
        grant, notice = grants[key][0], notices[key][0]
        if notice[0] < grant[0] or notice[3] == grant[3]:
            continue
        pairs.append({
            "direct_grant": _record(grant),
            "pim_notice": _record(notice),
            "notice_delay_seconds": int((notice[0] - grant[0]).total_seconds()),
            "different_correlation_ids": grant[2] != notice[2],
        })
    n_grants = sum(map(len, grants.values()))
    n_notices = sum(map(len, notices.values()))
    return {
        "audit_rows": n_grants + n_notices,
        "direct_grants": n_grants,
        "pim_notices": n_notices,
        "distinct_grant_recipients": len({k[:2] for k in grants}),
        "distinct_correlation_ids": len(correlations),
        "one_to_one_pairs": len(pairs),
        "unpaired_grant_rows": n_grants - len(pairs),
        "unpaired_notice_rows": n_notices - len(pairs),
        "pairs": sorted(pairs, key=lambda x: x["direct_grant"]["event_utc"]),
    }, fingerprints


def role_pairs(root):
    """Return separate aggregate evidence for each export of the same activity."""
    root = Path(root)
    azure, az_events = _scan(root / "Azure Logs/law-mizan-soc/AuditLogs.jsonl.gz", False)
    elastic, es_events = _scan(
        root / "ELK Logs/ELASTIC-LIVE-20261207/events/logs-azure.auditlogs-mizan.ndjson.gz",
        True,
    )
    return {
        "start_utc_inclusive": _iso(START),
        "end_utc_inclusive": _iso(END),
        "time_precision": "UTC seconds, truncated before subtraction",
        "role": "Global Administrator",
        "azure": azure,
        "elastic": elastic,
        "same_unique_activity": az_events == es_events,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path, help="Local dataset root")
    args = parser.parse_args()
    try:
        print(json.dumps(role_pairs(args.root), indent=2))
    except (OSError, EOFError, ValueError, KeyError, TypeError, AttributeError):
        sys.exit("Unable to read or reconcile the two expected audit exports.")
