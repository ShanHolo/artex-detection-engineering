"""Reproduce the AOF-COR-019 case with the original five Azure exports.

Python 3.11+. Aggregate stdout only. Optional pseudonymous facts stay private.
"""
from argparse import ArgumentParser
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from hashlib import sha256, file_digest
from pathlib import Path
from uuid import UUID
import gzip
import json
import os
import re

LAW = "law-mizan-soc/"
STATE = "entra-mizan-state/"
AUDIT = LAW + "AuditLogs"
GRAPH = LAW + "MicrosoftGraphActivityLogs"
SIGNIN = LAW + "AADServicePrincipalSignInLogs"
APPS = STATE + "applications"
PRINCIPALS = STATE + "servicePrincipals"
DIGESTS = {
    AUDIT: "2e0fb4a80818465db6cf03bdb28775c089998e37be25b7d71bc4900c572fc7e3",
    GRAPH: "cd2c486aea2ee2c01c7fba1414348eb1ed586e5b1256c0de365833d185f9152f",
    SIGNIN: "b92188f5154add9fbda113ab6cda7a52dfc8c61ea3c5abe2a2c1f326ab59a903",
    APPS: "2e977b560b08a078162f411a5b2a4fca4a278b7d1802933b2cd6a21d832c2ea6",
    PRINCIPALS: "ee51a23ab318a533daf1edaa067ee590f25e6720e3a6456de46c7237abf8f1c5",
}
START = datetime.fromisoformat("2026-12-06T18:46:01Z")
STOP = datetime.fromisoformat("2026-12-07T00:05:04Z")
WINDOW = timedelta(hours=1)
GRAPH_POST = re.compile(
    r"https://graph\.microsoft\.com/v1\.0/applications/([0-9a-f-]{36})/addPassword", re.I
)
KEY = re.compile(r"^\[KeyIdentifier=([0-9a-f-]{36}),KeyType=([^,]+),", re.I)
ACTIONS = {"create application – certificates and secrets management",
           "update application – certificates and secrets management"}


def rows(directory, source):
    path = directory / (source + ".jsonl.gz")
    with path.open("rb") as f:
        if file_digest(f, 'sha256').hexdigest() != DIGESTS[source]:
            raise ValueError(f"Different or damaged export: {source}")
    with gzip.open(path, "rt", encoding="utf-8") as f:
        for line in f:
            yield json.loads(line)


def guid(value):
    try:
        u = UUID(value)
    except (ValueError, AttributeError, TypeError):
        return None
    return str(u) if u.int else None


def unpack(value):
    return json.loads(value) if isinstance(value, str) else value


def when(value):
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        raise ValueError("Missing UTC offset")
    return dt.astimezone(timezone.utc)


def utc(dt):
    return dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def passwords(encoded):
    """Parse the array of KeyDescription strings, rejecting incomplete data."""
    items = unpack(encoded)
    if not isinstance(items, list):
        raise ValueError("Missing credential array")
    result = set()
    for item in items:
        match = KEY.match(item)
        if not match or not guid(match[1]):
            raise ValueError("Unsupported credential description")
        if match[2].casefold() == "password":
            result.add(guid(match[1]))
    return result


def opaque(*parts):
    return sha256(json.dumps(parts, separators=(",", ":")).encode()).hexdigest()


def fact(stage, link, record, t):
    tenant, client, _, _ = link
    source = "audit" if stage == "added" else "signin"
    return dict(Scope=opaque("tenant", tenant), Device=opaque("app", tenant, client),
                LinkId=opaque("key", *link), RecordId=source + ":" + opaque(source, record),
                Stream="appkey", Stage=stage,
                EventMs=int(t.timestamp()) * 1000 + t.microsecond // 1000)


def inventory(directory):
    """Map app objects to client IDs and their local service principals."""
    apps = defaultdict(set)
    for row in rows(directory, APPS):
        obj, client = guid(row.get("id")), guid(row.get("appId"))
        if obj and client:
            apps[obj].add(client)
    principals = defaultdict(set)
    for row in rows(directory, PRINCIPALS):
        tenant = guid(row.get("appOwnerOrganizationId"))
        client, sp = guid(row.get("appId")), guid(row.get("id"))
        if tenant and client and sp:
            principals[tenant, client].add(sp)
    return apps, principals


def collect(directory):
    apps, principals = inventory(directory)
    audits = {}
    objects = set()
    changes = defaultdict(list)
    unmatched = 0
    for row in rows(directory, AUDIT):
        t = when(row["TimeGenerated"])
        if not (START <= t < STOP and row["Result"].casefold() == "success"
                and row["OperationName"].strip().casefold() in ACTIONS):
            continue
        aid = row["Id"]
        if not aid:
            raise ValueError("Missing audit ID")
        if aid in audits:
            if row != audits[aid]:
                raise ValueError("Conflicting audit ID")
            continue
        audits[aid] = row
        targets = unpack(row["TargetResources"])
        if len(targets) != 1 or targets[0]["type"] != "Application":
            raise ValueError("Ambiguous application target")
        target = targets[0]
        obj, tenant = guid(target["id"]), guid(row["AADTenantId"])
        if not tenant or not obj:
            raise ValueError("Missing target scope")
        objects.add((tenant, obj))
        prop, = [p for p in target["modifiedProperties"]
                 if p["displayName"] == "KeyDescription"]
        new = passwords(prop["newValue"]) - passwords(prop["oldValue"])
        if not new:
            continue
        actor = guid(unpack(row["InitiatedBy"]).get("user", {}).get("id"))
        for key in sorted(new):
            if len(apps[obj]) != 1:
                unmatched += 1
                continue
            client, = apps[obj]
            if len(principals[tenant, client]) != 1:
                unmatched += 1
                continue
            sp, = principals[tenant, client]
            changes[tenant, client, sp, key].append((t, aid, obj, actor))
    return len(audits), len(objects), changes, unmatched


def graph_context(directory, targets):
    """Context only. Do not equate Graph RequestId with audit CorrelationId."""
    events = {}
    for row in rows(directory, GRAPH):
        t = when(row["TimeGenerated"])
        if not (START <= t < STOP and row["RequestMethod"] == "POST"):
            continue
        path = GRAPH_POST.fullmatch(row["RequestUri"].split("?", 1)[0])
        if not path:
            continue
        tenant, obj = guid(row["AadTenantId"]), guid(path[1])
        if (tenant, obj) not in targets:
            continue
        rid = guid(row["RequestId"])
        item = (t, tenant, obj, guid(row["UserId"]), row["ResponseStatusCode"])
        if not rid or events.setdefault(rid, item) != item:
            raise ValueError("Missing or conflicting Graph ID")
    return sorted(events.values())


def uses(directory, resolved):
    observed = {}
    incomplete = 0
    scope = {k[:3] for k in resolved}
    for row in rows(directory, SIGNIN):
        t = when(row["CreatedDateTime"])
        if not (START <= t < STOP and str(row["ResultType"]) == "0"
                and row["ClientCredentialType"] == "clientSecret"):
            continue
        triple = tuple(guid(row[k]) for k in ("AADTenantId", "AppId", "ServicePrincipalId"))
        if triple not in scope:
            continue
        key = guid(row.get("ServicePrincipalCredentialKeyId"))
        if not key:
            incomplete += 1
            continue
        link = triple + (key,)
        if link not in resolved:
            continue
        start = resolved[link][0]
        if start < t < start + WINDOW:
            sid = guid(row["Id"])
            item = (link, t, when(row["TimeGenerated"]))
            if not sid or observed.setdefault(sid, item) != item:
                raise ValueError("Missing or conflicting sign-in ID")
    result = defaultdict(list)
    for sid, (link, created, generated) in observed.items():
        result[link].append((created, sid, generated))
    return result, incomplete


def replay(root):
    directory = root / "Azure Logs"
    candidate_count, object_count, changes, unmatched = collect(directory)
    selected = {link: records[0] for link, records in changes.items() if len(records) == 1}
    targets = {(k[0], row[2]) for k, row in selected.items()}
    graph = graph_context(directory, targets)
    by_key, incomplete = uses(directory, selected)
    observations = []
    facts = []
    for link, (added, aid, obj, actor) in sorted(selected.items(), key=lambda item: item[1][0]):
        confirmations = [ts for ts, tenant, app, user, code in graph
                         if actor and (tenant, app, user) == (link[0], obj, actor)
                         and code == 200 and ts.replace(microsecond=0) == added.replace(microsecond=0)]
        seen = sorted(by_key.get(link, []))
        facts.append(fact("added", link, aid, added))
        if seen:
            first, sid, _ = seen[0]
            facts.append(fact("used", link, sid, first))
        observations.append({
            "added_utc": utc(added),
            "graph_200_same_actor_object_second": [utc(t) for t in confirmations],
            "successful_sign_ins": [
                {"created_utc": utc(created), "generated_utc": utc(generated)}
                for created, _, generated in seen
            ],
            "full_hour_observed": added + WINDOW <= STOP,
        })
    actors = {(k[0], row[2], row[3]) for k, row in selected.items() if row[3]}
    return {
        "window_utc": {"from_inclusive": utc(START), "to_exclusive": utc(STOP)},
        "audit_changes": candidate_count,
        "distinct_application_objects": object_count,
        "unresolved_delta_count": unmatched,
        "ambiguous_delta_groups": len(changes) - len(selected),
        "credential_additions": observations,
        "graph_posts_for_changed_objects_with_key_delta": dict(Counter(str(g[4]) for g in graph)),
        "graph_posts_same_adding_actor": dict(Counter(
            str(code) for _, tenant, obj, actor, code in graph if (tenant, obj, actor) in actors)),
        "sign_ins_missing_key_on_selected_principals": incomplete,
        "correlated_credentials": len(by_key),
        "normalized_fact_count": len(facts),
    }, facts


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", required=True, type=Path)
    parser.add_argument("--facts", type=Path, help="Optional new private JSON file")
    args = parser.parse_args()
    summary, facts = replay(args.dataset)
    if args.facts:
        fd = os.open(args.facts, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(facts, f, indent=2)
            f.write("\n")
    print(json.dumps(summary, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
