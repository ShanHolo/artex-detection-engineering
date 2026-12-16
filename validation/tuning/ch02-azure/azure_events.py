"""Source normalization shared by the activity rules and optional VM context."""
from datetime import datetime, timezone
import json

START = datetime.fromisoformat("2026-12-06T18:46:01Z")
END = datetime.fromisoformat("2026-12-07T00:05:04Z")
RC = "microsoft.compute/virtualmachines/runcommand/action"
OPS = {"microsoft.storage/storageaccounts/" + name.lower() + "/action": name
       for name in ("listAccountSas", "listServiceSas", "listKeys")}
AZ_CLAIM = "http://schemas.microsoft.com/identity/claims/"
ES_CLAIM = "http://schemas_microsoft_com/identity/claims/"
RULES = ("AOF-CLD-001", "AOF-CLD-002", "AOF-CLD-003")


def check(ok, label):
    if not ok:
        raise ValueError(label)


def low(v):
    return str(v or "").lower()


def key(v):
    return low(v).strip(" ")


def parse(obj, elastic):
    row = obj.get("_source", obj)
    if elastic:
        az = row.get("azure", {})
        event = row.get("event", {})
        ts, op, result = row["@timestamp"], event.get("action"), event.get("outcome")
        sub, resource = az.get("subscription_id"), (az.get("resource") or {}).get("id")
        cid, tenant = az.get("correlation_id"), az.get("tenant_id")
        identity = (az.get("activitylogs") or {}).get("identity") or {}
        caller = (identity.get("claims") or {}).get(ES_CLAIM + "objectidentifier")
        local = (obj.get("_index"), obj.get("_id"))
        if not all(local):
            local = None
    else:
        ts, op, result = row["TimeGenerated"], row.get("OperationNameValue"), row.get("ActivityStatusValue")
        sub, resource = row.get("SubscriptionId"), row.get("_ResourceId")
        cid, local = row.get("CorrelationId"), key(row.get("EventDataId"))
        bag = row.get("Claims_d") or {}
        if isinstance(bag, str):
            try:
                bag = json.loads(bag)
            except ValueError:
                bag = {}
        if not isinstance(bag, dict):
            bag = {}
        tenant, caller = bag.get(AZ_CLAIM + "tenantid"), bag.get(AZ_CLAIM + "objectidentifier")
    t = datetime.fromisoformat(ts)
    check(t.tzinfo is not None, "Missing offset")
    t = t.astimezone(timezone.utc)
    t = t.replace(microsecond=t.microsecond // 1000 * 1000)
    outcome = {"succeeded": "success", "failed": "failure"}.get(low(result), low(result))
    return t, low(op), outcome, key(sub), key(resource), key(cid), low(tenant), low(caller), local
