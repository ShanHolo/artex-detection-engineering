"""Supplementary checks against AIR-DS-2026-001 v1.0.0. Python 3.11+."""
from argparse import ArgumentParser
from collections import defaultdict
from datetime import datetime, timezone
from hashlib import file_digest
from pathlib import Path
import gzip
import json

HASHES = {
    "AADManagedIdentitySignInLogs": "94409354db87aecee700c86ad60d4951dec32f6ebf6645f3eaadd9165d0b705d",
    "AzureDiagnostics": "56ea06d616ce5b3c6cbe144d1c7555a14b001a7f23a383a100603d45141fa3e2",
    "AuditLogs": "2e0fb4a80818465db6cf03bdb28775c089998e37be25b7d71bc4900c572fc7e3",
    "SigninLogs": "057677f1d08a8c7a635ccc041b69034a6bdd36ee759d046fc4bbccec6d71e1ff",
}
START = "2026-12-06T18:46:01.000Z"
STOP = "2026-12-07T00:05:04.000Z"
RESET = "2026-12-06T21:10:59.853Z"  # Part 2 reference point, not inferred from Entra.


def rows(folder, name):
    path = folder / (name + ".jsonl.gz")
    with path.open("rb") as f:
        if file_digest(f, 'sha256').hexdigest() != HASHES[name]:
            raise ValueError(f"Unrecognized export: {name}")
    with gzip.open(path) as f:
        for line in f:
            if name == "AzureDiagnostics" and b"SecretGet" not in line and b"SecretList" not in line:
                continue
            yield json.loads(line)


def utc(value):
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        raise ValueError("UTC offset required")
    return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def vault(folder):
    tokens = defaultdict(set)
    for row in rows(folder, "AADManagedIdentitySignInLogs"):
        t = utc(row["CreatedDateTime"])
        node = row["ServicePrincipalName"]
        if (START <= t < STOP and node in {"web01", "k8s02"}
                and row["ResourceDisplayName"] == "Azure Key Vault" and str(row["ResultType"]) == "0"):
            key = (row["TenantId"], row["ServicePrincipalId"], row["AppId"], row["UniqueTokenIdentifier"])
            if all(key):
                tokens[key].add((node, t))
    results = []
    for row in rows(folder, "AzureDiagnostics"):
        t = utc(row["TimeGenerated"])
        if not (START <= t < STOP and row["Resource"] == "KV-MIZANPAY-APP"
                and row["OperationName"] in ("SecretList", "SecretGet")):
            continue
        key = (row["TenantId"], row.get("identity_claim_oid_g"),
               row.get("identity_claim_appid_g"), row.get("identity_claim_uti_s"))
        if all(key) and key in tokens:
            (node, signin), = tokens[key]
            if signin > t:
                raise ValueError("Unexpected token chronology")
            results.append({"managed_identity": node, "sign_in_utc": signin,
                            "request_utc": t, "operation": row["OperationName"],
                            "http": row["httpStatusCode_d"], "signature": row["ResultSignature"],
                            "result_type": row["ResultType"]})
    return sorted(results, key=lambda x: x["request_utc"])


def identity(folder):
    quarantines, principals = set(), set()
    for row in rows(folder, "AuditLogs"):
        t = utc(row["TimeGenerated"])
        if ("2026-12-06T17:00:00.000Z" <= t < STOP and row["Category"] == "ProvisioningManagement"
                and row["OperationName"] == "Quarantine" and row["Result"] == "failure"):
            targets = row["TargetResources"]
            target, = json.loads(targets) if isinstance(targets, str) else targets
            if target["type"] == "ServicePrincipal" and target["displayName"] == "corp.mizanchain.com":
                principals.add((row["AADTenantId"], target["id"]))
                quarantines.add(t)
    outcomes, users = defaultdict(dict), set()
    for row in rows(folder, "SigninLogs"):
        t = utc(row["CreatedDateTime"])
        if RESET < t < STOP and (row["UserPrincipalName"] or "").casefold().startswith("adm.r.cruz@"):
            users.add((row["AADTenantId"], row["UserId"]))
            outcomes[str(row["ResultType"])][row["Id"]] = t
    (tenant, principal), = principals
    (user_tenant, user), = users
    if not all((tenant, user, principal)) or tenant != user_tenant:
        raise ValueError("Inconsistent tenant or identity")
    return {"sync_quarantine_utc": sorted(quarantines),
            "sign_in_results_after_reference_reset": {
                code: {"count": len(events), "first_utc": min(events.values()), "last_utc": max(events.values())}
                for code, events in outcomes.items()}}


if __name__ == "__main__":
    parser = ArgumentParser()
    parser.add_argument("--dataset", type=Path, required=True)
    root = parser.parse_args().dataset / "Azure Logs" / "law-mizan-soc"
    print(json.dumps({"vault": vault(root), **identity(root)}, indent=2, sort_keys=True))
