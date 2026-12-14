"""Offline behavior checks for the two Chapter 04 rules. Only synthetic input."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
import importlib.util
import gzip
import json
from tempfile import TemporaryDirectory


CHAPTER = Path(__file__).resolve().parents[2] / "04-cross-domain-correlation"
BASE = datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc)
TENANT = "aa000000-0000-4000-8000-000000000001"
SUBJECT = "bb000000-0000-4000-8000-000000000002"
TRACE = "cc000000-0000-4000-8000-000000000003"
OTHER = "dd000000-0000-4000-8000-000000000004"


@dataclass(frozen=True)
class Event:
    kind: str
    ms: int
    tenant: str = TENANT
    principal: str = SUBJECT
    trace: str = TRACE
    success: bool = True
    action: str = "Detected"
    operation: str = "Microsoft.Compute/virtualMachines/runCommand/action"
    method: str = "GET"
    status: int = 200
    path: str = "/backups/example.sql"

    @property
    def when(self):
        return BASE + timedelta(milliseconds=self.ms)


@dataclass(frozen=True)
class Scenario:
    label: str
    expected: int
    rows: tuple[Event, ...]
    benign: bool = False


def cases(rule_number):
    """Cases are independent. Offsets are milliseconds after a UTC boundary."""
    if rule_number == 1:
        def s(t=0, **kw):
            return Event("signin", t, **kw)

        def r(t=1000, **kw):
            return Event("run", t, **kw)

        return [
            Scenario("ordered_pair", 1, (s(), r())),
            Scenario("reverse_delivery", 1, (r(), s())),
            Scenario("reverse_event_order", 0, (s(2000), r())),
            Scenario("timestamp_tie", 0, (s(), r(0))),
            Scenario("one_millisecond_apart", 1, (s(), r(1))),
            Scenario("last_millisecond_in_block", 1, (s(), r(299999))),
            Scenario("at_next_boundary", 0, (s(), r(300000))),
            Scenario("one_ms_across_boundary", 0, (s(299999), r(300000))),
            Scenario("two_blocks", 2, (s(), r(), s(300000), r(300001))),
            Scenario("repeated_rows", 1, (s(), s(), r(), r())),
            Scenario("two_valid_principals", 2,
                     (s(), r(), s(principal=OTHER), r(principal=OTHER))),
            Scenario("later_run_qualifies", 1, (r(1), s(2), r(3))),
            Scenario("different_tenant", 0, (s(), r(tenant=OTHER))),
            Scenario("different_principal", 0, (s(), r(principal=OTHER))),
            Scenario("missing_tenant", 0, (s(tenant=""), r(tenant=""))),
            Scenario("missing_principal", 0, (s(principal=""), r(principal=""))),
            Scenario("identifier_case", 1,
                     (s(tenant=TENANT.upper(), principal=SUBJECT.upper()), r())),
            Scenario("failed_signin", 0, (s(success=False), r())),
            Scenario("different_operation", 0, (s(), r(operation="Microsoft.Compute/virtualMachines/read"))),
            Scenario("failed_operation", 0, (s(), r(success=False))),
            Scenario("approved_maintenance", 1, (s(), r(72000)), True),
            Scenario("routine_signin_only", 0, (s(),), True),
            Scenario("routine_job_only", 0, (r(),), True),
        ]
    if rule_number == 2:
        def w(t=0, **kw):
            return Event("waf", t, **kw)

        def i(t=1000, **kw):
            return Event("iis", t, **kw)

        return [
            Scenario("waf_then_response", 1, (w(), i())),
            Scenario("response_then_waf", 1, (i(0), w(1000))),
            Scenario("reverse_delivery", 1, (i(), w())),
            Scenario("timestamp_tie", 1, (w(), i(0))),
            Scenario("last_millisecond_in_block", 1, (w(), i(119999))),
            Scenario("at_next_boundary", 0, (w(), i(120000))),
            Scenario("one_ms_across_boundary", 0, (w(119999), i(120000))),
            Scenario("two_blocks", 2, (w(), i(), w(120000), i(120001))),
            Scenario("repeated_rows", 1, (w(), w(), i(), i())),
            Scenario("two_valid_traces", 2,
                     (w(), i(), w(trace=OTHER), i(trace=OTHER))),
            Scenario("different_trace", 0, (w(), i(trace=OTHER))),
            Scenario("missing_trace", 0, (w(trace=""), i(trace=""))),
            Scenario("non_hex_trace", 0, (w(trace="g" * 32), i(trace="g" * 32))),
            Scenario("short_trace", 0, (w(trace="abcd"), i(trace="abcd"))),
            Scenario("method_and_path_case", 1, (w(), i(method="get", path="/BACKUPS/example.SQL"))),
            Scenario("trace_case_and_hyphens", 1,
                     (w(trace=TRACE.upper()), i(trace=TRACE.replace("-", "")))),
            Scenario("waf_match_only", 0, (w(action="Matched"), i())),
            Scenario("unrelated_path", 0, (w(), i(path="/reports/example.sql"))),
            Scenario("wrong_extension", 0, (w(), i(path="/backups/example.sql.txt"))),
            Scenario("wrong_method", 0, (w(), i(method="POST"))),
            Scenario("partial_response", 0, (w(), i(status=206))),
            Scenario("failed_response", 0, (w(), i(status=404))),
            Scenario("approved_archive_check", 1, (w(), i(42000)), True),
            Scenario("routine_waf_only", 0, (w(),), True),
            Scenario("routine_iis_only", 0, (i(),), True),
        ]
    raise ValueError(rule_number)


def load_replay():
    spec = importlib.util.spec_from_file_location("chapter04_replay", CHAPTER / "replay.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


replay = load_replay()
CLAIM = "http://schemas.microsoft.com/identity/claims/"
ECLAIM = "http://schemas_microsoft_com/identity/claims/"


def iso(dt):
    return dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def azure_row(e):
    if e.kind == "signin":
        return {"ResultType": "0" if e.success else "1", "AADTenantId": e.tenant,
                "ServicePrincipalId": e.principal, "ServicePrincipalName": "example-app"}
    if e.kind == "run":
        return {"OperationNameValue": e.operation,
                "ActivityStatusValue": "Success" if e.success else "Failed",
                "Claims_d": {CLAIM + "tenantid": e.tenant, CLAIM + "objectidentifier": e.principal},
                "_ResourceId": "/synthetic/vm01"}
    if e.kind == "waf":
        return {"Action": e.action, "TransactionId": e.trace}
    if e.kind == "iis":
        return {"Method": e.method, "Status": e.status, "UriStem": e.path, "TraceId": e.trace}
    raise ValueError(e.kind)


def elastic_row(e):
    outcome = "success" if e.success else "failure"
    if e.kind == "signin":
        return {
            "event": {"outcome": outcome},
            "azure": {"tenant_id": e.tenant, "signinlogs": {
                "category": "ServicePrincipalSignInLogs",
                "properties": {"service_principal_id": e.principal,
                               "service_principal_name": "example-app"}}}}
    if e.kind == "run":
        return {
            "event": {"outcome": outcome, "action": e.operation},
            "azure": {"tenant_id": e.tenant, "resource": {"name": "vm01"},
                      "activitylogs": {"identity": {"claims": {
                          ECLAIM + "tenantid": e.tenant, ECLAIM + "objectidentifier": e.principal}}}}}
    if e.kind == "waf":
        return {"event": {"action": e.action}, "mizan": {"trace_id": e.trace}}
    if e.kind == "iis":
        return {"event": {}, "http": {"request": {"method": e.method},
                                      "response": {"status_code": e.status}},
                "url": {"path": e.path}, "mizan": {"trace_id": e.trace}}
    raise ValueError(e.kind)


def native_rows(rule_number, case, provider, base=BASE):
    """JSON source rows per case. To batch cases, leave at least 10 minutes between UTC bases."""
    sources = replay.SOURCES[f"{rule_number:03d}"][provider]
    streams = {s: [] for s in sources}
    for seq, evt in enumerate(case.rows):
        src = sources[int(evt.kind in ("run", "iis"))]
        stamp = iso(base + timedelta(milliseconds=evt.ms))
        if provider == "Azure":
            row = {"TimeGenerated": stamp, **azure_row(evt)}
        else:
            row = {"@timestamp": stamp, **elastic_row(evt)}
            row["event"]["dataset"] = src
            # Deliberately independent of event time. Tuple order models ingestion.
            row["event"]["ingested"] = iso(base + timedelta(minutes=6, seconds=seq))
        streams[src].append(row)
    return streams


def replay_groups(tmp, rule_number, case, provider):
    """Exercise the actual gzip readers, filters, field normalization and pair selection."""
    rid = f"{rule_number:03d}"
    sides = []
    for idx, (source, rows) in enumerate(native_rows(rule_number, case, provider).items()):
        path = replay.names(tmp, source, provider)
        path.parent.mkdir(parents=True, exist_ok=True)
        with gzip.open(path, "wt", encoding="utf-8") as handle:
            for row in rows:
                print(json.dumps(row), file=handle)
        sides.append(list(replay.read(tmp, source, provider, idx, rid)))
    return sorted(replay.correlate(*sides, rid))


def require(ok, label):
    if not ok:
        raise ValueError(label)


def sigma_fields(evt, rule_number):
    """Build the documented normalized input. Field preparation precedes Sigma."""
    stamp = int(BASE.timestamp()) * 1000 + evt.ms
    row = azure_row(evt)
    if rule_number == 1:
        if not (evt.tenant and evt.principal):
            return None
        row.update(TenantKey=evt.tenant.lower(), PrincipalKey=evt.principal.lower(),
                   Bucket5m=stamp // 300000 * 300000)
        if evt.kind == "signin":
            row["Category"] = "ServicePrincipalSignInLogs"
    else:
        trace = evt.trace.lower().replace("-", "")
        if len(trace) != 32 or not set(trace) <= set("0123456789abcdef"):
            return None
        row.update(TraceKey=trace, Bucket2m=stamp // 120000 * 120000)
    return row


def sigma_predicate(doc, row):
    """Only direct named selections with equality, list alternatives, contains or endswith."""
    det = doc["detection"]
    name = det["condition"]
    require(set(det) == {"condition", name}, "Only single named selections are supported")
    for expression, expected in det[name].items():
        field, _, modifier = expression.partition("|")
        if field not in row:
            return False
        options = expected if isinstance(expected, list) else [expected]
        actual = row[field]
        if modifier == "":
            def match(value):
                if isinstance(value, str) and isinstance(actual, str):
                    return actual.casefold() == value.casefold()
                return actual == value
        elif modifier == "contains":
            def match(value):
                return value.casefold() in actual.casefold()
        elif modifier == "endswith":
            def match(value):
                return actual.casefold().endswith(value.casefold())
        else:
            raise ValueError(f"Unknown modifier: {modifier}")
        if not any(match(v) for v in options):
            return False
    return True


def load_sigma(rule_number):
    import yaml
    path = CHAPTER / "detections" / f"AOF-COR-{rule_number:03d}" / "sigma.yml"
    docs = list(yaml.safe_load_all(path.read_text(encoding="utf-8")))
    require(len(docs) == 3, "Expected two detections and one correlation")
    pair = {doc["name"]: doc for doc in docs if "detection" in doc}
    corr, = [doc["correlation"] for doc in docs if "correlation" in doc]
    require(set(corr) == {"type", "rules", "group-by", "timespan"}, "Unsupported correlation keys")
    require(len(pair) == 2 and len(corr["rules"]) == 2 and set(corr["rules"]) == set(pair),
            "Need exactly two referenced rules")
    required = (["TenantKey", "PrincipalKey", "Bucket5m"] if rule_number == 1
                else ["TraceKey", "Bucket2m"])
    require(sorted(corr["group-by"]) == sorted(required), "Unexpected grouping")
    require(corr["timespan"] == ("5m" if rule_number == 1 else "2m"), "Unexpected timespan")
    require(corr["type"] == ("temporal_ordered" if rule_number == 1 else "temporal"),
            "Unexpected temporal semantics")
    return [pair[name] for name in corr["rules"]], corr


def sigma_groups(case, rule_number, docs):
    """Limited event-time model. Ordered means strictly earlier, ties excluded."""
    pair, corr = docs
    width = int(corr["timespan"][:-1]) * 60000
    services = {"signin": "signinlogs", "run": "activitylogs",
                "waf": "application_gateway", "iis": "iis"}
    candidates = {}
    for evt in case.rows:
        row = sigma_fields(evt, rule_number)
        if row is None:
            continue
        for seq, doc in enumerate(pair):
            if doc["logsource"]["service"] != services[evt.kind] or not sigma_predicate(doc, row):
                continue
            key = tuple(row[f] for f in corr["group-by"])
            candidates.setdefault(key, [[], []])[seq].append(evt.ms)
    accepted = []
    for key, (left, right) in candidates.items():
        matches = any(abs(y - x) < width and (x < y or corr["type"] == "temporal")
                      for x in left for y in right)
        if matches:
            by = dict(zip(corr["group-by"], key))
            accepted.append((by["Bucket5m"], by["TenantKey"], by["PrincipalKey"])
                            if rule_number == 1 else (by["Bucket2m"], by["TraceKey"]))
    return sorted(accepted)


def native_static(rule_number):
    """Check selected literal clauses. This neither parses nor runs a native query."""
    op = "microsoft.compute/virtualmachines/runcommand/action"
    if rule_number == 1:
        clauses = {
            "sentinel.kql": [
                "let signins = AADServicePrincipalSignInLogs", 'tostring(ResultType) == "0"',
                "tolower(tostring(AADTenantId))", "tolower(tostring(ServicePrincipalId))",
                "let runs = AzureActivity", f'OperationNameValue =~ "{op}"',
                'ActivityStatusValue in~ ("success", "succeeded")', 'tostring(Claims_d)',
                f'ClaimsBag["{CLAIM}tenantid"]', f'ClaimsBag["{CLAIM}objectidentifier"]',
                "isnotempty(TenantKey) and isnotempty(PrincipalKey)",
                'minif(EventUTC, SourceKind == "signin")', 'maxif(EventUTC, SourceKind == "run")',
                "by TenantKey, PrincipalKey, Bucket5m = bin(EventUTC, 5m)",
                "where SignInRows > 0 and RunRows > 0 and FirstSignIn < LastRun"],
            "elastic.esql": [
                "FROM logs-azure.signinlogs-*, logs-azure.activitylogs-*",
                'TO_LOWER(azure.signinlogs.category) == "serviceprincipalsigninlogs"',
                'TO_LOWER(event.outcome) == "success"', f'TO_LOWER(event.action) == "{op}"',
                'TO_LOWER(event.outcome) IN ("success", "succeeded")',
                'TO_LOWER(azure.tenant_id)', 'azure.signinlogs.properties.service_principal_id',
                f'azure.activitylogs.identity.claims.{ECLAIM}objectidentifier',
                "Bucket5m = DATE_TRUNC(5 minutes, @timestamp)",
                "MIN(@timestamp) WHERE is_signin == true", "MAX(@timestamp) WHERE is_signin == false",
                "BY TenantKey, PrincipalKey, Bucket5m",
                "WHERE SignInRows > 0 AND RunRows > 0 AND FirstSignIn < LastRun"]}
        mutations = {"order": ("FirstSignIn < LastRun", "FirstSignIn <= LastRun")}
        width = 5
    else:
        clauses = {
            "sentinel.kql": [
                'let waf = AGWFirewallLogs', 'Action =~ "Detected"', "let iis = MizanIIS_CL",
                'Method =~ "GET" and tostring(Status) == "200"',
                'UriStem contains "/backups/" and UriStem endswith ".sql"',
                'tolower(replace_string(tostring(TransactionId), "-", ""))',
                'tolower(replace_string(tostring(TraceId), "-", ""))',
                'TraceKey matches regex "^[a-f0-9]{32}$"',
                'by TraceKey, Bucket2m = bin(EventUTC, 2m)', "where WafRows > 0 and IISRows > 0"],
            "elastic.esql": [
                "FROM logs-azure.application_gateway-*, logs-iis.access-*",
                'TO_LOWER(event.action) == "detected"', 'TO_UPPER(http.request.method) == "GET"',
                "http.response.status_code == 200", 'TO_LOWER(url.path) LIKE "*/backups/*.sql"',
                'TO_LOWER(REPLACE(mizan.trace_id, "-", ""))', 'TraceKey RLIKE "[a-f0-9]{32}"',
                "Bucket2m = DATE_TRUNC(2 minutes, @timestamp)", "BY TraceKey, Bucket2m",
                "WHERE WafRows > 0 AND IISRows > 0"]}
        mutations = {"status": ("200", "206")}
        width = 2
    checks = {}
    for filename, required in clauses.items():
        path = CHAPTER / "detections" / f"AOF-COR-{rule_number:03d}" / filename
        source = path.read_text(encoding="utf-8").splitlines()
        query = " ".join(" ".join(l for l in source if not l.lstrip().startswith("//")).split())
        missing = [c for c in required if c not in query]
        require(not missing, f"{filename}: required clauses missing: {missing}")
        window = (f"bin(EventUTC, {width}m)" if filename == "sentinel.kql"
                  else f"DATE_TRUNC({width} minutes, @timestamp)")
        for label, (old, new) in {**mutations, "bucket": (window, "WRONG_WINDOW")}.items():
            changed = query.replace(old, new)
            require(any(c not in changed for c in required), f"Undetected {label} edit in {filename}")
        checks[filename] = {"clauses_found": len(required), "mutations_rejected": [*mutations, "bucket"]}
    return checks


def run():
    report = {"scope": "Synthetic Python replay and restricted Sigma model, no native engines",
              "scenarios": 0, "assertions_by_source": {}, "rules": {}}
    with TemporaryDirectory() as working:
        for n in (1, 2):
            docs = load_sigma(n)
            entries = []
            for case in cases(n):
                observed = {provider: replay_groups(Path(working), n, case, provider)
                            for provider in ("Azure", "Elastic")}
                observed["Sigma model"] = sigma_groups(case, n, docs)
                for src, groups in observed.items():
                    require(len(groups) == case.expected, f"{n}/{case.label}/{src}: {groups}")
                    require(groups == observed["Azure"], f"{n}/{case.label}/{src}: keys differ")
                    counts = report["assertions_by_source"]
                    counts[src] = counts.get(src, 0) + 1
                entries.append({"case": case.label, "expected_groups": case.expected,
                                "observed_groups_each": len(observed["Azure"]),
                                "benign_scenario": case.benign})
            require(len({e["case"] for e in entries}) == len(entries), "Duplicate scenario")
            report["scenarios"] += len(entries)
            report["rules"][f"AOF-COR-{n:03d}"] = {
                "scenarios": len(entries),
                "matching": sum(row["expected_groups"] > 0 for row in entries),
                "nonmatching": sum(row["expected_groups"] == 0 for row in entries),
                "benign": sum(row["benign_scenario"] for row in entries),
                "benign_matching": sum(row["benign_scenario"] and row["expected_groups"] > 0
                                       for row in entries),
                "native_static_checks": native_static(n),
                "cases": entries,
            }
    return report


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
