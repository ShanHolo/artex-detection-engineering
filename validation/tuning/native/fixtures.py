"""One fixed synthetic batch per engine. No paths to exports, URLs or credentials."""
from datetime import datetime, timedelta, timezone
from collections import defaultdict

BASE = datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc)
TENANT = "aa000000-0000-4000-8000-000000000001"
ACTOR = "bb000000-0000-4000-8000-000000000002"
TRACE = "cc000000-0000-4000-8000-000000000003"
OTHER = "dd000000-0000-4000-8000-000000000004"
GLOBAL_ADMIN = "62e90394-69f5-4237-9190-012177145e10"
SUB = "synth-sub"
RUN = "Microsoft.Compute/virtualMachines/runCommand/action"
ROLE = "Add member to role"
NOTICE = "Add member to role outside of PIM (permanent)"
CHANGE = " application – certificates and secrets management"
RIGHT = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
CLAIM = "http://schemas.microsoft.com/identity/claims/"
ECLAIM = "azure.activitylogs.identity.claims.http://schemas_microsoft_com/identity/claims/"


def iso(offset):
    return (BASE + timedelta(milliseconds=offset)).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def fixtures():
    azure, elastic = defaultdict(list), defaultdict(list)

    def put(table, stream, ms, a, e):
        if table:
            azure[table].append({"TimeGenerated": iso(ms), **a})
        if stream:
            elastic[stream].append({"@timestamp": iso(ms), "event.dataset": stream,
                                    "event.ingested": iso(ms + 60000), **e})

    def web(ms, method, status, path, host="w1", ip="192.0.2.1", trace="", volume=False, site="example"):
        a = dict(Computer=host, sSiteName=site, cIP=ip, csMethod=method, csUriStem=path,
                 scStatus=str(status), scBytes=300)
        e = {"host.name": host, "iis.access.site_name": site, "source.ip": ip,
             "http.request.method": method, "url.path": path, "http.response.status_code": status,
             "http.response.body.bytes": 300, "mizan.trace_id": trace}
        # Generate the two large Azure sets with range in the lab adapter.
        put(None if volume else "W3CIISLog", "iis.access", ms, a, e)
        if trace:
            put("MizanIIS_CL", None, ms, dict(Method=method, Status=status, UriStem=path, TraceId=trace), {})

    web(1000, "GET", 200, "/backups/example.sql", trace=TRACE)
    web(2000, "GET", 206, "/BACKUPS/snapshot.SQL.ZIP", trace=OTHER)
    web(3000, "GET", 404, "/backups/missing.bak")
    web(4000, "GET", 200, "/reports/example.sql")
    # Same trace in another bucket, with IIS later than the first WAF event.
    web(122000, "GET", 200, "/backups/example.sql", trace=TRACE)
    for ms, host in [(0, "w1"), (1, "w1"), (10, ""), (11, ""), (300000, "w1")]:
        web(ms, "POST", 200, "/Uploads/Example.ashx", host)
    for ms, site in [(2, "Second"), (3, "Second"), (12, ""), (13, "")]:
        web(ms, "POST", 200, "/Uploads/Example.ashx", site=site)
    web(15, "POST", 403, "/uploads/ignore.aspx")
    for host, count in (("hit", 1000), ("below", 999)):
        for i in range(count):
            web(60000 + i, "POST", 200, "/p/" + str(i % 10), host,
                "192.0.2." + str(1 + i % 10), volume=True)
    for ms, trace, action in [(1010, TRACE, "Detected"), (1020, TRACE, "Detected"),
                              (2000, TRACE, "Detected"), (3000, OTHER, "Detected"),
                              (4000, TRACE, "Matched"), (121000, TRACE, "Detected")]:
        put("AGWFirewallLogs", "azure.application_gateway", ms, dict(Action=action, TransactionId=trace),
            {"event.action": action, "mizan.trace_id": trace.replace("-", "").upper()})

    def sec(event, seq, outcome="success", *, ms=None, **fields):
        data = dict(Requester=r"LAB\svc_cert", RequestId="21", TargetUserName="adm.user",
                    TargetDomainName="LAB", SubjectDomainName="LAB", SubjectUserName="HOST$",
                    SubjectUserSid="s1", TargetSid="t1", ObjectServer="DS", AccessMask="0x100",
                    Properties=RIGHT, SerialNumber="ser12", SubjectLogonId="0x12",
                    TargetLogonId="", TargetUserSid="", IpAddress="", LogonType="")
        data.update(fields)
        kw = {"failure": "0x8010000000000000", "success": "0x8020000000000000"}.get(outcome, "")
        a = dict(Computer="DC1", EventID=event, EventRecordId=str(seq), Keywords=kw,
                 EventData='<Data Name="SerialNumber">' + data["SerialNumber"] + '</Data>',
                 **{k: v for k, v in data.items() if k != "SerialNumber"})
        e = {"event.code": str(event), "event.outcome": outcome, "winlog.record_id": seq,
             "winlog.computer_name": "DC1",
             **{"winlog.event_data." + k: v for k, v in data.items()}}
        put("SecurityEvent", "system.security", seq if ms is None else ms, a, e)

    sec(4887, 1)
    sec(4887, 2)
    sec(4887, 3, SerialNumber="")
    sec(4887, 4, SerialNumber="")
    sec(4887, 5, Requester=r"LAB\ordinary")
    sec(4724, 6)
    sec(4724, 7, "failure", TargetSid="")
    sec(4724, 8, "unknown")
    sec(4724, 9, TargetUserName="basic.user")
    sec(4662, 10, "failure")
    sec(4662, 11, "failure")
    sec(4662, 12, "failure", SubjectUserSid="")
    sec(4662, 13, "failure", SubjectUserSid="")
    sec(4662, 14, "success")

    # Append earlier context to keep AD-002 bulk IDs stable and test event-time matching.
    sec(4886, 15, ms=0)
    sec(4886, 16, ms=0, RequestId="22")
    for seq, sid, logon in [(17, "s1", "0x12"), (18, "s2", "0x12"), (19, "s1", "0x13")]:
        sec(4624, seq, ms=0, TargetUserName="HOST$", TargetUserSid=sid, TargetLogonId=logon,
            LogonType="3", IpAddress=f"192.0.2.{seq - 14}")

    for ms, actor in [(1000, ACTOR), (1100, ACTOR), (300000, OTHER)]:
        put("AADServicePrincipalSignInLogs", "azure.signinlogs", ms,
            dict(AADTenantId=TENANT, ServicePrincipalId=actor, ResultType="0"),
            {"azure.tenant_id": TENANT, "azure.signinlogs.category": "ServicePrincipalSignInLogs",
             "azure.signinlogs.properties.service_principal_id": actor, "event.outcome": "success"})

    def action(ms, op=RUN, outcome="Success", vm="vm1", actor=ACTOR):
        label = "row" + str(ms)
        a = dict(Claims_d={CLAIM + "tenantid": TENANT, CLAIM + "objectidentifier": actor},
                 OperationNameValue=op, ActivityStatusValue=outcome, SubscriptionId=SUB,
                 Caller=actor, _ResourceId="/synthetic/" + vm, CorrelationId=label, EventDataId=label)
        e = {"event.action": op, "event.outcome": outcome.lower(), "azure.tenant_id": TENANT,
             "azure.correlation_id": label, "azure.resource.id": a["_ResourceId"],
             "azure.subscription_id": SUB, ECLAIM + "objectidentifier": actor}
        put("AzureActivity", "azure.activitylogs", ms, a, e)

    for ms in (999, 1000, 1001, 2300):
        action(ms)
    action(300000, actor=OTHER)
    for ms, vm in ((10, "vm1"), (11, "vm1"), (12, "vm2"), (60000, "vm3")):
        action(ms, outcome="Failure", vm=vm)
    for i, method in enumerate(("listAccountSas", "listServiceSas", "listKeys", "read")):
        action(2500 + i, f"Microsoft.Storage/storageAccounts/{method}/action")

    def audit(ms, op, targets, status="success"):
        label = "audit" + str(ms)
        a = dict(Id=label, CorrelationId=label, AADTenantId=TENANT, OperationName=op,
                 Result=status, TargetResources=targets)
        e = {"azure.auditlogs.Id": label, "azure.auditlogs.CorrelationId": label,
             "azure.auditlogs.AADTenantId": TENANT, "event.action": op, "event.outcome": status,
             "azure.auditlogs.TargetResources.type": [v["type"] for v in targets],
             "azure.auditlogs.TargetResources.id": [v["id"] for v in targets]}
        put("AuditLogs", "azure.auditlogs", ms, a, e)

    ga = [{"type": "User", "id": ACTOR, "modifiedProperties": [
        {"displayName": "Role.TemplateId", "newValue": GLOBAL_ADMIN}]}]
    app = [{"type": "Application", "id": ACTOR}]
    audit(1, ROLE, ga)
    audit(2, NOTICE, ga)
    audit(3, ROLE, [{"type": "User", "id": ACTOR, "modifiedProperties": []}])
    audit(4, NOTICE, ga, "failure")
    audit(5, "Create" + CHANGE + " ", app)
    audit(6, "Update" + CHANGE, [])
    audit(7, "Update" + CHANGE, app, "failure")
    audit(8, "Read", app)
    return dict(azure), dict(elastic)
