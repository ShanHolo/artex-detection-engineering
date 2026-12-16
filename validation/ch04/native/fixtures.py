"""Endpoint inputs with manual labels. Synthetic records only."""
from datetime import datetime, timedelta, timezone

FILES, PROCS = "DeviceFileEvents", "DeviceProcessEvents"
SYSMON, AUDIT = "windows.sysmon_operational", "auditd.log"
BASE = datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc)
COMMON = dict(Timestamp="datetime", DeviceName="string", DeviceId="string",
              ReportId="long", FileName="string", FolderPath="string",
              InitiatingProcessFileName="string", InitiatingProcessId="long",
              InitiatingProcessUniqueId="string", SHA256="string", ActionType="string")
SCHEMAS = {FILES: COMMON, PROCS: dict(COMMON, ProcessCreationTime="datetime",
            ProcessId="long", ProcessUniqueId="string", AccountName="string")}
IDS = [f"AOF-END-{i:03d}" for i in range(1, 6)]

FILE_FIELDS = ("TimeGenerated DeviceName DeviceId ReportId FileName FolderPath "
               "InitiatingProcessFileName InitiatingProcessId InitiatingProcessUniqueId SHA256")
PROCESS_FIELDS = FILE_FIELDS + " ProcessCreationTime ProcessId ProcessUniqueId AccountName"
ES_BASE = "@timestamp event.ingested host.name _index _id "
ES_FILE = ES_BASE + "process.name process.pid process.entity_id file.path"
ES_PROCESS = ES_BASE + ("process.name process.pid process.entity_id "
                        "process.executable process.parent.name process.parent.pid process.hash.sha256")
ES_LINUX = ES_BASE + "process.pid process.parent.pid process.executable user.effective.name"
COLUMNS = dict(kql=dict(zip(IDS, [FILE_FIELDS] + [PROCESS_FIELDS] * 4, strict=True)),
               esql=dict(zip(IDS, [ES_FILE] + [ES_PROCESS] * 3 + [ES_LINUX], strict=True)))


def instant(ms):
    return (BASE + timedelta(milliseconds=ms)).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def cases(engine):
    kql = engine == "kql"
    inputs = {k: [] for k in ((FILES, PROCS) if kql else (SYSMON, AUDIT))}
    streams = ([FILES] + [PROCS] * 4 if kql else [SYSMON] * 4 + [AUDIT])
    labels = {rule: (stream, []) for rule, stream in zip(IDS, streams, strict=True)}

    def add(stream, row, hits):
        for number in hits:
            target, indices = labels[IDS[number - 1]]
            if target != stream:
                raise ValueError("Invalid fixture label")
            indices.append(len(inputs[stream]))
        inputs[stream].append(row)

    def put(name, parent, path, *hits, category="process", host="web-a", user="lab",
            active=True, full=True, provider="Microsoft-Windows-Sysmon",
            syscall="execve", kind="SYSCALL", code=None):
        file, linux = category == "file", category == "linux"
        num = sum(map(len, inputs.values())) + 1
        # The same PID can belong to distinct executions and hosts.
        pid, ppid = 780, 240
        ms = 1000 * num + 23
        digest = f"{num:064x}"
        if kql:
            action = "FileCreated" if file else "ProcessCreated"
            if not active:
                action = "FileDeleted" if file else "ProcessTerminated"
            item = dict(Timestamp=instant(ms), DeviceName=host, DeviceId=f"asset-{host}",
                        ReportId=num, FileName=name, FolderPath=path, SHA256=digest,
                        InitiatingProcessFileName=parent, InitiatingProcessId=ppid,
                        InitiatingProcessUniqueId=f"parent-{host}", ActionType=action)
            if not file:
                item.update(ProcessId=pid, ProcessCreationTime=instant(ms - 13),
                            ProcessUniqueId=f"unique-{num}", AccountName=user)
            add(FILES if file else PROCS, item, hits)
            return
        stream = AUDIT if linux else SYSMON
        doc = {"@timestamp": instant(ms), "event.dataset": stream, "host.name": host,
               "event.ingested": instant(ms + (70000 if num == 1 else 1700))}
        if linux:
            doc.update({"auditd.log.record_type": kind, "auditd.log.SYSCALL": syscall,
                        "auditd.log.success": active, "user.effective.name": user,
                        "process.executable": path,
                        "process.pid": pid, "process.parent.pid": ppid})
        else:
            doc.update({"event.provider": provider, "winlog.record_id": num,
                        "event.code": code or (("11" if file else "1") if active else "5"),
                        "process.entity_id": f"unique-{num}", "process.pid": pid,
                        "process.name": parent if file else name})
            executable = path if full else path.rstrip("\\") + "\\" + name
            if file:
                doc["file.path"] = executable
            else:
                doc.update({"process.executable": executable, "process.hash.sha256": digest,
                            "process.parent.name": parent, "process.parent.pid": ppid,
                            "process.parent.entity_id": f"parent-{host}"})
        add(stream, doc, hits)

    uploads = r"C:\Lab\UpLoads"
    saved = uploads + "\\test\\"
    normal = "C:\\Lab\\bin\\"

    def handler(name, *hits, writer="w3wp.exe", folder=saved, full=True, **kw):
        put(name, writer, folder + name if full else folder, *hits, category="file", full=full, **kw)

    handler("review.ASHX", 1, writer="W3WP.exe")
    handler("review.ASHX", 1, host="web-b")
    handler("approved.aspx", 1, folder=uploads, full=False)
    handler("example.aspx.txt")
    handler("image.png")
    handler("review.ashx", folder="C:\\Lab\\uploads-old\\")
    handler("review.ashx", writer="publisher.exe")
    handler("review.ashx", active=False)
    if not kql:
        handler("review.ashx", provider="Other")
        handler("review.ashx", code="1")

    def launch(name, parent, *hits, folder=normal, full=True, **kw):
        put(name, parent, folder + name if full else folder, *hits, full=full, **kw)

    worker = "w3wp.exe"
    agent = "RunCommandExtension.exe"
    launch("Cmd.EXE", "W3WP.EXE", 2)
    launch("cmd.exe", worker, 2, host="web-b")
    launch("PowerShell.EXE", worker, 2)
    launch("pwsh.exe", worker, 2)
    launch("helper.exe", worker)
    launch("cmd.exe", "service.exe")
    launch("cmd.exe", "")
    launch("cmd.exe", worker, active=False)
    launch("example.EXE", "service.exe", 3, folder=saved)
    launch("review.exe", "service.exe", 3, folder=uploads, full=False)
    launch("cmd.exe", worker, 2, 3, folder=saved)
    launch("example.exe.bak", "service.exe", folder=saved)
    launch("example.exe", "service.exe", folder="C:\\Lab\\uploads-old\\")
    launch("example.exe", "service.exe", folder=saved, active=False)
    launch("cmd.exe", agent, 4)
    launch("CMD.exe", agent.upper(), 4, host="web-b")
    launch("pwsh.exe", agent)
    launch("cmd.exe", "Helper" + agent)
    launch("cmd.exe", agent, active=False)
    if not kql:
        launch("cmd.exe", worker, folder=saved, provider="Other")
        launch("cmd.exe", agent, provider="Other")

    def shell(*hits, name="dash", path="/usr/bin/dash", user="postgres", **kw):
        put(name, "parent", path, *hits, category="linux", host="db-a", user=user, **kw)

    shell(5)
    if kql:
        shell(5, path="/usr/bin")
        shell(5, path="/usr/bin/")
    else:
        shell(5, path="/usr/bin/dash")
        shell(syscall="openat")
        shell(kind="PATH")
    shell(user="other")
    shell(user="Postgres")
    shell(path="/other/dash")
    shell(name="bash", path="/usr/bin/bash")
    shell(active=False)
    return inputs, labels
