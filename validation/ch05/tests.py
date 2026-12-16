"""Small, offline models of the chapter 05 filters. Python 3.11+ and PyYAML 6.

Only the operators in these files are supported. Each synthetic record has
a manually assigned set of rule IDs. No SIEM, scheduler or converter runs.
"""
from datetime import datetime
from fnmatch import fnmatchcase
import hashlib
import json
from pathlib import Path
import re
import yaml

RULES = Path(__file__).resolve().parents[2] / "05-endpoint-detection" / "detections"
FILES = ("sentinel.kql", "elastic.esql", "sigma.yml")
SYS = "logs-windows.sysmon_operational-synthetic"
LIN = "logs-auditd.log-synthetic"
UPLOAD = r"C:\site\uploads"
WORKER = "w3wp.exe"
EXT = "RunCommandExtension.exe"


def require(ok, label):
    if not ok:
        raise ValueError(label)


def examples():
    # A row is (source, flat scalar fields). Source routing is part of the test.
    # Sigma expects full paths and a pipeline restricted to the appropriate event type.
    cases = {}

    def add(name, expected, rows):
        require(name not in cases, name)
        cases[name] = (set(expected), rows)

    def windows(label, expected, image, parent, folder, *, create_file=False, directory=False):
        target = folder + "\\" + image if folder and image else None
        writer = "C:\\bin\\" + parent if parent else None
        k = {"FileName": image, "FolderPath": folder if directory else target,
             "InitiatingProcessFileName": parent,
             "ActionType": "FileCreated" if create_file else "ProcessCreated"}
        e = {"event.provider": "Microsoft-Windows-Sysmon", "event.code": "11" if create_file else "1"}
        if create_file:
            e.update({"process.name": parent, "file.path": target})
            s = (("windows", "file_event"), {"Image": writer, "TargetFilename": target})
        else:
            e.update({"process.parent.name": parent, "process.name": image, "process.executable": target})
            s = (("windows", "process_creation"), {"ParentImage": writer, "Image": target})
        add(label, expected, {FILES[0]: ("DeviceFileEvents" if create_file else "DeviceProcessEvents", k),
                              FILES[1]: (SYS, e), FILES[2]: s})

    def file(label, expected, image="demo.ashx", parent=WORKER, folder=UPLOAD, **kw):
        windows(label, expected, image, parent, folder, create_file=True, **kw)

    def proc(label, expected, image="cmd.exe", parent=WORKER, folder=r"C:\bin", **kw):
        windows(label, expected, image, parent, folder, **kw)

    def linux(label, expected, account="postgres", name="dash", directory="/usr/bin", only_dir=False):
        path = directory.rstrip("/") + "/" + name if name and directory else None
        k = {"ActionType": "ProcessCreated", "AccountName": account,
             "FileName": name, "FolderPath": directory if only_dir else path}
        e = {"auditd.log.record_type": "SYSCALL", "auditd.log.SYSCALL": "execve",
             "auditd.log.success": True, "user.effective.name": account, "process.executable": path}
        s = {"User": account, "Image": path}
        add(label, expected, {FILES[0]: ("DeviceProcessEvents", k), FILES[1]: (LIN, e),
                              FILES[2]: (("linux", "process_creation"), s)})

    file("handler", [1])
    file("nested", [1], "demo.AsPx", "W3WP.EXE", r"D:\Uploads\local")
    file("directory_only", [1], directory=True)
    file("approved_upload_test", [1], "test.aspx")
    file("approved_image_upload", [], "test.png")
    file("similar_suffix", [], "demo.ashx.txt")
    file("similar_folder", [], folder=UPLOAD + "-old")
    file("other_writer", [], parent="other.exe")
    file("missing_writer", [], parent=None)
    file("missing_target", [], None)
    file("file_without_start", [], "setup.exe")
    proc("iis_child", [2])
    proc("iis_case", [2], "PowerShell.EXE", "W3WP.EXE")
    proc("iis_core", [2], "PwSh.Exe")
    proc("approved_export", [2], "powershell.exe")
    proc("approved_compilation", [], "csc.exe")
    proc("similar_child", [], "precmd.exe")
    proc("similar_parent", [], parent="extra-w3wp.exe")
    proc("missing_parent", [], parent=None)
    proc("missing_child", [], None)
    proc("indirect", [], parent="helper.exe")
    proc("upload_start", [3], "demo.EXE", "helper.exe", UPLOAD)
    proc("upload_directory", [3], "demo.exe", None, UPLOAD, directory=True)
    proc("approved_staging", [3], "deploy.exe", "deploy.exe", UPLOAD + r"\approved")
    proc("approved_install", [], "deploy.exe", "deploy.exe")
    proc("upload_suffix", [], "demo.exe.log", None, UPLOAD)
    proc("upload_neighbor", [], "demo.exe", None, UPLOAD + "2")
    proc("two_signals", [2, 3], folder=r"D:\UPLoads\tenant")
    proc("vm_child", [4], "cMd.eXe", EXT.upper())
    proc("approved_vm_maintenance", [4], parent=EXT)
    proc("approved_vm_service", [], "service.exe", EXT)
    proc("other_extension", [], parent="OtherExtension.exe")
    proc("vm_missing_child", [], None, EXT)
    linux("dash", [5])
    linux("bin_directory", [5], only_dir=True)
    linux("bin_slash", [5], directory="/usr/bin/", only_dir=True)
    linux("approved_database_job", [5])
    linux("approved_user_job", [], "analyst")
    linux("account_case", [], "Postgres")
    linux("account_padding", [], "postgres ")
    linux("image_case", [], name="Dash", only_dir=True)
    linux("directory_case", [], directory="/usr/Bin")
    linux("other_image", [], name="bash")
    linux("other_path", [], directory="/opt/bin")
    linux("no_account", [], account=None)
    linux("no_path", [], directory=None)

    # These are source-specific controls. Sigma receives only events already
    # mapped to a successful process start or a file creation.
    def alter(label, base, index, field, value, *, omit=False):
        key = FILES[index]
        source, row = cases[base][1][key]
        item = row.copy()
        if field == "source":
            source = value
        elif omit:
            del item[field]
        else:
            item[field] = value
        add(label, [], {key: (source, item)})

    for base in ("handler", "iis_child", "upload_start", "vm_child", "dash"):
        alter(base + "_wrong_action", base, 0, "ActionType", "Other")
        alter(base + "_wrong_table", base, 0, "source", "Other")
        alter(base + "_wrong_stream", base, 1, "source", "other")
        alter(base + "_wrong_category", base, 2, "source", ("windows", "other"))
        if base != "dash":
            alter(base + "_other_provider", base, 1, "event.provider", "Other")
            alter(base + "_other_code", base, 1, "event.code", "3")
    alter("failed_exec", "dash", 1, "auditd.log.success", False)
    alter("wrong_record", "dash", 1, "auditd.log.record_type", "EXECVE")
    alter("wrong_syscall", "dash", 1, "auditd.log.SYSCALL", "open")
    alter("success_missing", "dash", 1, "auditd.log.success", None, omit=True)
    alter("account_absent", "dash", 0, "AccountName", None, omit=True)
    alter("path_absent", "upload_start", 2, "Image", None, omit=True)
    alter("full_image_required", "iis_child", 2, "Image", "cmd.exe")
    return cases


def atom(expr):
    """Compile one supported WHERE comparison. Reject unrelated syntax."""
    expr = re.sub(r'^LOCATE\(TO_LOWER\(([\w.]+)\), (".*")\) > 0$', r'\1 contains \2', expr)
    match = re.fullmatch(r'(TO_LOWER\([\w.]+\)|[\w.]+) (==|=~|endswith|contains|in~|in|IN|LIKE) (.+)', expr)
    require(match, expr)
    field, op, rhs = match.groups()
    lower = field.startswith("TO_LOWER(")
    field = field[9:-1] if lower else field
    if op in ("in", "in~", "IN"):
        require(rhs.startswith("(") and rhs.endswith(")"), expr)
        values = json.loads("[" + rhs[1:-1] + "]")
    else:
        values = [rhs[2:-1] if rhs.startswith('@"') else json.loads(rhs)]
    if op == "LIKE":
        require(re.fullmatch(r'\*\.[a-z]+', values[0]), expr)

    def test(row):
        value = row.get(field)
        if isinstance(values[0], bool):
            return value is values[0]
        if not isinstance(value, str):
            return False
        if lower:
            value = value.lower()
        if op in ("=~", "in~", "endswith", "contains"):
            value = value.lower()
            options = [v.lower() for v in values]
        else:
            options = values
        if op == "contains":
            return options[0] in value
        if op == "endswith":
            return value.endswith(options[0])
        if op == "LIKE":
            return value.endswith(options[0][1:])
        return value in options

    return test


def sigma_test(key, values):
    field, op = key.split("|")
    require(op in ("cased", "endswith", "contains"), key)
    terms = values if isinstance(values, list) else [values]

    def test(row):
        value = row.get(field)
        if not isinstance(value, str):
            return False
        if op == "cased":
            return value in terms
        if op == "endswith":
            return any(value.lower().endswith(v.lower()) for v in terms)
        return any(v.lower() in value.lower() for v in terms)

    return test


def filters(path):
    source = path.read_text(encoding="utf-8")
    if path.suffix == ".yml":
        doc = yaml.safe_load(source)
        log, detection = doc["logsource"], doc["detection"]
        require(detection["condition"] == "selection", path)
        return (log["product"], log["category"]), [[sigma_test(k, v)] for k, v in detection["selection"].items()]
    head, *pipes = re.split(r"\n\| ", source.strip())
    if path.suffix == ".esql":
        match = re.fullmatch(r"FROM (\S+) METADATA _index, _id", head)
        require(match, head)
        head = match.group(1)
    groups = []
    for pipe in pipes:
        if pipe.startswith(("extend ", "project ", "KEEP ", "LIMIT ")):
            continue
        require(pipe.startswith(("where ", "WHERE ")), pipe)
        for conj in re.split(" (?:and|AND) ", pipe[6:]):
            groups.append([atom(x) for x in re.split(" (?:or|OR) ", conj)])
    require(groups, path)
    return head, groups


def matches(sample, src, groups):
    source, row = sample
    scope = fnmatchcase(source, src) if isinstance(src, str) else source == src
    return scope and all(any(test(row) for test in group) for group in groups)


def compare(cases, rule, path):
    src, groups = filters(path)
    samples = [(name, rows[path.name], rule in expected) for name, (expected, rows) in cases.items()
               if path.name in rows]
    hits = []
    for name, sample, expected in samples:
        hit = matches(sample, src, groups)
        require(hit == expected, (path, name, hit, expected))
        if hit:
            hits.append(name)
    # Mutations exist only in this Python model. Remove one conjunct at a time.
    for i in range(len(groups)):
        mutant = groups[:i] + groups[i+1:]
        require(any(matches(sample, src, mutant) != expected for _, sample, expected in samples),
                ("undetected omission", path, i))
    return {"cases": len(samples), "matches": len(hits), "omissions_detected": len(groups),
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}


def identity_controls():
    """External replay policy. Queries return individual events and keep duplicates."""
    parse = datetime.fromisoformat
    start, stop = map(parse, ["2026-12-06T18:46:01Z", "2026-12-07T00:05:04Z"])
    inside = "2026-12-06T18:46:01Z"
    near = "2026-12-07T00:05:03.999Z"
    one = dict(pid=8, device="test1", report=31, timestamp=inside, generated=stop.isoformat(),
               index="stream-a", doc="x")
    two = dict(one, device="test2", index="stream-b")
    three = dict(one, timestamp=None, generated=near, doc="y")
    four = dict(one, timestamp=near, report=32, doc="z")
    rows = [one, two, three, four, one.copy(), dict(one, timestamp="2026-12-06T18:46:00.999Z"),
            dict(one, timestamp=stop.isoformat())]

    def review(data):
        xdr, elastic = set(), set()
        for row in data:
            t = parse(row["timestamp"] or row["generated"])
            if start <= t < stop:
                xdr.add((row["device"], t, row["report"]))
                elastic.add((row["index"], row["doc"]))
        return xdr, elastic

    expected = review(rows)
    require(tuple(map(len, expected)) == (4, 4), "event identity")
    require(expected == review(reversed(rows)), "arrival order")
    require(expected == review(rows * 2), "overlapping reads")
    return {"input_rows": len(rows), "distinct_in_window_per_source": 4,
            "checks": ["start inclusive", "stop exclusive", "timestamp fallback", "PID reuse",
                       "same document ID across indices", "reversed order", "repeated batch"]}


def main():
    cases = examples()
    approved = {name: sorted(ids) for name, (ids, _) in cases.items() if name.startswith("approved_")}
    report = {"scope": "Offline models of scalar WHERE filters and normalized Sigma selections. "
              "Identity and window controls are separate replay examples. No backend or scheduler ran.",
              "cases": len(cases), "shared_cases": sum(len(rows) == 3 for _, rows in cases.values()),
              "approved_controls": approved, "identity": identity_controls(), "rules": {}}
    for number in range(1, 6):
        label = f"AOF-END-{number:03}"
        report["rules"][label] = {file: compare(cases, number, RULES / label / file) for file in FILES}
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
