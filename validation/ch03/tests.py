"""Offline regression checks for AOF-AD-001–003. No source logs or network needed."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
CHAPTER = ROOT / "03-active-directory-detection"
FAIL = "0x8010000000000000"
SUCCESS = "0x8020000000000000"
RIGHT = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
OTHER = "00000000-0000-0000-0000-000000000000"


def as_elastic(azure):
    """Project the fixture into the fields consumed by the Elastic replay."""
    event = {"code": str(azure["EventID"])}
    kw = azure.get("Keywords")
    if kw is not None:
        event["outcome"] = {FAIL: "failure", SUCCESS: "success"}.get(kw.casefold(), kw)
    data = {k: v for k, v in azure.items() if k not in ("EventID", "Keywords")}
    if data.get("AccessMask") is not None:
        data["AccessMask"] = [data["AccessMask"]]
    return {"event": event, "winlog": {"event_data": data}}


def fixtures():
    """Each label is hand-set independently of the replay and YAML predicates."""
    cases = []
    issued = {"EventID": 4887, "Requester": r"LAB\svc_cert"}
    reset = {"EventID": 4724, "TargetUserName": "adm.jordan"}
    denied = {"EventID": 4662, "Keywords": FAIL, "ObjectServer": "DS",
              "AccessMask": "0x100", "Properties": "Control Access\n {" + RIGHT + "}"}

    def add(name, expected, base, *, omit=None, control=False, **changes):
        az = dict(base, **changes)
        if omit:
            del az[omit]
        cases.append({"name": name, "azure": az, "elastic": as_elastic(az),
                      "expected": expected, "control": control})

    add("issue_service", 1, issued)
    add("issue_case", 1, issued, Requester=r"LAB\SvC_Rotate")
    add("issue_prefix_only", 1, issued, Requester=r"LAB\svc_")
    add("issue_approved_renewal", 1, issued, Requester=r"LAB\svc_renew", control=True)
    add("issue_ordinary_user", 0, issued, Requester=r"LAB\jordan", control=True)
    add("issue_request_only", 0, issued, EventID=4886)
    add("issue_no_domain", 0, issued, Requester="svc_cert")
    add("issue_embedded", 0, issued, Requester=r"LAB\my_svc_cert")
    add("issue_hyphen", 0, issued, Requester=r"LAB\svc-cert")
    add("issue_forward_slash", 0, issued, Requester="LAB/svc_cert")
    add("issue_empty", 0, issued, Requester="")
    add("issue_null", 0, issued, Requester=None)
    add("issue_missing", 0, issued, omit="Requester")

    add("reset_admin", 2, reset)
    add("reset_case", 2, reset, TargetUserName="ADM.JORDAN")
    add("reset_prefix_only", 2, reset, TargetUserName="adm.")
    add("reset_failed_attempt", 2, reset, Keywords=FAIL)
    add("reset_approved_admin", 2, reset, TargetUserName="adm.oncall", control=True)
    add("reset_ordinary_user", 0, reset, TargetUserName="jordan", control=True)
    add("reset_account_change", 0, reset, EventID=4738)
    add("reset_domain_prefix", 0, reset, TargetUserName=r"LAB\adm.jordan")
    add("reset_embedded", 0, reset, TargetUserName="xadm.jordan")
    add("reset_dot_is_literal", 0, reset, TargetUserName="admXjordan")
    add("reset_leading_space", 0, reset, TargetUserName=" adm.jordan")
    add("reset_empty", 0, reset, TargetUserName="")
    add("reset_null", 0, reset, TargetUserName=None)
    add("reset_missing", 0, reset, omit="TargetUserName")

    add("ds_denied", 3, denied)
    add("ds_case", 3, denied, ObjectServer="ds", AccessMask="0X100",
        Keywords=FAIL.upper(), Properties=RIGHT.upper())
    add("ds_bare_guid", 3, denied, Properties=RIGHT)
    add("ds_other_event", 0, denied, EventID=4661)
    add("ds_success", 0, denied, Keywords=SUCCESS, control=True)
    add("ds_approved_test_failure", 3, denied, control=True, Properties="Test {" + RIGHT + "}")
    add("ds_unrelated_right", 0, denied, Properties="{" + OTHER + "}")
    add("ds_different_object_server", 0, denied, ObjectServer="Other")
    add("ds_mask_extra_digit", 0, denied, AccessMask="0x1000")
    add("ds_mask_decimal", 0, denied, AccessMask="256")
    for field in ("Keywords", "ObjectServer", "AccessMask", "Properties"):
        for suffix, value in (("null", None), ("empty", "")):
            add(f"ds_{field}_{suffix}", 0, denied, **{field: value})
        add(f"ds_{field}_missing", 0, denied, omit=field)

    # These are Elastic-specific shape checks. There is no Azure or Sigma row.
    for name, mask, expect in [("ds_scalar_mask", "0x100", 3),
                               ("ds_empty_array", [], 0),
                               ("ds_mixed_masks", ["0x100", "0x200"], 0)]:
        el = as_elastic(denied)
        el["winlog"]["event_data"]["AccessMask"] = mask
        cases.append({"name": name, "azure": None, "elastic": el,
                      "expected": expect, "control": False})
    return cases


def same(label, observed, expected):
    if observed != expected:
        raise ValueError(f"{label} gave {observed!r}, expected {expected!r}")


def timeline(replay):
    """Feed two synthetic, differently ordered compressed exports to the replay."""
    from datetime import datetime, timedelta
    from io import BytesIO
    import gzip

    az, es = [], []
    def add(when, host, delay_ms, event_id, **data):
        t = datetime.fromisoformat(when)
        def fmt(dt):
            return dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")
        row = dict(EventID=event_id, **data)
        elastic = as_elastic(row)
        if event_id == 4887:
            elastic["winlog"]["event_data"]["SerialNumber"] = "TEST-SERIAL"
        seq = len(az) + 1
        az.append(dict(row, Computer=host, TimeGenerated=fmt(t), EventRecordId=str(seq)))
        elastic["@timestamp"] = fmt(t)
        elastic["winlog"].update(computer_name=host.lower(), record_id=seq)
        elastic["event"]["ingested"] = fmt(t + timedelta(milliseconds=delay_ms))
        es.append({"_source": elastic})

    cert = {"Requester": r"LAB\svc_cert", "RequestId": "21"}
    add("2026-12-06T18:46:00.999Z", "CA1", 400, 4887, **cert)
    add("2026-12-06T18:46:01.000Z", "CA1", 300002, 4886, **cert)
    add("2026-12-06T18:46:01.000Z", "CA1", 300000, 4887, **cert)
    add("2026-12-06T18:46:01.001Z", "CA1", 300001, 4887, **cert)
    add("2026-12-07T00:05:03.999Z", "CA2", 43, 4887, **cert)
    add("2026-12-07T00:05:04.000Z", "CA2", 40, 4887, **cert)
    account = {"TargetUserName": "adm.jordan", "TargetSid": "fixture-user",
               "SubjectUserName": "operator"}
    add("2026-12-06T18:46:05Z", "DC1", 2000, 4724, **account)
    add("2026-12-06T18:46:06Z", "DC1", 0, 4738, **account)
    add("2026-12-06T18:46:06.001Z", "DC1", 0, 4738, **account)
    add("2026-12-06T18:46:04.999Z", "DC1", 0, 4738, **account)
    add("2026-12-06T18:46:05.5Z", "DC1", 0, 4738, **dict(account, SubjectUserName="other"))
    add("2026-12-06T18:46:05.5Z", "DC1", 0, 4738, **dict(account, TargetSid="other"))
    ds = {"ObjectServer": "DS", "AccessMask": "0x100", "Properties": RIGHT}
    add("2026-12-06T19:00:00Z", "DC1", 10, 4662, Keywords=FAIL, SubjectUserName="LAB$", **ds)
    add("2026-12-06T19:00:01Z", "DC1", 10, 4662, Keywords=SUCCESS, SubjectUserName="LAB$", **ds)

    def packed(records):
        body = "\n".join(json.dumps(r, separators=(",", ":")) for r in records)
        return BytesIO(gzip.compress(body.encode()))
    a, selected_a = replay.scan(packed(az), False)
    b, selected_e = replay.scan(packed(reversed(es)), True)
    same("certificate serial numbers", b.pop("exercise_issuance_checks"),
         {"request_groups_with_two_matching_serials": 1, "distinct_authority_and_serial_pairs": 2})
    same("synthetic replay totals", a, b)
    same("UTC bounds", a["matches"],
         {"before": [1, 0, 0], "exercise": [3, 1, 1], "after": [1, 0, 0]})
    same("right checks", a["right_checks_before_outcome_filter"]["exercise"], 2)
    result = replay.summarize(selected_a, selected_e)
    for name, value in {
        "certificate_request_groups": 2, "groups_with_one_4886_and_two_4887": 1,
        "distinct_issuance_record_ids": 3, "reset_to_account_change_ms": [1000.0],
        "distinct_failed_right_check_subjects": 1, "failure_rows_with_dollar_suffix": 1,
    }.items():
        same(name, result[name], value)
    same("five-minute boundary", result["latency_ms"]["1"],
         {"min": 43, "max": 300001, "over_five_minutes": 1})
    try:
        replay.summarize(selected_a, selected_e[:-1])
    except ValueError as exc:
        if "differ" not in str(exc):
            raise
    else:
        raise ValueError("A missing observation went undetected")
    return {"rows_per_export": len(az), "matches": a["matches"], "paired": True,
            "missing_observation_rejected": True, "checks": "passed"}


def load_selection(path):
    """Only these single-selector, scalar Sigma rules are in scope."""
    import yaml
    rule = yaml.safe_load(path.read_text(encoding="utf-8"))
    same("log source", rule["logsource"], {"product": "windows", "service": "security"})
    data = rule["detection"]
    same("Sigma keys", set(data), {"selection", "condition"})
    same("Sigma condition", data["condition"], "selection")
    predicates = []
    for field, literal in data["selection"].items():
        name, _, op = field.partition("|")
        if op not in ("", "contains", "startswith"):
            raise ValueError(f"Unsupported Sigma modifier {field}")
        if type(literal) is int and not op:
            predicates.append((name, "number", literal))
        elif isinstance(literal, str) and not any(x in literal for x in "*?"):
            predicates.append((name, op or "equal", literal.casefold()))
        else:
            raise ValueError(f"Unsupported Sigma literal in {field}")
    if not predicates:
        raise ValueError("Empty Sigma selection")
    return predicates


def sigma_select(predicates, row):
    for key, op, literal in predicates:
        value = row.get(key)
        if op == "number":
            if type(value) is not int or value != literal:
                return False
            continue
        if not isinstance(value, str):
            return False
        folded = value.casefold()
        if op == "equal" and folded != literal:
            return False
        if op == "contains" and literal not in folded:
            return False
        if op == "startswith" and not folded.startswith(literal):
            return False
    return True


def native_predicates(path):
    """Read the exact WHERE fragment subset in the six chapter queries."""
    import re
    elastic = path.suffix == ".esql"
    lines = [s.strip() for s in path.read_text(encoding="utf-8").splitlines() if s.strip()]
    same("source", lines[0], "FROM logs-system.security-*" if elastic else "SecurityEvent")
    suffix = 2 if elastic else 1
    if elastic:
        same("limit", lines[-1], "| LIMIT 10000")
    if not lines[-suffix].startswith("| KEEP " if elastic else "| project "):
        raise ValueError(f"Unexpected projection in {path.name}")
    predicates = []
    for line in lines[1:-suffix]:
        prefix = "| WHERE " if elastic else "| where "
        if not line.startswith(prefix):
            raise ValueError(f"Unsupported pipeline stage {line}")
        for expr in line[len(prefix):].split(" AND " if elastic else " and "):
            if elastic:
                match = re.fullmatch(r'LOCATE\(TO_LOWER\(([\w.]+)\), (".+")\) > 0', expr)
                if match:
                    predicates.append((match[1], "lower_contains", json.loads(match[2])))
                    continue
                match = re.fullmatch(r'MV_COUNT\(([\w.]+)\) == 1', expr)
                if match:
                    predicates.append((match[1], "single", 1))
                    continue
                match = re.fullmatch(r'event\.code == "(\d+)"', expr)
                if match:
                    predicates.append(("event.code", "equal", match[1]))
                    continue
                match = re.fullmatch(r'TO_LOWER\((MV_FIRST\([\w.]+\)|[\w.]+)\) (==|LIKE) (".+")', expr)
                if match:
                    name, op, literal = match[1], match[2], json.loads(match[3])
                    if name.startswith("MV_FIRST(") and op == "==":
                        predicates.append((name[9:-1], "first_lower_eq", literal))
                    elif op == "==":
                        predicates.append((name, "lower_eq", literal))
                    elif re.fullmatch(r'\*?[.\w-]+\*', literal):
                        kind = "lower_contains" if literal.startswith("*") else "lower_prefix"
                        predicates.append((name, kind, literal.strip("*")))
                    else:
                        raise ValueError(f"Unsupported LIKE pattern {literal}")
                    continue
            else:
                match = re.fullmatch(r'(\w+) (==|=~|contains|startswith) (@?".+"|\d+)', expr)
                if match:
                    name, op, raw = match.groups()
                    literal = raw[2:-1] if raw.startswith('@') else json.loads(raw)
                    kind = {"==": "equal", "=~": "lower_eq", "contains": "lower_contains",
                            "startswith": "lower_prefix"}[op]
                    predicates.append((name, kind, literal if op == "==" else literal.lower()))
                    continue
            raise ValueError(f"Unsupported WHERE predicate {expr}")
    if not predicates:
        raise ValueError("Missing WHERE predicates")
    return predicates


def native_select(predicates, row):
    for path, op, literal in predicates:
        value = row
        for key in path.split("."):
            value = value.get(key) if isinstance(value, dict) else None
        if value is None:
            return False
        if op == "equal":
            ok = value == literal
        elif op == "single":
            ok = (len(value) if isinstance(value, list) else 1) == literal
        else:
            if op == "first_lower_eq" and isinstance(value, list):
                value = value[0] if value else None
            if not isinstance(value, str):
                return False
            ok = {"lower_eq": value.lower() == literal,
                  "first_lower_eq": value.lower() == literal,
                  "lower_prefix": value.lower().startswith(literal),
                  "lower_contains": literal in value.lower()}[op]
        if not ok:
            return False
    return True


def mutations(cases, specs):
    """Drop one conjunct per rule and language in memory and require a new match."""
    detected = []
    for label, (rules, selector, source) in specs.items():
        for number, rule in enumerate(rules, 1):
            # Remove the last predicate, keeping the event ID check.
            missed = [c["name"] for c in cases if c[source] is not None
                      and c["expected"] != number and selector(rule[:-1], c[source])]
            if not missed:
                raise ValueError(f"Mutation escaped tests for {label} rule {number}")
            detected.append({"adapter": label, "rule": number, "removed": rule[-1][0],
                             "witness": missed[0]})
    return detected


def run():
    sys.path.insert(0, str(CHAPTER))
    import replay
    rules = [CHAPTER / "detections" / f"AOF-AD-{i:03d}" / "sigma.yml" for i in (1, 2, 3)]
    kql = [f.with_name("sentinel.kql") for f in rules]
    esql = [f.with_name("elastic.esql") for f in rules]
    specs = {"sigma_subset": ([load_selection(f) for f in rules], sigma_select, "azure"),
             "kql_subset": ([native_predicates(f) for f in kql], native_select, "azure"),
             "esql_subset": ([native_predicates(f) for f in esql], native_select, "elastic")}
    cases = fixtures()
    same("unique test names", len({c["name"] for c in cases}), len(cases))
    matched = {key: [0, 0, 0] for key in ["azure_replay", "elastic_replay", *specs]}
    totals = dict.fromkeys(matched, 0)
    controls = {}
    for c in cases:
        name, want, az, el = c["name"], c["expected"], c["azure"], c["elastic"]
        expect = [want] if want else []
        if c["control"]:
            controls[name] = expect
        actual = {"elastic_replay": [replay.classify(el, True)]}
        if az is not None:
            actual["azure_replay"] = [replay.classify(az)]
        for key, (predicates, selector, source) in specs.items():
            if c[source] is not None:
                actual[key] = [i for i, pred in enumerate(predicates, 1)
                               if selector(pred, c[source])]
        for adapter, hits in actual.items():
            same(f"{name}/{adapter}", [i for i in hits if i], expect)
            totals[adapter] += 1
            if want:
                matched[adapter][want - 1] += 1
    return {
        "scope": "Offline synthetic checks of Python replay and restricted KQL, ES|QL and Sigma predicates",
        "rule_order": [f.parent.name for f in rules],
        "fixture_count": len(cases), "checks_by_adapter": totals,
        "matches_by_adapter": matched, "synthetic_authorized_controls": controls,
        "timeline": timeline(replay),
        "detected_mutations": mutations(cases, specs),
        "sha256": {f.relative_to(ROOT).as_posix(): hashlib.sha256(f.read_bytes()).hexdigest()
                   for f in [CHAPTER / "replay.py", *rules, *kql, *esql]},
        "status": "passed",
    }


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    print(json.dumps(run(), indent=2))
