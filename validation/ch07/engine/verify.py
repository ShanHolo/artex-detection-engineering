"""Verify the Chapter 07 and Review 04 rule files against local dependencies."""
import argparse
import hashlib
from importlib.metadata import version
import json
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile
from uuid import UUID

import yaml


HERE = Path(__file__).resolve().parent
EVIDENCE = "ArtexEvidence_CL"
GROUP = ["Scope", "Device", "LinkId"]
EVIDENCE_SCHEMA = {
    "Scope": "string", "Device": "string", "LinkId": "string", "RecordId": "string",
    "Stream": "string", "Stage": "string", "EventMs": "long",
}
FORENSICS = "ArtexForensics_CL"
FORENSICS_PATH = "07-malware-forensic-research/detections"
FORENSICS_SCHEMA = {
    "TimeGenerated": "datetime", "Scope": "string", "Device": "string", "RecordId": "string",
    "Artifact": "string", "Location": "string", "ItemKind": "string", "ContentClass": "string",
    "State": "string", "Reference": "string", "SourceLine": "long",
}
FORENSICS_KEYS = ["Scope", "Device", "RecordId", "Artifact", "Reference", "SourceLine"]
DETECTIONS = ["AOF-FOR-001", "AOF-FOR-002", "AOF-FOR-003"]
CHAINS = {
    "AOF-COR-013": ("webfile", ["transfer", "write", "execute"], "temporal", 300),
    "AOF-COR-014": ("file", ["close", "process"], "temporal", 300),
    "AOF-COR-015": ("linux", ["shell", "python", "accept"], "temporal", 60),
    "AOF-COR-016": ("revision", ["initial", "latest", "snapshot"], "temporal", 86400),
}
GUARD_KQL = ("isnotempty(Scope) and isnotempty(Device) and isnotempty(RecordId) and isnotempty(Reference) "
             "and SourceLine > 0 and isnotnull(TimeGenerated)")
GUARD_ES = ('Scope != "" AND Device != "" AND RecordId != "" AND Reference != "" '
            'AND SourceLine > 0 AND @timestamp IS NOT NULL')
EARLIER = {f"AOF-{family}-{number:03d}" for family, last in (
    ("WEB", 3), ("CLD", 5), ("AD", 3), ("END", 5), ("K8S", 4), ("NET", 3), ("COR", 12))
    for number in range(1, last+1)}


def ensure(ok, why):
    if not ok:
        raise ValueError(why)


def lines(folder, file):
    """Skip full-line comments and blank lines."""
    source = (folder / file).read_text(encoding="utf-8").splitlines()
    return [s.strip() for s in source if s.strip() and not s.lstrip().startswith("//")]


def same_literals(actual, expected):
    """Distinguish JSON numbers, strings and booleans."""
    return json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True)


def forensics(folder, doc):
    """Match normalized scalar selectors against both hand-written queries."""
    ensure(doc["logsource"].get("product") == "artex" and doc["logsource"].get("service") == "forensics",
           "Expected normalized forensic observations")
    selectors = doc["detection"]["selection"]
    ensure(doc["detection"] == {"condition": "selection", "selection":selectors}, "Unexpected Sigma condition")
    required = doc["fields"]
    ensure(required == FORENSICS_KEYS, "Sigma field contract")
    ensure(set(selectors) == {"Artifact", "Location", "ItemKind", "ContentClass", "State"},
           "Forensic selector contract")
    checks = 0
    for name in ("sentinel.kql", "elastic.esql"):
        elastic = name == "elastic.esql"
        src = lines(folder, name)
        source = "FROM artex-forensics-* METADATA _index, _id" if elastic else FORENSICS
        ensure(src.pop(0) == source, name+" input source and metadata")
        if elastic:
            ensure(src.pop() == "| LIMIT 10000", "ES|QL page bound")
        projection = ("| KEEP @timestamp, " if elastic else "| project TimeGenerated, ") + ", ".join(required)
        ensure(src.pop() == projection + (", _index, _id" if elastic else ""), name+" result fields")
        where = "| WHERE " if elastic else "| where "
        ensure(src.pop() == where + (GUARD_ES if elastic else GUARD_KQL), name+" key guards")
        found = {}
        for line in src:
            ensure(line.startswith(where), "Unexpected pipeline stage")
            field, oper, text = line[len(where):].split(" ", 2)
            ensure(field not in found, "Repeated field")
            if oper == "==":
                found[field] = json.loads(text)
            else:
                ensure(oper == ("IN" if elastic else "in") and text.startswith("(") and text.endswith(")"),
                       "Unknown selector")
                found[field] = json.loads("[" + text[1:-1] + "]")
            checks += 1
        ensure(same_literals(found, selectors), f"Selector drift in {folder.name}/{name}")
    return checks


def correlation(folder, docs):
    stream, stages, kind, seconds = CHAINS[folder.name]
    chain = docs[-1]["correlation"]
    ensure(len(docs) == len(stages)+1, "Sigma document count")
    names = [d["name"] for d in docs[:-1]]
    ensure(len(set(names)) == len(names) and names == chain["rules"], "Sigma stage references")
    ensure(chain["type"] == kind and chain["group-by"] == GROUP, "Sigma grouping and order")
    span = re.fullmatch(r"(\d+)([smhd])", chain["timespan"])
    ensure(span and int(span[1]) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[span[2]] == seconds, "Sigma interval")
    for stage, doc in zip(stages, docs[:-1], strict=True):
        expected = {"condition": "selection", "selection": {"Stage": stage, "Stream": stream}}
        ensure(doc["detection"] == expected, "Sigma stage selector")
        ensure(doc["logsource"] == {"product": "artex", "service": "evidence"}
               and doc["fields"] == [*GROUP, "RecordId", "EventMs"], "Sigma evidence source and fields")
    for file in ("sentinel.kql", "elastic.esql"):
        elastic = file == "elastic.esql"
        src = lines(folder, file)
        ensure(src[0] == ("FROM artex-evidence-*" if elastic else EVIDENCE), "Evidence source")
        first = re.fullmatch(r'\| (?:WHERE|where) Stream == "([^"]+)" (?:AND|and) Stage (?:IN|in) \((.*)\)', src[1])
        ensure(first and first[1] == stream and json.loads("[" + first[2] + "]") == stages, "Evidence stages")
        guard = ('| WHERE Scope != "" AND Device != "" AND LinkId != "" AND RecordId != "" AND EventMs > 0'
                 if elastic else '| where isnotempty(Scope) and isnotempty(Device) and isnotempty(LinkId) '
                                 'and isnotempty(RecordId) and EventMs > 0')
        distinct = "| STATS Copies = COUNT(*) BY " if elastic else "| distinct "
        ensure(src[2] == guard and src[3] == distinct + "Scope, Device, LinkId, Stage, EventMs, RecordId",
               "Identity and duplicate guards")
        aggregate = (["| STATS StageRows = COUNT(*),", "SourceRecords = VALUES(RecordId),",
                      "FirstMs = MIN(EventMs),", "LastMs = MAX(EventMs),"] if elastic else
                     ["| summarize StageRows = count(),", "SourceRecords = make_set(RecordId, 4),",
                      "FirstMs = min(EventMs),", "LastMs = max(EventMs),"])
        ensure(src[4:8] == aggregate, "Group bounds and source identities")
        source = " ".join(src)
        ensure(re.search(rf"\bLastMs - FirstMs < {seconds * 1000}\b", source), "Strict interval")
        ms = [stage.capitalize()+"Ms" for stage in stages]
        order = [f"{a} <= {b}" for a, b in zip(ms, ms[1:])]
        conditions = [f"{field} > 0" for field in ms] + order + [f"LastMs - FirstMs < {seconds * 1000}"]
        predicate = "| WHERE " + " AND ".join(conditions) if elastic else "| where " + " and ".join(conditions)
        ensure(predicate in src, "Nondecreasing stage order and time guards")
        for stage, field in zip(stages, ms, strict=True):
            expression = (f'{field} = MIN(EventMs) WHERE Stage == "{stage}"' if elastic else
                          f'{field} = minif(EventMs, Stage == "{stage}")')
            ensure(expression in source, "Timestamp binding")
        n = len(stages)
        fields = ", ".join([*GROUP, *ms, "SourceRecords"])
        if elastic:
            tail = ["BY Scope, Device, LinkId", f"| WHERE StageRows == {n} AND MV_COUNT(SourceRecords) == {n}",
                    predicate, "| EVAL TimeGenerated = TO_DATETIME(LastMs)", "| KEEP TimeGenerated, " + fields,
                    "| LIMIT 10000"]
        else:
            tail = ["by Scope, Device, LinkId", f"| where StageRows == {n} and array_length(SourceRecords) == {n}",
                    predicate, "| project TimeGenerated = unixtime_milliseconds_todatetime(LastMs), " + fields]
        ensure(src[8+n:] == tail, "Grouping, evidence count, stage order, timestamp or output keys")
    return {"stream": stream, "stages": stages, "type": kind, "strict_span_seconds": seconds}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--schemas", type=Path, required=True)
    parser.add_argument("--esql-cache", type=Path, required=True)
    parser.add_argument("--java", default="java")
    parser.add_argument("--write", action="store_true", help="Replace the local static results")
    args = parser.parse_args()
    root = args.repo.resolve()
    shared = runpy.run_path(str(root / "validation/ch04/engine/verify.py"))
    parse_esql = runpy.run_path(str(root / "validation/ch05/engine/verify.py"))["parse_esql"]
    sys.addaudithook(shared["deny_network"])

    folders = [root / FORENSICS_PATH / rid for rid in DETECTIONS] + [root / "reviews/04" / rid for rid in CHAINS]
    # Report the prior release separately so later additions cannot change its totals.
    # Check every other rule and tuned variant for collisions, including newer ones.
    known_ids, prior, earlier_rules = set(), set(), set()
    prior_files = 0
    for path in [*root.glob("0*-*/detections/**/sigma.yml"), *root.glob("reviews/*/**/sigma.yml")]:
        if path.parent in folders:
            continue
        rid = next((name for name in path.relative_to(root).parts if name.startswith("AOF-")), None)
        if rid in EARLIER:
            prior_files += 1
            if path.parent.name == rid:
                ensure(rid not in earlier_rules, f"Duplicate prior rule folder {rid}")
                earlier_rules.add(rid)
        for doc in yaml.load_all(path.read_bytes(), Loader=shared["UniqueLoader"]):
            uid = UUID(doc["id"])
            ensure(uid not in known_ids, f"Duplicate Sigma UUID in {path.name} for {rid}")
            known_ids.add(uid)
            if rid in EARLIER:
                prior.add(uid)
    ensure(earlier_rules == EARLIER, f"Missing prior rules {sorted(EARLIER - earlier_rules)}")
    outside_count = len(known_ids)
    files, comparisons, chains, inputs = {}, {}, {}, {}
    for folder in folders:
        rid = folder.name
        files[rid] = {}
        for file in ("sentinel.kql", "elastic.esql", "sigma.yml"):
            content = (folder / file).read_bytes()
            ensure(content.strip(), f"Empty file in {rid}")
            files[rid][file] = hashlib.sha256(content).hexdigest()
        docs = list(yaml.load_all((folder / "sigma.yml").read_bytes(), Loader=shared["UniqueLoader"]))
        for doc in docs:
            uid = UUID(doc["id"])
            ensure(uid not in known_ids, f"Sigma UUID collision in {rid}")
            known_ids.add(uid)
        if rid in CHAINS:
            inputs[rid] = EVIDENCE
            chains[rid] = correlation(folder, docs)
        else:
            inputs[rid] = FORENSICS
            ensure(len(docs) == 1 and "detection" in docs[0], f"Expected a single Sigma rule in {rid}")
            comparisons[rid] = forensics(folder, docs[0])

    contract = {"schemas": {FORENSICS: FORENSICS_SCHEMA, EVIDENCE: EVIDENCE_SCHEMA},
                "keys": {FORENSICS: FORENSICS_KEYS, EVIDENCE: GROUP}, "inputs": inputs}
    kql = json.loads(subprocess.check_output(
        ["node", HERE / "verify-kql.cjs", *(f / "sentinel.kql" for f in folders)],
        text=True, input=json.dumps(contract)))
    ensure(set(kql["outputs"]) == set(files), "Incomplete KQL report")
    for rid in CHAINS:
        output = kql["outputs"][rid]
        ensure(output.get("SourceRecords") == "dynamic", f"No evidence list for {rid}")
        ensure(all(output.get(stage.capitalize() + "Ms") == "long" for stage in chains[rid]["stages"]),
               f"Untyped event times for {rid}")
    with tempfile.TemporaryDirectory() as work:
        result = shared["sigma"]([f / "sigma.yml" for f in folders], args.schemas.resolve(), Path(work))
        ensure(result["unique_documents"] == len(known_ids) - outside_count, "Sigma document total")
        for rid in DETECTIONS:
            for backend in ("kusto", "esql"):
                ensure(result["files"][rid][backend]["result"] == "generated", f"Failed {backend} for {rid}")
        parse_esql(root, folders, args.esql_cache.resolve(), args.java, Path(work))
    report = {
        "scope": "Offline KQL type analysis, ES|QL grammar and Sigma validation. No SIEM execution or delivery tests.",
        "sha256": files,
        "normalized_selector_comparisons_against_sigma": comparisons,
        "correlation_contracts": chains,
        "kql": kql,
        "esql": {"parser": "Elasticsearch v9.6.0", "grammar_passed": len(files), "malformed_where_rejected": True,
                 "output_key_names_checked": True, "field_types_checked": False},
        "sigma": {**result, "prior_rules": len(earlier_rules), "prior_sigma_files": prior_files,
                  "prior_distinct_uuids": len(prior),
                  "prior_uuid_sha256": hashlib.sha256("\n".join(sorted(map(str, prior))).encode()).hexdigest(),
                  "versions": {
            p: version(p) for p in ("pysigma", "pysigma-backend-kusto", "pysigma-backend-elasticsearch")}}
    }
    out = HERE / "results.json"
    if args.write:
        out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    else:
        ensure(json.loads(out.read_bytes()) == report, "Current report differs from the saved result")
    print(f"PASS {len(files)} KQL and ES|QL files each, {result['unique_documents']} Sigma documents, "
          f"{len(prior)} previous UUIDs across {len(earlier_rules)} rules")


if __name__ == "__main__":
    main()
