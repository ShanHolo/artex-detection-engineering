"""Verify the Chapter 06 and Review 03 rule files against local dependencies."""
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
NETWORK = "ArtexNetwork_CL"
NETWORK_PATH = "06-network-detection/detections"
NETWORK_SCHEMA = {
    "TimeGenerated": "datetime", "Scope": "string", "Sensor": "string", "RecordId": "string",
    "SourceLine": "long", "ClientIp": "string", "ServerIp": "string", "ServerPort": "long",
    "ViewKind": "string", "Method": "string", "PathClass": "string", "HostClass": "string", "StatusCode": "long",
}
NETWORK_KEYS = ["Scope", "Sensor", "RecordId", "SourceLine"]
DETECTIONS = ["AOF-NET-001", "AOF-NET-002", "AOF-NET-003"]
CHAINS = {
    "AOF-COR-010": ("drs", ["process", "rpc", "failure"], "temporal", 5),
    "AOF-COR-011": ("ca", ["process", "rpc", "issued"], "temporal", 5),
    "AOF-COR-012": ("kube", ["tls", "read"], "temporal", 300),
}
GUARD_KQL = ("isnotempty(Scope) and isnotempty(Sensor) and isnotempty(RecordId) and isnotempty(ClientIp) "
             "and isnotempty(ServerIp) and SourceLine > 0 and ServerPort > 0 and ServerPort <= 65535 "
             "and isnotnull(TimeGenerated)")
GUARD_ES = ('Scope != "" AND Sensor != "" AND RecordId != "" AND ClientIp != "" AND ServerIp != "" '
            'AND SourceLine > 0 AND ServerPort > 0 AND ServerPort <= 65535 AND @timestamp IS NOT NULL')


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


def network(folder, doc):
    """Match normalized scalar selectors against both hand-written queries."""
    selectors = doc["detection"]["selection"]
    ensure(doc["detection"] == {"condition": "selection", "selection":selectors}, "Unexpected Sigma condition")
    required = doc["fields"]
    ensure(set(NETWORK_KEYS) <= set(required) <= NETWORK_SCHEMA.keys(), "Sigma field contract")
    checks = 0
    for name in ("sentinel.kql", "elastic.esql"):
        elastic = name == "elastic.esql"
        src = lines(folder, name)
        source = "FROM artex-network-* METADATA _index, _id" if elastic else NETWORK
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
    span = re.fullmatch(r"(\d+)([ms])", chain["timespan"])
    ensure(span and int(span[1]) * (60 if span[2] == "m" else 1) == seconds, "Sigma interval")
    for stage, doc in zip(stages, docs[:-1], strict=True):
        expected = {"condition": "selection", "selection": {"Stage": stage, "Stream": stream}}
        ensure(doc["detection"] == expected, "Sigma stage selector")
    for file in ("sentinel.kql", "elastic.esql"):
        elastic = file == "elastic.esql"
        src = lines(folder, file)
        ensure(src[0] == ("FROM artex-evidence-*" if elastic else EVIDENCE), "Evidence source")
        first = re.fullmatch(r'\| (?:WHERE|where) Stream == "([^"]+)" (?:AND|and) Stage (?:IN|in) \((.*)\)', src[1])
        ensure(first and first[1] == stream and json.loads("[" + first[2] + "]") == stages, "Evidence stages")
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
        count = "MV_COUNT" if elastic else "array_length"
        ensure(f"StageRows == {len(stages)}" in source and
               f"{count}(SourceRecords) == {len(stages)}" in source, "Distinct evidence count")
        if elastic:
            ensure(src[-1] == "| LIMIT 10000" and src[-2].startswith("| KEEP "), "ES|QL page and fields")
            keys = [k.strip() for k in src[-2][7:].split(",")]
            ensure({"TimeGenerated", *GROUP, "SourceRecords"} <= set(keys), "Incomplete ES|QL keys")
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

    folders = [root / NETWORK_PATH / rid for rid in DETECTIONS] + [root / "reviews/03" / rid for rid in CHAINS]
    prior = set()
    for path in [*root.glob("0*-*/detections/**/sigma.yml"), *root.glob("reviews/*/**/sigma.yml")]:
        if path.parent not in folders:
            prior.update(UUID(doc["id"]) for doc in yaml.safe_load_all(path.read_bytes()))
    known_ids = prior.copy()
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
            inputs[rid] = NETWORK
            ensure(len(docs) == 1 and "detection" in docs[0], f"Expected a single Sigma rule in {rid}")
            comparisons[rid] = network(folder, docs[0])

    contract = {"schemas": {NETWORK: NETWORK_SCHEMA, EVIDENCE: EVIDENCE_SCHEMA},
                "keys": {NETWORK: NETWORK_KEYS, EVIDENCE: GROUP}, "inputs": inputs}
    kql = json.loads(subprocess.check_output(
        ["node", HERE / "verify-kql.cjs", *(f / "sentinel.kql" for f in folders)],
        text=True, input=json.dumps(contract)))
    ensure(set(kql["outputs"]) == set(files), "Incomplete KQL report")
    for rid in CHAINS:
        ensure(kql["outputs"][rid].get("SourceRecords") == "dynamic", f"No evidence list for {rid}")
    with tempfile.TemporaryDirectory() as work:
        result = shared["sigma"]([f / "sigma.yml" for f in folders], args.schemas.resolve(), Path(work))
        ensure(result["unique_documents"] == len(known_ids) - len(prior), "Sigma document total")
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
        "sigma": {**result, "prior_distinct_uuids": len(prior), "versions": {
            p: version(p) for p in ("pysigma", "pysigma-backend-kusto", "pysigma-backend-elasticsearch")}}
    }
    out = HERE / "results.json"
    if args.write:
        out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    else:
        ensure(json.loads(out.read_bytes()) == report, "Current report differs from the saved result")
    print(f"PASS {len(files)} KQL and ES|QL files each, {result['unique_documents']} Sigma documents")


if __name__ == "__main__":
    main()
