"""Reproduce the chapter 05 and review 02 static checks. All dependencies must already be local."""
import argparse
import hashlib
from importlib.metadata import version
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile
from uuid import UUID

import yaml


HERE = Path(__file__).resolve().parent


def ensure(ok, why):
    if not ok:
        raise ValueError(why)


def parse_esql(root, folders, cache, java, tmp):
    """Compile the pinned Elastic lexer and parser and run each whole query through Check."""
    grammar = root / "validation/engine/esql"
    for target, spec in json.loads((grammar / "sources.json").read_bytes()).items():
        ensure(hashlib.sha256((cache / target).read_bytes()).hexdigest() == spec["sha256"],
               f"ES|QL dependency hash mismatch for {target}")
    package = "org.elasticsearch.xpack.esql.parser"
    gen, classes = tmp / "generated", tmp / "classes"
    gen.mkdir()
    antlr = cache / "antlr.jar"
    for kind in ("Lexer", "Parser"):
        source = cache / "grammars" / kind.lower()
        subprocess.run([java, "-jar", antlr, "-Dlanguage=Java", "-package", package, "-no-listener",
                        "-lib", source, "-o", gen, "-Xexact-output-dir", source.parent / f"EsqlBase{kind}.g4"], check=True)
    subprocess.run([java, "-jar", cache / "ecj.jar", "-nowarn", "-21", "-proc:none",
                    "-cp", antlr, "-d", classes, cache / "LexerConfig.java", cache / "ParserConfig.java",
                    gen / "EsqlBaseLexer.java", gen / "EsqlBaseParser.java", grammar / "Check.java",
                    grammar / "EsqlCapabilities.java"], check=True)
    subprocess.run([java, "-cp", os.pathsep.join(map(str, (classes, antlr))), package + ".Check",
                    *(folder / "elastic.esql" for folder in folders)], check=True)


def audit_projection(folder, doc):
    """Compare only this chapter's simple equality and membership predicates on normalized scalars."""
    selectors = doc["detection"]["selection"]
    ensure(doc["detection"] == {"condition":"selection", "selection":selectors}, "Unexpected Sigma condition")
    required = ["ClusterKey", "AuditId", "Actor", "ObjectNamespace", "Verb", "ResultCode", "SourceLine"]
    guard_kql = "isnotempty(ClusterKey) and isnotempty(AuditId) and isnotempty(Actor) and SourceLine > 0 and isnotnull(TimeGenerated)"
    guard_es = 'ClusterKey != "" AND AuditId != "" AND Actor != "" AND SourceLine > 0 AND @timestamp IS NOT NULL'
    ensure(doc["fields"] == required, "Sigma field contract")
    checks = 0
    for name in ("sentinel.kql", "elastic.esql"):
        elastic = name == "elastic.esql"
        lines = [t.strip() for t in (folder / name).read_text().splitlines() if t.strip() and not t.strip().startswith("//")]
        source = "FROM artex-kube-audit-* METADATA _index, _id" if elastic else "ArtexKubeAudit_CL"
        ensure(lines.pop(0) == source, name+" input source and metadata")
        if elastic:
            ensure(lines.pop() == "| LIMIT 10000", "ES|QL page bound")
        projection = ("| KEEP @timestamp, " if elastic else "| project TimeGenerated, ") + ", ".join(required)
        ensure(lines.pop() == projection + (", _index, _id" if elastic else ""), name+" result fields")
        where = "| WHERE " if elastic else "| where "
        ensure(lines.pop() == where + (guard_es if elastic else guard_kql), name+" key guards")
        found = {}
        for line in lines:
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
        ensure(json.dumps(found, sort_keys=True) == json.dumps(selectors, sort_keys=True),
               f"Selector drift in {folder.name}/{name}")
    return checks


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--schemas", type=Path, required=True)
    parser.add_argument("--esql-cache", type=Path, required=True)
    parser.add_argument("--java", default="java")
    parser.add_argument("--write", action="store_true", help="Replace the local static results file")
    args = parser.parse_args()
    root = args.repo.resolve()
    # Use the same hash-pinned grammar and Sigma schemas as the earlier chapters.
    shared = runpy.run_path(str(root / "validation/ch04/engine/verify.py"))
    sys.addaudithook(shared["deny_network"])
    audit = root / "05-kubernetes-detection/detections"
    cross = root / "reviews/02"
    folders = [audit / f"AOF-K8S-{i:03d}" for i in range(1, 5)] + [cross / "AOF-COR-008", cross / "AOF-COR-009"]
    prior = set()
    for path in [*root.glob("0*-*/detections/**/sigma.yml"), *root.glob("reviews/*/**/sigma.yml")]:
        if path.parent in folders:
            continue
        for doc in yaml.safe_load_all(path.read_bytes()):
            prior.add(UUID(doc["id"]))
    known_ids = prior.copy()
    files, comparisons = {}, {}
    for folder in folders:
        digests = {}
        for file in ("sentinel.kql", "elastic.esql", "sigma.yml"):
            content = (folder / file).read_bytes()
            ensure(content.strip(), f"Empty file in {folder.name}")
            digests[file] = hashlib.sha256(content).hexdigest()
        docs = list(yaml.load_all((folder / "sigma.yml").read_text(), Loader=shared["UniqueLoader"]))
        for doc in docs:
            uid = UUID(doc["id"])
            ensure(uid not in known_ids, f"Sigma UUID collision in {folder.name}")
            known_ids.add(uid)
        elastic = (folder / "elastic.esql").read_text()
        keep = re.search(r"(?i)\|\s*KEEP\s+([^|]+)", elastic)
        ensure(keep, f"No ES|QL KEEP in {folder.name}")
        keys = {k.strip() for k in keep[1].split(",")}
        if folder.parent == audit:
            ensure(len(docs) == 1 and "detection" in docs[0], f"Expected one detection in {folder.name}")
            comparisons[folder.name] = audit_projection(folder, docs[0])
            tags = ["attack.execution", "attack.t1610"] if folder.name.endswith("-004") else ["attack.credential_access", "attack.t1552.007"]
            ensure(docs[0]["tags"] == tags, "Unexpected ATT&CK mapping")
        else:
            chain = docs[-1]["correlation"]
            stream, stages, typ, interval = {
                "AOF-COR-008": ("podvolume", ["create", "binding", "mount"], "temporal", "2s"),
                "AOF-COR-009": ("nodevault", ["signin", "denied"], "temporal_ordered", "5m"),
            }[folder.name]
            ensure(len(docs) == len(stages)+1 and [d["name"] for d in docs[:-1]] == chain["rules"], "Sigma stage references")
            ensure(chain["type"] == typ and chain["timespan"] == interval and chain["group-by"] == ["Scope","Device","LinkId"],
                   "Sigma correlation contract")
            for stage, doc in zip(stages,docs[:-1],strict=True):
                ensure(doc["detection"] == {"condition":"selection", "selection":{"Stage":stage,"Stream":stream}},
                       f"Unexpected stage in {folder.name}")
            ensure({"Scope","Device","LinkId","SourceRecords"} <= keys, "Missing correlation keys or evidence")
        files[folder.name] = digests

    kql = json.loads(subprocess.check_output(
        ["node", HERE / "verify-kql.cjs", *(f / "sentinel.kql" for f in folders)], text=True))
    ensure(set(kql["outputs"]) == set(files), "Incomplete KQL report")
    with tempfile.TemporaryDirectory() as work:
        result = shared["sigma"]([f / "sigma.yml" for f in folders], args.schemas.resolve(), Path(work))
        ensure(result["unique_documents"] == len(known_ids) - len(prior), "Sigma document total")
        parse_esql(root, folders, args.esql_cache.resolve(), args.java, Path(work))
    report = {
        "scope": "Offline KQL type analysis, ES|QL grammar and Sigma validation. No SIEM execution or delivery tests.",
        "sha256": files,
        "normalized_selector_comparisons_against_sigma": comparisons,
        "kql": kql,
        "esql": {"parser":"Elasticsearch v9.6.0", "grammar_passed": len(files), "malformed_where_rejected":True,
                 "output_key_names_checked":True, "field_types_checked": False},
        "sigma": {**result, "prior_distinct_uuids":len(prior), "versions":{
            p:version(p) for p in ("pysigma","pysigma-backend-kusto","pysigma-backend-elasticsearch")}}
    }
    out = HERE / "results.json"
    if args.write:
        out.write_text(json.dumps(report,indent=2) + "\n")
    else:
        ensure(json.loads(out.read_text()) == report, "Current report differs from the saved result")
    print(f"PASS {len(files)} KQL and ES|QL files each, {result['unique_documents']} Sigma documents")


if __name__ == "__main__":
    main()
