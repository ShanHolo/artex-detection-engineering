"""Offline checks for COR-003 through COR-007. Does not connect to a SIEM."""
import argparse
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
from uuid import UUID

import yaml
from jsonschema import Draft202012Validator, FormatChecker

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
RULES = ROOT / "reviews/01"
GRAMMAR = ROOT / "validation/engine/esql"
shared = runpy.run_path(str(ROOT / "validation/ch04/engine/verify.py"))
digest = shared["digest"]
catalog = runpy.run_path(str(HERE.parent / "catalog.py"))["CATALOG"]
EXPECTED = {"AOF-COR-" + suffix: entry[:3] for suffix, entry in catalog.items()}


def require(ok, label):
    if not ok:
        raise ValueError(label)


def esql(cache, java, tmp):
    for name, spec in json.loads((GRAMMAR / "sources.json").read_bytes()).items():
        require(digest(cache / name) == spec["sha256"], f"Wrong grammar dependency: {name}")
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
                    gen / "EsqlBaseLexer.java", gen / "EsqlBaseParser.java", GRAMMAR / "Check.java",
                    GRAMMAR / "EsqlCapabilities.java"], check=True)
    subprocess.run([java, "-cp", os.pathsep.join(map(str, (classes, antlr))), package + ".Check",
                    *(RULES / rid / "elastic.esql" for rid in EXPECTED)], check=True)


def validate_chain(rid, docs):
    stream, stages, interval = EXPECTED[rid]
    predicates, correlation = docs[:-1], docs[-1]["correlation"]
    names = [doc["name"] for doc in predicates]
    require(len(names) == len(set(names)) and correlation["rules"] == names, f"{rid} reference order")
    require(correlation["type"] == "temporal_ordered" and correlation["timespan"] == interval,
            f"{rid} correlation type or span")
    require(correlation["group-by"] == ["Scope", "Device", "LinkId"], f"{rid} group keys")
    for doc, stage in zip(predicates, stages, strict=True):
        require(doc["logsource"] == {"product": "artex", "service": "evidence"}, f"{rid} log source")
        require(doc["detection"] == {"condition": "selection", "selection": {"Stream": stream, "Stage": stage}},
                f"{rid} selector for {stage}")
    return len(names)


def sigma(schemas, tmp, report):
    from sigma.data import mitre_attack
    local = tmp / "offline.json"
    local.write_text('{"objects":[]}', encoding="utf-8")
    mitre_attack.set_cache_dir(str(tmp / "cache"))
    mitre_attack.set_url(str(local))
    from sigma.collection import SigmaCollection
    from sigma.backends.kusto import KustoBackend
    from sigma.backends.elasticsearch import ESQLBackend

    validators = {}
    for kind, expected in shared["SCHEMAS"].items():
        path = schemas / f"sigma-{kind}-schema.json"
        require(digest(path) == expected, f"Wrong Sigma schema: {kind}")
        schema = json.loads(path.read_bytes())
        Draft202012Validator.check_schema(schema)
        validators[kind] = Draft202012Validator(schema, format_checker=FormatChecker())

    ids = set()
    for path in ROOT.glob("0*-*/detections/**/sigma.yml"):
        for doc in yaml.safe_load_all(path.read_bytes()):
            uid = UUID(doc["id"])
            require(uid not in ids, f"Duplicate existing UUID: {uid}")
            ids.add(uid)
    prior = len(ids)
    for rid in EXPECTED:
        text = (RULES / rid / "sigma.yml").read_text(encoding="utf-8")
        docs = list(yaml.load_all(text, Loader=shared["UniqueLoader"]))
        for doc in docs:
            kind = "correlation-rules" if "correlation" in doc else "detection-rule"
            validators[kind].validate(doc)
            uid = UUID(doc["id"])
            require(uid not in ids, f"Duplicate UUID: {uid}")
            ids.add(uid)
        count = validate_chain(rid, docs)
        SigmaCollection.from_yaml(text)
        details = report["rules"][rid]["sigma"] = dict(stages=count, schema="pass", parse="pass")
        for backend in (KustoBackend, ESQLBackend):
            try:
                output = backend().convert(SigmaCollection.from_yaml(text))
            except NotImplementedError:
                details[backend.__name__] = "unsupported"
            else:
                require(output and all(q.strip() for q in output), f"{rid} empty conversion")
                details[backend.__name__] = "generated"
    report["sigma_documents"] = len(ids) - prior
    report["existing_uuids_checked"] = prior


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--schemas", type=Path, required=True)
    parser.add_argument("--esql-cache", type=Path, required=True)
    parser.add_argument("--java", default="java")
    parser.add_argument("--write", action="store_true", help="Refresh results.json")
    args = parser.parse_args()
    sys.addaudithook(shared["deny_network"])
    rules = {}
    for rid in EXPECTED:
        hashes = {}
        for name in ("sentinel.kql", "elastic.esql", "sigma.yml"):
            path = RULES / rid / name
            require(path.read_bytes().strip(), f"{rid} empty {name}")
            hashes[name] = digest(path)
        rules[rid] = {"sha256": hashes}
    version = subprocess.check_output(["node", HERE / "verify-kql.cjs",
                                      *(RULES / rid / "sentinel.kql" for rid in EXPECTED)], text=True)
    report = {"scope": "Offline validation only. Native execution and alert delivery remain untested.",
              "kql": f"@kusto/language-service-next {version.strip()}, input types and output keys checked",
              "esql": "Elasticsearch 9.6.0 grammar only", "rules": rules}
    with tempfile.TemporaryDirectory() as work:
        esql(args.esql_cache.resolve(), args.java, Path(work))
        sigma(args.schemas, Path(work), report)
    path = HERE / "results.json"
    if args.write:
        path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    else:
        require(json.loads(path.read_bytes()) == report, "Saved static checks differ")
    print(f"PASS {len(EXPECTED)} queries per language and {report['sigma_documents']} Sigma documents")


if __name__ == "__main__":
    main()
