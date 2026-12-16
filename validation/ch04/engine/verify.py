"""Reproduce the chapter 04 static reports with local dependencies only."""
import argparse
import hashlib
import json
import os
import re
from pathlib import Path
import subprocess
import sys
import tempfile
from uuid import UUID

import yaml
from jsonschema import Draft202012Validator, FormatChecker

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
RULES = ROOT / "04-endpoint-detection" / "detections"
ESQL = ROOT / "validation" / "engine" / "esql"
SCHEMAS = {
    "detection-rule": "eb95ddb1bc2503145a6e84511e38990f74fe9a843067065a23d3763457fb2d95",
    "correlation-rules": "201f72a10b8fa89ba2546b963d13d810a7855c8249acb1004cba08630c780350",
}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def esql(files, cache, java, work):
    for name, spec in json.loads((ESQL / "sources.json").read_bytes()).items():
        if digest(cache / name) != spec["sha256"]:
            raise ValueError(f"ES|QL dependency hash mismatch for {name}")

    package = "org.elasticsearch.xpack.esql.parser"
    gen, classes = work / "generated", work / "classes"
    gen.mkdir()
    antlr = cache / "antlr.jar"
    for kind in ("Lexer", "Parser"):
        subprocess.run([java, "-jar", antlr, "-Dlanguage=Java", "-package", package,
                        "-no-listener", "-lib", cache / "grammars" / kind.lower(),
                        "-o", gen, "-Xexact-output-dir", cache / "grammars" / f"EsqlBase{kind}.g4"],
                       check=True)
    subprocess.run([java, "-jar", cache / "ecj.jar", "-nowarn", "-21", "-proc:none",
                    "-cp", antlr, "-d", classes, cache / "LexerConfig.java", cache / "ParserConfig.java",
                    gen / "EsqlBaseLexer.java", gen / "EsqlBaseParser.java",
                    ESQL / "Check.java", ESQL / "EsqlCapabilities.java"], check=True)
    subprocess.run([java, "-cp", os.pathsep.join(map(str, (classes, antlr))),
                    package + ".Check", *files], check=True)
    for path in files:
        text = path.read_text(encoding="utf-8")
        for keyword in ("METADATA", "KEEP"):
            block = re.search(rf"(?i)\b{keyword}\s+([^|]+)", text)
            if not block or not {"_index", "_id"} <= {f.strip() for f in block[1].split(",")}:
                raise ValueError(f"{path.parent.name} lacks _index or _id in {keyword}")
    return {
        "scope": "Grammar and explicit document identifiers. No cluster execution or field type checks.",
        "metadata": ["_index", "_id"],
        "grammar": "Elasticsearch 9.6.0", "antlr": "4.13.2", "compiler": "ECJ 3.40.0",
        "negative_control": "Incomplete WHERE rejected",
        "queries": [{"path": p.relative_to(ROOT).as_posix(), "sha256": digest(p),
                     "syntax_errors": 0} for p in files],
    }


class UniqueLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        result = super().construct_mapping(node, deep)
        if len(result) != len(node.value):
            raise ValueError("Duplicate Sigma key")
        return result


def sigma(files, schemas, work):
    # Keep ATT&CK enrichment offline. A valid tag still needs a human review.
    from sigma.data import mitre_attack
    local = work / "offline.json"
    local.write_text('{"objects":[]}', encoding="utf-8")
    mitre_attack.set_cache_dir(str(work / "cache"))
    mitre_attack.set_url(str(local))
    from sigma.collection import SigmaCollection
    from sigma.backends.kusto import KustoBackend
    from sigma.backends.elasticsearch import ESQLBackend

    validators = {}
    for kind, expected in SCHEMAS.items():
        path = schemas / f"sigma-{kind}-schema.json"
        if digest(path) != expected:
            raise ValueError(f"Unexpected schema hash for {path.name}")
        schema = json.loads(path.read_bytes())
        Draft202012Validator.check_schema(schema)
        validators[kind] = Draft202012Validator(schema, format_checker=FormatChecker())

    earlier = {UUID(doc["id"]) for p in ROOT.glob("0[1238]-*/detections/**/sigma.yml")
               for doc in yaml.safe_load_all(p.read_bytes())}
    ids, results = set(), {}
    for p in files:
        text = p.read_text(encoding="utf-8")
        docs = list(yaml.load_all(text, Loader=UniqueLoader))
        if not docs:
            raise ValueError(f"No Sigma documents in {p}")
        for doc in docs:
            kind = "correlation-rules" if "correlation" in doc else "detection-rule"
            validators[kind].validate(doc)
            uid = UUID(doc["id"])
            if uid in ids or uid in earlier:
                raise ValueError(f"Duplicate Sigma UUID {uid}")
            ids.add(uid)

        SigmaCollection.from_yaml(text)
        entry = {"documents": len(docs), "schema": "pass", "parse": "pass", "sha256": digest(p)}
        for name, backend in (("kusto", KustoBackend), ("esql", ESQLBackend)):
            try:
                output = backend().convert(SigmaCollection.from_yaml(text))
            except NotImplementedError as exc:
                entry[name] = {"result": "unsupported", "reason": str(exc).split(" (while")[0]}
            else:
                if not output or not all(q.strip() for q in output):
                    raise ValueError(f"{name} produced empty output for {p}")
                entry[name] = {"result": "generated", "count": len(output)}
        results[p.parent.name] = entry
    return {
        "scope": "Schema and pySigma parsing. Stock converter output requires local mapping and parity tests.",
        "unique_documents": len(ids), "files": results,
    }


def deny_network(event, args):
    if event in {"socket.connect", "socket.getaddrinfo", "socket.sendto"}:
        raise PermissionError("The verifier only accepts local files")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--schemas", type=Path, required=True)
    parser.add_argument("--esql-cache", type=Path, required=True)
    parser.add_argument("--java", default="java", help="Path to Java 21")
    parser.add_argument("--write", action="store_true", help="Replace the three chapter 04 reports")
    args = parser.parse_args()
    sys.addaudithook(deny_network)

    folders = sorted(p for p in RULES.glob("AOF-END-*") if p.is_dir())
    if not folders:
        raise ValueError("No chapter 04 rule directories found")
    for folder in folders:
        for name in ("sentinel.kql", "elastic.esql", "sigma.yml"):
            if not (folder / name).read_bytes().strip():
                raise ValueError(f"Empty {name} in {folder.name}")

    with tempfile.TemporaryDirectory() as tmp:
        reports = {
            "kql": json.loads(subprocess.check_output(
                ["node", HERE / "verify-kql.cjs", *(d / "sentinel.kql" for d in folders)])),
            "sigma": sigma([d / "sigma.yml" for d in folders], args.schemas, Path(tmp)),
            "esql": esql([d / "elastic.esql" for d in folders], args.esql_cache.resolve(),
                         args.java, Path(tmp)),
        }
    for language, data in reports.items():
        path = HERE / f"{language}-results.json"
        if args.write:
            path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        elif data != json.loads(path.read_bytes()):
            raise ValueError(f"{path.name} differs from the current checks")
    print(f"PASS static checks for {len(folders)} detections. No native execution or alert delivery test.")


if __name__ == "__main__":
    main()
