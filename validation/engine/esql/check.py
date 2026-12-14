"""Rebuild the syntax checker from checksum-pinned public inputs. No cluster required."""
from argparse import ArgumentParser
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parents[2]
PACKAGE = "org.elasticsearch.xpack.esql.parser"


def obtain(item, cache, offline):
    name, spec = item
    dest = cache / name
    if not dest.is_file():
        if offline:
            raise FileNotFoundError(dest)
        dest.parent.mkdir(parents=True, exist_ok=True)
        cmd = ["curl", "-fsSL", "--proto", "=https", "--proto-redir", "=https",
               "--retry", "3", "--max-time", "50", spec["url"]]
        data = subprocess.run(cmd, check=True, stdout=subprocess.PIPE).stdout
        if sha256(data).hexdigest() != spec["sha256"]:
            raise ValueError(f"Download hash mismatch for {name}")
        dest.write_bytes(data)
    if sha256(dest.read_bytes()).hexdigest() != spec["sha256"]:
        raise ValueError(f"Cache hash mismatch for {name}")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, help="Cache verified upstream files outside the repository")
    parser.add_argument("--offline", action="store_true", help="Require a populated, verified cache")
    parser.add_argument("--java", default="java", help="Java 21 executable")
    parser.add_argument("--report", type=Path, help="Optional JSON output")
    args = parser.parse_args()
    files = sorted(p for chapter in ("03-active-directory-detection", "04-cross-domain-correlation")
                   for p in (PROJECT / chapter / "detections").glob("AOF-*/elastic.esql"))
    if not files:
        raise FileNotFoundError("No chapter ES|QL queries")
    with TemporaryDirectory() as work:
        cache = (args.cache or Path(work) / "sources").resolve()
        manifest = json.loads((HERE / "sources.json").read_text())
        with ThreadPoolExecutor(6) as pool:
            list(pool.map(lambda row: obtain(row, cache, args.offline), manifest.items()))
        antlr = cache / "antlr.jar"
        gen, classes = Path(work) / "generated", Path(work) / "classes"
        gen.mkdir()
        for kind in ("Lexer", "Parser"):
            subprocess.run([args.java, "-jar", antlr, "-Dlanguage=Java", "-package", PACKAGE,
                            "-no-listener", "-lib", cache / "grammars" / kind.lower(),
                            "-o", gen, "-Xexact-output-dir", cache / "grammars" / f"EsqlBase{kind}.g4"],
                           check=True)
        subprocess.run([args.java, "-jar", cache / "ecj.jar", "-nowarn", "-21", "-proc:none",
                        "-cp", antlr, "-d", classes, cache / "LexerConfig.java", cache / "ParserConfig.java",
                        gen / "EsqlBaseLexer.java", gen / "EsqlBaseParser.java",
                        HERE / "Check.java", HERE / "EsqlCapabilities.java"], check=True)
        check = subprocess.run([args.java, "-cp", os.pathsep.join(map(str, (classes, antlr))),
                                PACKAGE + ".Check", *files], stdout=subprocess.PIPE, text=True)
        print(check.stdout, end="")
        check.check_returncode()
        if args.report:
            report = {"scope": "ES|QL grammar only. No cluster execution or field/type resolution.",
                      "grammar": "elastic/elasticsearch v9.6.0", "antlr": "4.13.2", "compiler": "ECJ 3.40.0",
                      "negative_control": "Incomplete WHERE rejected",
                      "queries": [{"path": p.relative_to(PROJECT).as_posix(), "sha256": sha256(p.read_bytes()).hexdigest(),
                                   "syntax_errors": 0} for p in files]}
            args.report.write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
