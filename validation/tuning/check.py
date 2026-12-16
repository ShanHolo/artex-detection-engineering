"""Verify the tuned package and optionally reproduce every aggregate from the dataset."""
import argparse
import hashlib
import json
import re
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parents[1]
PARTS = ("ch01", "ch02-azure", "ch02-identity", "ch03", "ch08")
CHAPTERS = ("WEB", "CLD", "AD", "COR")
EXPECTED = {f"AOF-{abbr}-{n:03}" for abbr, total in zip(CHAPTERS, (3, 5, 3, 2))
            for n in range(1, total + 1)}


def require(test, reason):
    if not test:
        raise ValueError(reason)


def load(path):
    return json.loads((HERE / path).read_bytes())


def execute(path, *args):
    return subprocess.check_output([sys.executable, "-B", HERE / path, *args], cwd=PROJECT)


def verify_reports():
    k = load("kql-results.json")["queries"]
    e = {Path(q["path"]).parents[1].name: q for q in load("esql-results.json")["queries"]}
    s = load("sigma-results.json")["files"]
    require(EXPECTED == set(k) == set(e) == set(s), "Incomplete reports")
    dirs = sorted(PROJECT.glob("0[1238]-*/detections/AOF-*/tuned"))
    require(len(dirs) == len(EXPECTED) and {d.parent.name for d in dirs} == EXPECTED,
            "Unexpected coverage")
    for d in dirs:
        rid = d.parent.name
        require(not k[rid]["diagnostics"] and e[rid]["syntax_errors"] == 0, rid)
        require(k[rid]["timeGeneratedType"] == "datetime", "Missing event time in " + rid)
        if rid in {"AOF-WEB-001", "AOF-AD-002"}:
            q = (d / "elastic.esql").read_text()
            metadata = re.search(r"(?im)\bMETADATA\s+([^|\n]+)", q)
            keep = re.search(r"(?im)\|\s*KEEP\s+([^|]+)", q)
            for match in (metadata, keep):
                require(match and {"_index", "_id"} <= {x.strip() for x in match.group(1).split(",")},
                        "Missing source identity in " + rid)
        require(s[rid]["parse"] == s[rid]["schema"] == "pass", rid)
        for report, name in ((k, "sentinel.kql"), (e, "elastic.esql"), (s, "sigma.yml")):
            digest = hashlib.sha256((d / name).read_bytes()).hexdigest()
            require(digest == report[rid]["sha256"], "Stale validation for " + rid + " " + name)
            require((d.parent / name).is_file(), "Missing original " + rid)
    require(sum(v["documents"] for v in s.values()) == 20, "Unexpected Sigma document count")
    return len(dirs) * 3


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path)
    opt = parser.parse_args()
    require(sys.flags.optimize == 0, "Run with Python assertions enabled")
    args = ["--dataset", str(opt.dataset.resolve())] if opt.dataset else []
    print("Verified tuned file hashes against the three saved reports:", verify_reports(), flush=True)
    for part in (*PARTS, "schedule"):
        script, report = (("schedule.py", "schedule-results.json") if part == "schedule"
                          else (part + "/tests.py", part + "/results.json"))
        expected = load(report)
        actual = json.loads(execute(script, *args))
        if not args:
            expected = {key: value for key, value in expected.items() if key not in {"dataset", "replay"}}
        require(actual == expected, "Result differs for " + part)
        print("PASS", part, flush=True)
    require(load("native/plan.json") == json.loads(execute("native/run.py", "--dry-run")),
            "Native plan drift")
    print(execute("native/check.py").decode().strip())
    print(execute("../engine/native/check_guards.py").decode().strip())
    print("Data replay:", "matched stored aggregates" if args else "skipped")
    print("No native engine or scheduled alerts executed.")


if __name__ == "__main__":
    main()
