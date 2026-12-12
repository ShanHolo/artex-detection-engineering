"""Check the rule schemas, recorded queries and replay outputs without a cluster."""
import argparse
import json
from pathlib import Path
import sys
import yaml
from jsonschema import Draft202012Validator, FormatChecker
from native import CHAPTER, HERE, fixtures, queries

sys.path.insert(0, str(CHAPTER.resolve()))
from replay import replay
from role_pairs import role_pairs


def require(condition, label):
    if not condition:
        raise ValueError(label)


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def check(schemas, dataset):
    validators = {}
    for kind in ("detection-rule", "correlation-rules"):
        schema = load(schemas / f"sigma-{kind}-schema.json")
        Draft202012Validator.check_schema(schema)
        validators[kind] = Draft202012Validator(schema, format_checker=FormatChecker())
    ids = set()
    for i in range(1, 6):
        path = CHAPTER / "detections" / f"AOF-CLD-{i:03d}" / "sigma.yml"
        docs = list(yaml.safe_load_all(path.read_text(encoding="utf-8")))
        require(len(docs) == (2 if i == 2 else 1), "Unexpected Sigma document count")
        for doc in docs:
            kind = "correlation-rules" if "correlation" in doc else "detection-rule"
            validators[kind].validate(doc)
            require(doc["id"] not in ids, "Duplicate rule ID")
            ids.add(doc["id"])
        if i == 2:
            require(docs[1]["correlation"]["rules"] == [docs[0]["name"]], "Unresolved base rule")
    print("PASS 6 Sigma documents and correlation reference")
    streams, expected, cases = fixtures()
    require((cases, len(streams[True]), len(streams[False])) == (52, 56, 19), "Fixture coverage")
    require([len(expected[i]) for i in range(1, 6)] == [3, 7, 3, 3, 4], "Expected matches")
    saved = load(HERE / "tested-queries.json")
    for engine in ("kql", "esql"):
        current = [{"mode": mode, "rule": f"AOF-CLD-{i:03d}", "query": q}
                   for mode, i, q in queries(engine)]
        require(saved[engine] == current, f"Query snapshot drift for {engine}")
    print("PASS 52 fixture cases and 26 recorded query variants")
    if dataset is None:
        print("SKIP dataset replay. Supply --dataset to check local exports.")
        return
    results = replay(dataset)
    pairs = role_pairs(dataset)
    require(results == load(CHAPTER / "replay-results.json"), "Replay output changed")
    require(pairs == load(CHAPTER / "role-pairs.json"), "Role reconciliation changed")
    require(all(v["identical"] for v in results["run_event_parity"].values()), "Event mismatch")
    require(results["run_002_group_parity"]["identical"], "Group mismatch")
    require(pairs["same_unique_activity"] and pairs["azure"]["one_to_one_pairs"] == 2,
            "Role pair mismatch")
    print("PASS 4 file digests, replay, event and group parity, 2 role pairs")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("schemas", type=Path, help="Local SigmaHQ schema directory")
    cli.add_argument("--dataset", type=Path, help="Local AIR-DS-2026-001 root")
    args = cli.parse_args()
    check(args.schemas, args.dataset)
