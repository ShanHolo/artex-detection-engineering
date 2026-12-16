"""Reapply the project's comparators to the synthetic results captured on 16 December."""
from hashlib import sha256
import json
from pathlib import Path
import runpy
import sys
from unittest.mock import patch

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
VALIDATION = HERE.parent
ROOT = VALIDATION.parent


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def read(name):
    return json.loads((HERE / name).read_bytes())


def check_files(rules):
    paths = [*ROOT.glob("0[1238]-*/detections/AOF-*/tuned"),
             *ROOT.glob("04-endpoint-detection/detections/AOF-END-*"),
             *ROOT.glob("reviews/01/AOF-COR-*")]
    pinned = {directory.parent.name if directory.name == "tuned" else directory.name: directory
              for directory in paths}
    require(len(pinned) == 23 and set(pinned) == {"AOF-" + key for key in rules}, "Rule list changed")
    for rid, row in rules.items():
        for filename in ("sentinel.kql", "elastic.esql", "sigma.yml"):
            content = (pinned["AOF-" + rid] / filename).read_bytes()
            require(sha256(content).hexdigest() == row["sha256"][filename],
                    f"File changed since the lab run: {rid} {filename}")


def native_suite(name):
    folder = VALIDATION / name / "native"
    # Both the endpoint and tuned runners use a module named fixtures.
    sys.modules.pop("fixtures", None)
    sys.path.insert(0, str(folder))
    return runpy.run_path(str(folder / "run.py"))


def expect_rejection(compare, rows, expected):
    try:
        compare(rows, expected)
    except ValueError:
        return
    raise ValueError("The previous incorrect COR-002 result passed")


def check_regression(tuned, labels, pin):
    sys.modules.pop("run", None)
    sys.modules.pop("fixtures", None)
    sys.path.insert(0, str(VALIDATION / "tuning/native"))
    controls = runpy.run_path(str(VALIDATION / "tuning/native/cor002_controls.py"))
    events, names, expected = controls["fixtures"]()
    controls["self_test"](names, expected)
    prior = read("cor002.json")
    require(pin == prior["current_query_sha256"], "COR-002 pin changed")

    def main_check(rows, target):
        tuned["verify"]("COR-002", rows, target)

    expect_rejection(main_check, prior["main_before"], labels)
    main_check(prior["main_repeat_after"], labels)
    expect_rejection(controls["verify"], prior["controls_before"], expected)
    controls["verify"](prior["controls_after"], expected)
    before = prior["controls_before"]
    extra = {names[r["TraceKey"]] for r in before if r["TraceKey"] not in expected}
    require(len(before) == 15 and len(extra) == 8 and extra == set(prior["additional_matches_before"]),
            "Unexpected discrepancy in previous result")
    require(sum(map(len, events.values())) == 47 and len(names) == 23, "Control plan changed")


def check_results():
    report = read("results.json")
    rules = report["rules"]
    check_files(rules)
    suites = {name: native_suite(name) for name in ("tuning", "ch04", "review")}
    for engine in ("kql", "esql"):
        capture = read("observed-" + engine + ".json")
        owned = {"logs-" + stream + "-artexfixture": index
                 for index, stream in capture["index_to_fixture_stream"].items()}
        require(len(owned) == (4 if engine == "esql" else 0), "Unexpected index map")
        actual = capture["results"]
        require(set(actual) == set(rules), "Missing or unexpected output")
        seen = set()
        for suite, module in suites.items():
            if suite == "review":
                plan = module["prepare"]()[0]
                labels = plan["expected"]
                counts = {module["TABLE" if engine == "kql" else "STREAM"]: plan["input_rows"]}
            else:
                plan = module["prepare"](engine)[0]
                counts = plan["input_rows"]
                labels = module["expected"](engine == "kql" if suite == "tuning" else engine, owned)
            require(counts == report["input_rows"][engine][suite], "Input counts changed")
            for name, label in labels.items():
                rid = name.removeprefix("AOF-")
                require(rules[rid]["suite"] == suite and rid not in seen, "Unexpected rule " + rid)
                rows = actual[rid]
                if suite == "review":
                    module["verify"](rows, label)
                else:
                    module["verify"](name, rows, label)
                stats = rules[rid][engine]
                require(len(rows) == stats["observed"] == stats["expected"], "Count mismatch " + rid)
                if rid == "COR-002" and engine == "esql":
                    check_regression(module, label, rules[rid]["sha256"]["elastic.esql"])
                seen.add(rid)
        require(seen == set(rules), "Incomplete coverage")
        print(engine, len(seen), "of 23 saved results matched the labeled projections")
    print("COR-002 regression passed. The previous results were rejected.")
    print("Offline verification only. No engines or alerting services were contacted.")


if __name__ == "__main__":
    with patch("socket.socket", side_effect=AssertionError("Offline check")):
        check_results()
