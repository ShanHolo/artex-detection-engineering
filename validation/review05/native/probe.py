"""Additional stock pySigma checks inside the same disposable lab as run.py."""
from collections import Counter
import json
from hashlib import sha256


def probes(engine, client, prefix, source, fixture, converter):
    """Use only the committed synthetic data and trusted, reviewed converter output."""
    out = {}
    for rid, rule in sorted(converter["rules"].items()):
        predicates = {}
        for name, result in rule["selectors"].items():
            stream, stage = {
                "017": "dcrepl", "018": "cert", "019": "appkey"
            }[rid[-3:]], name.split("_")[-1]
            dialect = "kusto" if engine == "kql" else "esql"
            sql, = result[dialect]["queries"]
            if engine == "kql":
                sql = prefix + "ArtexEvidence_CL | where " + sql + " | project Scope, Device, LinkId, Stage, RecordId, EventMs"
            else:
                sql = sql.replace("from * metadata", "from " + source + " metadata", 1)
                sql += " | keep Scope, Device, LinkId, Stage, RecordId, EventMs | limit 10000"
            fields = ["Scope","Device","LinkId","Stage","RecordId","EventMs"]
            def keys(rows):
                return Counter(tuple(r[k] for k in fields) for r in rows)
            expected = keys(r for r in fixture["rows"] if r["Stream"] == stream and r["Stage"] == stage)
            result_rows = client.query(sql)
            if keys(result_rows) != expected:
                raise ValueError(f"Unexpected returned evidence: {name}")
            predicates[name] = dict(rows=len(result_rows), statement_sha256=sha256(sql.encode()).hexdigest())
        out[rid] = dict(selectors=predicates)
        if engine == "esql":
            raw, = rule["correlation"]["esql"]["queries"]
            sql = raw.replace("from * metadata", "from " + source + " metadata", 1)
            sql = sql.replace("| eval timebucket=", "| eval @timestamp=TO_DATETIME(EventMs) | eval timebucket=", 1)
            observed = client.query(sql)
            expected = set(map(tuple,fixture["expected"][rid[-3:]]))
            got = {(r["Scope"],r["Device"],r["LinkId"]) for r in observed}
            out[rid]["stock"] = dict(observed=observed, statement_sha256=sha256(sql.encode()).hexdigest(),
                                      missed=sorted(expected-got), extra=sorted(got-expected))
    return out
