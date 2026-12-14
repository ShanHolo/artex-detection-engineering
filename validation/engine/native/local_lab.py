"""Loopback-only adapters for explicitly provisioned disposable instances."""
from http.client import HTTPConnection
import json
from uuid import uuid4


def check(ok, message):
    if not ok:
        raise RuntimeError(message)


def request(port, method, path, body=None):
    raw = isinstance(body, bytes)
    headers = {"Content-Type": "application/x-ndjson" if raw else "application/json",
               "Accept": "application/json"}
    if not raw and body is not None:
        body = json.dumps(body).encode()
    client = HTTPConnection("127.0.0.1", port, timeout=60)
    try:
        client.request(method, path, body, headers)
        reply = client.getresponse()
        payload = reply.read()
        check(200 <= reply.status < 300, f"{method} {path} returned {reply.status}: {payload[:560]!r}")
        obj = json.loads(payload)
    finally:
        client.close()
    check(isinstance(obj, dict) and not any(obj.get(k) for k in (
        "error", "OneApiErrors", "is_partial", "timed_out", "errors")),
        f"Failed or incomplete response at {path}")
    check(not obj.get("_shards", {}).get("failed"), "A shard failed")
    return obj


def records(names, values):
    check(len(names) == len(set(names)), "Duplicate columns")
    return [dict(zip(names, row, strict=True)) for row in values]


class Kusto:
    # Query endpoint only. The prefix declares the matching in-memory tables.
    def prepare(self, data, counts):
        check(self.query("print Ready=1") == [{"Ready": 1}], "Emulator readiness failed")
        for table, decl in data.items():
            total = self.query(decl + table + " | summarize Total=count()")
            check(total == [{"Total": counts[table]}], "Unexpected Kusto fixture cardinality")

    def query(self, text):
        result = request(8080, "POST", "/v1/rest/query", {"db": "NetDefaultDB", "csl": text})
        check(result.get("Tables"), "No Kusto result")
        output = []
        for i, t in enumerate(result["Tables"]):
            check(not t.get("Errors") and not t.get("OneApiErrors"), "Invalid Kusto table")
            rows = records([c["ColumnName"] for c in t["Columns"]], t["Rows"])
            for row in rows:
                if "Severity" in row and "StatusCode" in row:
                    check(int(row["Severity"]) > 2, "Kusto partial query failure")
            if i == 0:
                output = rows
        return output


class Elastic:
    """Never update, replace or delete an index. Abort when ownership is uncertain."""
    def __init__(self):
        self.cluster = self.identity()
        self.owned = {}
        self.guard()

    @staticmethod
    def identity():
        obj = request(9200, "GET", "/")
        check(obj.get("cluster_name") == "artex-synthetic-0304",
              "Expected the dedicated disposable cluster name")
        check(obj["version"]["number"] == "9.6.0", "Expected Elasticsearch 9.6.0")
        check(obj["cluster_uuid"] not in ("_na_", "", None), "Wait for a ready lab")
        return obj["cluster_uuid"]

    def guard(self):
        check(self.identity() == self.cluster, "Cluster changed")
        state = request(9200, "GET", "/_resolve/index/*?expand_wildcards=all")
        check(state["data_streams"] == [], "Unexpected data streams")
        expected = {name: [alias] for alias, name in self.owned.items()}
        actual = {i["name"]: i.get("aliases", []) for i in state["indices"]}
        check(actual == expected, "Use a completely empty disposable cluster")
        aliases = {a["name"]: a["indices"] for a in state["aliases"]}
        check(aliases == {k: [v] for k, v in self.owned.items()}, "Unexpected aliases")

    def prepare(self, data, counts):
        for stream, (mapping, body) in data.items():
            self.guard()
            unique = uuid4().hex
            index = "artex-fixture-" + unique
            alias = "logs-" + stream + "-artex" + unique
            created = request(9200, "PUT", "/" + index, {
                "settings": {"number_of_shards": 1, "number_of_replicas": 0},
                "mappings": mapping, "aliases": {alias: {"is_write_index": True}}})
            check(created.get("acknowledged") and created.get("index") == index,
                  "Fixture creation failed")
            self.owned[alias] = index
            self.guard()
            response = request(9200, "POST", "/" + alias + "/_bulk?require_alias=true&refresh=true", body)
            check(response["errors"] is False and len(response["items"]) == counts[stream],
                  "Insufficient bulk results")
            for item in response["items"]:
                entry = item["create"]
                check(entry["status"] == 201 and entry["_index"] == index
                      and not entry.get("error") and not entry["_shards"].get("failed"),
                      "Fixture write failed")
            check(request(9200, "GET", "/" + index + "/_count")["count"] == counts[stream],
                  "Unexpected Elastic fixture cardinality")

    def query(self, text):
        self.guard()
        result = request(9200, "POST", "/_query?allow_partial_results=false", {"query": text})
        return records([c["name"] for c in result["columns"]], result["values"])
