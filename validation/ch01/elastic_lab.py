"""One-use Elasticsearch lab for synthetic IIS data on a clean local runner."""
import http.client
import json
import time
import uuid


class ElasticLab:
    def __init__(self, rows):
        deadline = time.monotonic() + 90
        while True:
            try:
                info = self._request("GET", "/", timeout=3)
                self.version = info["version"]["number"]
                break
            except (OSError, http.client.HTTPException, RuntimeError) as exc:
                if time.monotonic() >= deadline:
                    raise RuntimeError(f"Elasticsearch did not start within 90s: {exc}") from exc
                time.sleep(1)

        # Keep the physical index outside the logs-*-* data stream templates.
        # The query sees it through a matching alias without any query rewrite.
        uid = uuid.uuid4().hex
        self.index = "artex-lab-" + uid
        self.alias = "logs-iis.access-artex" + uid
        existing = self._request("GET", "/_resolve/index/logs-iis.access-*")
        if any(existing.get(key) for key in ("indices", "aliases", "data_streams")):
            raise RuntimeError("The test runner must not contain existing IIS data")
        mapping = {
            "@timestamp": {"type": "date"},
            "host.name": {"type": "keyword"},
            "http.request.method": {"type": "keyword"},
            "http.response.status_code": {"type": "long"},
            "http.response.bytes": {"type": "long"},
            "url.path": {"type": "wildcard"},
            "MinuteUTC": {"type": "date"},
        }
        created = self._request("PUT", "/" + self.index, {
            "settings": {"number_of_shards": 1, "number_of_replicas": 0},
            "mappings": {"dynamic": "strict", "properties": mapping},
            "aliases": {self.alias: {}},
        })
        if not created.get("acknowledged") or not created.get("shards_acknowledged"):
            raise RuntimeError(f"Index creation not acknowledged: {created}")

        for offset in range(0, len(rows), 1000):
            batch = rows[offset:offset + 1000]
            lines = []
            for n, row in enumerate(batch, start=offset):
                status = row["scStatus"]
                doc = {
                    "@timestamp": row["TimeGenerated"],
                    "host.name": row["Computer"],
                    "http.request.method": row["csMethod"],
                    "http.response.status_code": None if status is None else int(status),
                    "http.response.bytes": row["scBytes"],
                    "url.path": row["csUriStem"],
                    "MinuteUTC": row["MinuteUTC"],
                }
                lines.extend([json.dumps({"create": {"_id": str(n)}}), json.dumps(doc)])
            bulk = self._request("POST", f"/{self.index}/_bulk",
                                 ("\n".join(lines) + "\n").encode())
            items = bulk.get("items", [])
            for item in items:
                op = item["create"]
                if op.get("status") != 201 or op.get("error") or op.get("_shards", {}).get("failed"):
                    raise RuntimeError(f"Bulk create failed: {str(op)[:800]}")
            if bulk.get("errors") is not False or len(items) != len(batch):
                raise RuntimeError(f"Incomplete bulk response at offset {offset}")
        self._request("POST", f"/{self.index}/_refresh")
        self.count = self._request("GET", "/logs-iis.access-*/_count")["count"]
        if self.count != len(rows):
            raise RuntimeError(f"Expected {len(rows)} visible documents, got {self.count}")

    @staticmethod
    def _request(method, path, body=None, timeout=60):
        headers = {}
        if isinstance(body, bytes):
            headers["Content-Type"] = "application/x-ndjson"
        elif body is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(body).encode()
        conn = http.client.HTTPConnection("127.0.0.1", 9200, timeout=timeout)
        try:
            conn.request(method, path, body=body, headers=headers)
            response = conn.getresponse()
            raw = response.read()
            if not 200 <= response.status < 300:
                detail = raw[:1200].decode("utf-8", errors="replace")
                raise RuntimeError(f"{method} {path}: HTTP {response.status} {detail}")
            result = json.loads(raw)
        finally:
            conn.close()
        if result.get("error") or result.get("is_partial") or result.get("timed_out") or result.get("_shards", {}).get("failed"):
            raise RuntimeError(f"{method} {path}: partial or failed response: {str(result)[:800]}")
        return result

    def query(self, text):
        result = self._request("POST", "/_query?allow_partial_results=false", {"query": text})
        names = [col["name"] for col in result["columns"]]
        if len(set(names)) != len(names):
            raise RuntimeError(f"Duplicate ES|QL column names: {names}")
        return [dict(zip(names, values, strict=True)) for values in result["values"]]
