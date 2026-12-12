"""Read-only synthetic W3CIISLog tests against the local Kusto emulator."""
from collections import Counter
from datetime import datetime, timezone
from http.client import HTTPConnection, HTTPException
import json
import time


def _utc(value):
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        raise ValueError("A timezone is required")
    return "datetime(" + dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z") + ")"


def _fixture(rows):
    counts = Counter(
        (_utc(r["TimeGenerated"]),
         *(json.dumps(r[k] or "") for k in ("Computer", "csMethod", "csUriStem", "scStatus")),
         str(int(r["scBytes"])), _utc(r["MinuteUTC"]))
        for r in rows
    )
    values = ",\n".join(", ".join((*fields, str(n))) for fields, n in counts.items())
    return (
        "let W3CIISLog = datatable(TimeGenerated:datetime, Computer:string, "
        "csMethod:string, csUriStem:string, scStatus:string, scBytes:long, "
        "MinuteUTC:datetime, copies:long)[\n" + values + "\n]\n"
        "| mv-expand copyIndex = range(1, copies, 1)\n"
        "| project-away copyIndex, copies;\n"
    )


def _read_result(status, body):
    try:
        data = json.loads(body)
    except ValueError as exc:
        raise RuntimeError(f"Kusto HTTP {status}: invalid JSON") from exc
    if not isinstance(data, dict):
        raise RuntimeError(f"Kusto HTTP {status}: unexpected response")
    if status != 200 or data.get("error") or data.get("OneApiErrors"):
        err = data.get("error") or data.get("OneApiErrors") or data
        raise RuntimeError(f"Kusto HTTP {status}: {str(err)[:900]}")
    if not data.get("Tables"):
        raise RuntimeError("Missing Kusto result tables")
    result = []
    for i, table in enumerate(data["Tables"]):
        if table.get("OneApiErrors") or table.get("Errors"):
            raise RuntimeError("Kusto reported a table error")
        names = [c["ColumnName"] for c in table["Columns"]]
        for values in table["Rows"]:
            if not isinstance(values, list) or len(values) != len(names):
                raise RuntimeError(f"Malformed or partial Kusto response: {str(values)[:400]}")
            row = dict(zip(names, values, strict=True))
            if "Severity" in row and "StatusCode" in row and int(row["Severity"]) <= 2:
                raise RuntimeError(f"Kusto partial failure: {str(row.get('StatusDescription'))[:600]}")
            if i == 0:
                result.append(row)
    return result


class KustoLab:
    def __init__(self, rows):
        self.prefix = _fixture(rows)
        deadline = time.monotonic() + 90
        while True:
            try:
                result = self._send("print Ready=1", timeout=max(.1, min(5, deadline - time.monotonic())))
                if result != [{"Ready": 1}]:
                    raise RuntimeError("Unexpected Kusto readiness response")
                break
            except (OSError, HTTPException, RuntimeError) as exc:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise RuntimeError(f"Kusto was not ready after 90 seconds: {exc}") from exc
                time.sleep(min(2, remaining))
        if self.query("W3CIISLog | summarize Total=count()") != [{"Total": len(rows)}]:
            raise RuntimeError("Kusto fixture row count mismatch")

    @staticmethod
    def _send(text, timeout=30):
        conn = HTTPConnection("127.0.0.1", 8080, timeout=timeout)
        body = json.dumps({"db": "NetDefaultDB", "csl": text})
        try:
            conn.request("POST", "/v1/rest/query", body,
                         {"Content-Type": "application/json", "Accept": "application/json"})
            response = conn.getresponse()
            return _read_result(response.status, response.read())
        finally:
            conn.close()

    def query(self, text: str) -> list[dict]:
        return self._send(self.prefix + text)
