"""Read-only synthetic Azure tests against the local Kusto emulator."""
from datetime import datetime, timezone
from http.client import HTTPConnection, HTTPException
import json
import time


def _utc(value):
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        raise ValueError("A timezone is required")
    return "datetime(" + dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z") + ")"


def _fixture(rows,activity):
    # All fields are fixed synthetic literals. A Kusto string cannot hold a null.
    def quote(x):
        return json.dumps(x or "",ensure_ascii=False)
    if activity:
        head="AzureActivity = datatable(TimeGenerated:datetime, OperationNameValue:string, ActivityStatusValue:string, EventDataId:string, CorrelationId:string, SubscriptionId:string, _ResourceId:string, MinuteUTC:datetime)"
    else:
        head="AuditLogs = datatable(TimeGenerated:datetime, OperationName:string, Result:string, Id:string, CorrelationId:string)"
    data=[]
    for row in rows:
        values=[_utc(row['time']),quote(row['op']),quote(row['status']),quote(row['label']),quote(row['label'])]
        if activity:
            values += [quote(row['sub']),quote(row['vm']),_utc(row['minute'])]
        data.append(','.join(values))
    return 'let '+head+'[\n'+',\n'.join(data)+'\n];\n'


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
    def __init__(self, rows, activity):
        self.prefix = _fixture(rows,activity)
        table = "AzureActivity" if activity else "AuditLogs"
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
        if self.query(table+" | summarize Total=count()") != [{"Total": len(rows)}]:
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
