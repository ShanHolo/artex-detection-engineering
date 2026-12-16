/** Type-check the XDR projection used in chapter 05 without contacting a workspace. */
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
require("@kusto/language-service-next/bridge.js");
require("@kusto/language-service-next");

const common = [
  "Timestamp:datetime", "DeviceId:string", "DeviceName:string", "FileName:string",
  "FolderPath:string", "ActionType:string", "SHA256:string", "ReportId:long",
  "InitiatingProcessFileName:string", "InitiatingProcessId:long", "InitiatingProcessUniqueId:string"
];
const tables = {
  DeviceFileEvents: common,
  DeviceProcessEvents: [...common, "ProcessUniqueId:string", "ProcessId:long",
    "ProcessCreationTime:datetime", "InitiatingProcessCreationTime:datetime", "AccountName:string"]
};
// Exercise the fallback for exports with only TimeGenerated and no optional process IDs.
function preamble(reduced) {
  return Object.entries(tables).map(([name, source]) => {
    const cols = reduced ? source.filter(c => !c.endsWith("ProcessUniqueId:string"))
      .map(c => c === "Timestamp:datetime" ? "TimeGenerated:datetime" : c) : source;
    return "let " + name + " = datatable(" + cols.join(",") + ")[];\n";
  }).join("");
}

function analyze(query, prefix = preamble(false)) {
  const code = Kusto.Language.KustoCode.ParseAndAnalyze(prefix + query);
  const diagnostics = Bridge.toArray(code.GetDiagnostics()).map(d => ({
    code: d.Code, severity: d.Severity, message: d.Message
  }));
  const columns = code.ResultType?.Columns;
  const output = columns ? Object.fromEntries(Bridge.toArray(columns).map(c => [c.Name, c.Type.Name])) : {};
  return {diagnostics, timeGeneratedType: output.TimeGenerated ?? null, output};
}

const controls = [
  "DeviceFileEvents | where UnknownField == 1",
  "DeviceProcessEvents | where (ProcessId == 1"
];
for (const broken of controls) {
  assert(analyze(broken).diagnostics.some(d => d.severity === "Error"));
}
for (const projection of ["Timestamp", "TimeGenerated = tostring(Timestamp)"]) {
  const probe = analyze("DeviceProcessEvents | project " + projection);
  assert.equal(probe.diagnostics.length, 0);
  assert.notEqual(probe.timeGeneratedType, "datetime");
}

const files = process.argv.slice(2);
assert(files.length > 0, "Pass at least one KQL path");
const queries = {};
for (const file of files) {
  const id = path.basename(path.dirname(file));
  assert(!Object.hasOwn(queries, id), "Duplicate rule " + id);
  const source = fs.readFileSync(file);
  const result = analyze(source.toString("utf8"));
  assert.deepEqual(result.diagnostics, [], id + " " + JSON.stringify(result.diagnostics));
  assert.equal(result.timeGeneratedType, "datetime", id + " requires TimeGenerated:datetime");
  const fallback = analyze(source.toString("utf8"), preamble(true));
  assert.deepEqual(fallback.diagnostics, [], id + " " + JSON.stringify(fallback.diagnostics));
  assert.deepEqual(fallback.output, result.output, id + " projection changes between inputs");
  queries[id] = {
    sha256: crypto.createHash("sha256").update(source).digest("hex"),
    diagnostics: result.diagnostics, timeGeneratedType: result.timeGeneratedType,
    fallbackDiagnostics: fallback.diagnostics, matchingOutputTypes: true
  };
}
console.log(JSON.stringify({
  engine: "@kusto/language-service-next " + require("@kusto/language-service-next/package.json").version,
  scope: "Static analysis with typed empty XDR tables. No workspace execution.",
  schemas: ["Timestamp with unique process IDs", "TimeGenerated without unique process IDs"],
  rejected: ["unknown field", "incomplete filter", "missing TimeGenerated", "string TimeGenerated"],
  queries
}));
