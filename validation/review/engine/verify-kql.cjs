/** Offline type and output checks for the normalized evidence contract. */
const assert = require("node:assert/strict");
const fs = require("node:fs");
require("@kusto/language-service-next/bridge.js");
require("@kusto/language-service-next");

const prefix = "let ArtexEvidence_CL = datatable(Scope:string, Stream:string, LinkId:string, Device:string, Stage:string, EventMs:long, RecordId:string)[];\n";
function verify(text) {
  const code = Kusto.Language.KustoCode.ParseAndAnalyze(prefix + text);
  const errors = Bridge.toArray(code.GetDiagnostics()).map(d => d.Code + " " + d.Message);
  assert.deepEqual(errors, []);
  const fields = Object.fromEntries(Bridge.toArray(code.ResultType.Columns).map(f => [f.Name, f.Type.Name]));
  assert.equal(fields.TimeGenerated, "datetime");
  for (const key of ["Scope", "Device", "LinkId"]) assert.equal(fields[key], "string");
}
for (const invalid of ["where UnknownField == 1", "project EventMs", "extend TimeGenerated = EventMs",
                       "project TimeGenerated=now(), Scope, Device"]) {
  assert.throws(() => verify("ArtexEvidence_CL | " + invalid), assert.AssertionError);
}
const paths = process.argv.slice(2);
assert.equal(paths.length, 5);
for (const path of paths) verify(fs.readFileSync(path, "utf8"));
console.log(require("@kusto/language-service-next/package.json").version);
