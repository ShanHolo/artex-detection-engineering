/** Validate KQL source, types and stable output keys offline. */
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
require("@kusto/language-service-next/bridge.js");
require("@kusto/language-service-next");
const version = require("@kusto/language-service-next/package.json").version;
assert.equal(version, "12.4.1");
const {schemas, keys, inputs} = JSON.parse(fs.readFileSync(0, "utf8"));

function analyze(table, sql) {
  const fields = Object.entries(schemas[table]).map(([k,t]) => k+":"+t);
  const source = "let "+table+" = datatable("+fields.join(",")+")[];\n"+sql;
  const code = Kusto.Language.KustoCode.ParseAndAnalyze(source);
  const diagnostics = Bridge.toArray(code.GetDiagnostics()).map(x=> x.Code+" "+x.Message);
  assert.deepEqual(diagnostics, [], sql+" "+diagnostics.join(", "));
  const cols=code.ResultType?.Columns;
  assert(cols);
  const output=Object.fromEntries(Bridge.toArray(cols).map(x=>[x.Name,x.Type.Name]));
  assert.equal(output.TimeGenerated,"datetime");
  for (const k of keys[table]) assert.equal(output[k], schemas[table][k], k);
  return output;
}
for (const table of Object.keys(schemas)) {
  const fields = keys[table];
  const list = fields.join(",");
  assert(fields.length>0);
  assert(fields.every(k=>Object.hasOwn(schemas[table],k)));
  for (const mistake of [
    "where UnknownColumn == 1 | project TimeGenerated=now(),"+list,
    "where (1 == 1 | project TimeGenerated=now(),"+list,
    "project "+list,
    "project TimeGenerated=tostring(now()),"+list,
    "project TimeGenerated=now()"
  ]) {
    assert.throws(()=>analyze(table,table+" | "+mistake),assert.AssertionError);
  }
}
const outputs={};
for(const file of process.argv.slice(2)){
  const id=path.basename(path.dirname(file));
  assert(Object.hasOwn(inputs,id));
  outputs[id]=analyze(inputs[id],fs.readFileSync(file,"utf8"));
}
console.log(JSON.stringify({version,schemas,outputs,rejected_per_table:[
  "unknown column","broken predicate","missing time","text event time","missing output key"
]}));
