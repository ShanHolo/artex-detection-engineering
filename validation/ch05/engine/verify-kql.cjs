/** Type-check KQL against normalized source tables without connecting to a workspace. */
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
require("@kusto/language-service-next/bridge.js");
require("@kusto/language-service-next");
const version = require("@kusto/language-service-next/package.json").version;
assert.equal(version,"12.4.1");
const schemas = {
  ArtexKubeAudit_CL: {
    TimeGenerated:"datetime", ClusterKey:"string", AuditId:"string", Stage:"string",
    Verb:"string", Resource:"string", Subresource:"string", NamespaceScope:"string",
    ObjectNamespace:"string", ActorKind:"string", Actor:"string", ResultCode:"long",
    SecretMount:"string", RequestMode:"string", SourceLine:"long"
  },
  ArtexEvidence_CL: {
    Scope:"string", Device:"string", LinkId:"string", RecordId:"string",
    Stream:"string", Stage:"string", EventMs:"long"
  }
};
const keys = {ArtexKubeAudit_CL:["ClusterKey","AuditId"],ArtexEvidence_CL:["Scope","Device","LinkId"]};
function analyze(table,sql) {
  const fields = Object.entries(schemas[table]).map(([k,t]) => k+":"+t);
  const code = Kusto.Language.KustoCode.ParseAndAnalyze("let "+table+" = datatable("+fields.join(",")+")[];\n"+sql);
  const diagnostics = Bridge.toArray(code.GetDiagnostics()).map(x=> x.Code+" "+x.Message);
  assert.deepEqual(diagnostics,[],sql+" "+diagnostics.join(", "));
  const cols=code.ResultType?.Columns;
  assert(cols);
  const output=Object.fromEntries(Bridge.toArray(cols).map(x=>[x.Name,x.Type.Name]));
  assert.equal(output.TimeGenerated,"datetime");
  for (const k of keys[table]) assert.equal(output[k],"string",k);
  return output;
}
for (const table of Object.keys(schemas)) {
  const keylist=keys[table].join(",");
  for (const mistake of ["where UnknownField == 1","where (Stage == 'a'","project "+keylist,
      "project TimeGenerated=tostring(Stage),"+keylist,"project TimeGenerated=now(),"+keys[table][0]]) {
    assert.throws(()=>analyze(table,table+" | "+mistake),assert.AssertionError);
  }
}
const outputs={};
for(const f of process.argv.slice(2)){
  const id=path.basename(path.dirname(f));
  const table=id.startsWith("AOF-K8S-") ? "ArtexKubeAudit_CL" : "ArtexEvidence_CL";
  outputs[id]=analyze(table,fs.readFileSync(f,"utf8"));
}
console.log(JSON.stringify({version,schemas,outputs,rejected_per_table:["unknown column","broken predicate","missing time","text event time","missing output key"]}));
