/** Offline KQL analysis. Prepend typed empty input tables. No data or credentials. */
const path=require("node:path"),fs=require("node:fs"),assert=require("node:assert/strict"),crypto=require("node:crypto");
require("@kusto/language-service-next/bridge.js");
require("@kusto/language-service-next");
const root=path.resolve(__dirname,'../..');
const schema={
 W3CIISLog:"TimeGenerated:datetime,Computer:string,csMethod:string,csUriStem:string,scStatus:string,cIP:string,sSiteName:string,scBytes:long",
 AuditLogs:"TimeGenerated:datetime,Id:string,CorrelationId:string,OperationName:string,Result:string,TargetResources:dynamic,AADTenantId:string,InitiatedBy:dynamic,Category:string,ActivityDisplayName:string",
 SecurityEvent:"TimeGenerated:datetime,Computer:string,EventID:int,EventRecordId:string,Requester:string,RequestId:string,EventData:string,SubjectDomainName:string,SubjectUserSid:string,SubjectLogonId:string,TargetLogonId:string,TargetUserSid:string,LogonType:int,IpAddress:string,TargetDomainName:string,SubjectUserName:string,TargetUserName:string,TargetSid:string,Keywords:string,ObjectServer:string,AccessMask:string,Properties:string",
 AADServicePrincipalSignInLogs:"TimeGenerated:datetime,AADTenantId:string,ResultType:string,ServicePrincipalId:string",
 AzureActivity:"TimeGenerated:datetime,OperationNameValue:string,ActivityStatusValue:string,Claims_d:dynamic,SubscriptionId:string,EventDataId:string,_ResourceId:string,Caller:string,CorrelationId:string",
 AGWFirewallLogs:"TimeGenerated:datetime,Action:string,TransactionId:string",
 MizanIIS_CL:"TimeGenerated:datetime,Method:string,Status:long,UriStem:string,TraceId:string"
};
function analyze(q){
 const pre=Object.entries(schema).filter(([n])=>q.includes(n)).map(([n,s])=>"let "+n+" = datatable("+s+")[];\n").join("");
 const k=Kusto.Language.KustoCode.ParseAndAnalyze(pre+q);
 const diagnostics=Bridge.toArray(k.GetDiagnostics()).map(d=>({code:d.Code,severity:d.Severity,message:d.Message}));
 const columns=k.ResultType?.Columns;
 const time=columns && Bridge.toArray(columns).find(x=>x.Name==='TimeGenerated');
 return {diagnostics,timeGeneratedType:time?.Type?.Name ?? null};
}
let results={engine:"@kusto/language-service-next "+require("@kusto/language-service-next/package.json").version,mode:"ParseAndAnalyze with typed empty tables; no execution",controls:[],queries:{}};
for (const s of ['SecurityEvent | where UnknownField == 1','SecurityEvent | where (EventID == 1']) {
 let d=analyze(s).diagnostics;assert(d.some(x=>x.severity==='Error'));results.controls.push(d.map(x=>x.code));
}
// Valid queries can lose the event clock through projection or aggregation.
for (const s of ["SecurityEvent | summarize Rows=count() by Computer",
                 "SecurityEvent | project TimeGenerated=tostring(TimeGenerated)"]) {
 const probe=analyze(s);
 assert.equal(probe.diagnostics.length,0);
 assert.notEqual(probe.timeGeneratedType,"datetime");
}
results.outputControls=["missing TimeGenerated rejected","string TimeGenerated rejected"];
for(const chapter of ['01-web-application-detection', '02-cloud-detection-engineering', '03-active-directory-detection', '04-cross-domain-correlation']){
 const dir=path.join(root,chapter,'detections');
 for(const id of fs.readdirSync(dir).filter(x=>x.startsWith('AOF-')).sort()){
   const q=fs.readFileSync(path.join(dir,id,'tuned','sentinel.kql'),'utf-8'),output=analyze(q);
   results.queries[id]={sha256:crypto.createHash('sha256').update(q).digest('hex'),...output};
   if(output.diagnostics.some(e=>e.severity==='Error'))process.exitCode=1;
   assert.equal(output.timeGeneratedType,'datetime',id+' requires TimeGenerated:datetime');
 }
}
assert.equal(Object.keys(results.queries).length,13);
console.log(JSON.stringify(results,null,2))
