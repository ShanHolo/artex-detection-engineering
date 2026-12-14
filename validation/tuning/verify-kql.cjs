/** Offline KQL analysis. Prepend typed empty input tables. No data or credentials. */
const path=require("node:path"),fs=require("node:fs"),assert=require("node:assert/strict"),crypto=require("node:crypto");
require("@kusto/language-service-next/bridge.js");
require("@kusto/language-service-next");
const root=path.resolve(__dirname,'../..');
const schema={
 W3CIISLog:"TimeGenerated:datetime,Computer:string,csMethod:string,csUriStem:string,scStatus:string,cIP:string,sSiteName:string,scBytes:long",
 AuditLogs:"TimeGenerated:datetime,Id:string,CorrelationId:string,OperationName:string,Result:string,TargetResources:dynamic,AADTenantId:string,InitiatedBy:dynamic,Category:string,ActivityDisplayName:string",
 SecurityEvent:"TimeGenerated:datetime,Computer:string,EventID:int,EventRecordId:string,Requester:string,RequestId:string,EventData:string,SubjectDomainName:string,SubjectUserSid:string,TargetDomainName:string,SubjectUserName:string,TargetUserName:string,TargetSid:string,Keywords:string,ObjectServer:string,AccessMask:string,Properties:string",
 AADServicePrincipalSignInLogs:"TimeGenerated:datetime,AADTenantId:string,ResultType:string,ServicePrincipalId:string",
 AzureActivity:"TimeGenerated:datetime,OperationNameValue:string,ActivityStatusValue:string,Claims_d:dynamic,SubscriptionId:string,EventDataId:string,_ResourceId:string,Caller:string,CorrelationId:string",
 AGWFirewallLogs:"TimeGenerated:datetime,Action:string,TransactionId:string",
 MizanIIS_CL:"TimeGenerated:datetime,Method:string,Status:long,UriStem:string,TraceId:string"
};
function diagnose(q){
 const pre=Object.entries(schema).filter(([n])=>q.includes(n)).map(([n,s])=>"let "+n+" = datatable("+s+")[];\n").join("");
 const k=Kusto.Language.KustoCode.ParseAndAnalyze(pre+q);
 return Bridge.toArray(k.GetDiagnostics()).map(d=>({code:d.Code,severity:d.Severity,message:d.Message}));
}
let results={engine:"@kusto/language-service-next "+require("@kusto/language-service-next/package.json").version,mode:"ParseAndAnalyze with typed empty tables; no execution",controls:[],queries:{}};
for (const s of ['SecurityEvent | where UnknownField == 1','SecurityEvent | where (EventID == 1']) {
 let d=diagnose(s);assert(d.some(x=>x.severity==='Error'));results.controls.push(d.map(x=>x.code));
}
for(const chapter of ['01-web-application-detection', '02-cloud-detection-engineering', '03-active-directory-detection', '04-cross-domain-correlation']){
 const dir=path.join(root,chapter,'detections');
 for(const id of fs.readdirSync(dir).filter(x=>x.startsWith('AOF-')).sort()){
   const q=fs.readFileSync(path.join(dir,id,'tuned','sentinel.kql'),'utf-8'),diagnostics=diagnose(q);
   results.queries[id]={sha256:crypto.createHash('sha256').update(q).digest('hex'),diagnostics};
   if(diagnostics.some(e=>e.severity==='Error'))process.exitCode=1;
 }
}
assert.equal(Object.keys(results.queries).length,13);
console.log(JSON.stringify(results,null,2))
