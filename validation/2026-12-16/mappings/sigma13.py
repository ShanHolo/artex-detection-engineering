"""Read-only, offline model of this revision's 13 tuned Sigma definitions.
Run with python3 -B validation/2026-12-16/mappings/sigma13.py
Python 3.11+ and PyYAML 6. Run on the trusted, pinned repository snapshot.
"""
from pathlib import Path
from datetime import datetime, timedelta
from collections import defaultdict, Counter
import json,sys,hashlib,yaml,runpy,re

sys.dont_write_bytecode=True
ROOT = Path(__file__).resolve().parents[3]
POLICY=ROOT/'validation/tuning'
sys.path.insert(0,str(POLICY/'native'))
native=runpy.run_path(str(POLICY/'native/run.py'))
import fixtures as fx

def ensure(ok,why):
    if not ok: raise ValueError(why)
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def groups(items,key):
    result=defaultdict(list)
    for it in items: result[key(it)].append(it)
    return result
def vals(v):return v if isinstance(v,list) else [v]
def norm(v):return str(v or '').lower().strip()
def at(ms):return fx.iso(ms)
def offset(ts):return int((datetime.fromisoformat(ts)-fx.BASE)/timedelta(milliseconds=1))
def eval_atom(k,expected,rec):
    attr,*mods=k.split('|')
    ensure(len(mods)<=1 and (not mods or mods[0] in ('startswith','endswith','contains')),k)
    def single(a,b):
        if a is None:return False
        if not isinstance(b,str):return type(a)==type(b) and a==b
        if not isinstance(a,str):return False
        a,b=a.casefold(),b.casefold()
        if not mods:return a==b
        return {'startswith':a.startswith(b),'endswith':a.endswith(b),'contains':b in a}[mods[0]]
    return any(single(a,b) for a in vals(rec.get(attr)) for b in vals(expected))
def select(doc,rec):
    det=doc['detection']
    ensure(det['condition']=='selection' and set(det)=={'condition','selection'},doc['id'])
    return all(eval_atom(k,e,rec) for k,e in det['selection'].items())

origins={('iis','webserver'):'W3CIISLog',('azure','activitylogs'):'AzureActivity',
    ('azure','auditlogs'):'AuditLogs',('windows','security'):'SecurityEvent',
    ('azure','signinlogs'):'AADServicePrincipalSignInLogs',('windows','iis'):'MizanIIS_CL',
    ('azure','application_gateway'):'AGWFirewallLogs'}
def src(doc):
    l=doc['logsource'];return origins[l['product'],l.get('service',l.get('category'))]
def add_ms(r,ms):return dict(r,_ms=ms,MinuteUTC=ms//60000,Bucket2m=ms//120000,Bucket5m=ms//300000)
def normalize(kql):
    """Align field names/types. Derived keys and optional lookups are explicit."""
    azure,elastic=fx.fixtures()
    out=defaultdict(list)
    def emit(source,row,index,native):
        if kql:time=row['TimeGenerated']
        else:time=row['@timestamp']
        out[source].append(add_ms(dict(native,_id=str(index),_index=row.get('event.dataset',source)),offset(time)))
    if kql:
        # The KQL adapter uses range expressions for the volume cases.
        for host,count in [('hit',1000),('below',999)]:
            for i in range(count):
                azure['W3CIISLog'].append(dict(TimeGenerated=at(60000+i),Computer=host,sSiteName='example',
                    cIP='192.0.2.'+str(i%10+1),csMethod='POST',csUriStem='/p/'+str(i%10),scStatus='200',scBytes=300))
        for t,rows in azure.items():
            for i,a in enumerate(rows):
                n=dict(a)
                if t=='W3CIISLog':
                    n.update({'cs-method':a['csMethod'],'sc-status':int(a['scStatus']),'cs-uri-stem':a['csUriStem'],
                        's-sitename':a['sSiteName'],'c-ip':a['cIP']})
                if t=='SecurityEvent':
                    n['SerialNumber']=re.search(r'Name="SerialNumber">([^<]*)',a['EventData'])[1]
                if t=='AADServicePrincipalSignInLogs':n['Category']='ServicePrincipalSignInLogs'
                if t=='AzureActivity':
                    n['AADTenantId']=a['Claims_d'][fx.CLAIM+'tenantid']
                    n['ServicePrincipalId']=a['Claims_d'][fx.CLAIM+'objectidentifier']
                emit(t,a,i,n)
    else:
        for t,rows in elastic.items():
            for i,e in enumerate(rows):
                if t=='iis.access':
                    n={'Computer':e['host.name'],'s-sitename':e['iis.access.site_name'],'cs-method':e['http.request.method'],
                        'cs-uri-stem':e['url.path'],'sc-status':e['http.response.status_code'],'c-ip':e['source.ip']}
                    emit('W3CIISLog',e,i,n)
                    emit('MizanIIS_CL',e,i,dict(Method=n['cs-method'],UriStem=n['cs-uri-stem'],Status=n['sc-status'],TraceId=e['mizan.trace_id']))
                elif t=='azure.application_gateway':
                    emit('AGWFirewallLogs',e,i,dict(TransactionId=e['mizan.trace_id'],Action=e['event.action']))
                elif t=='azure.activitylogs':
                    emit('AzureActivity',e,i,dict(OperationNameValue=e['event.action'],ActivityStatusValue=e['event.outcome'],
                        _ResourceId=e['azure.resource.id'],SubscriptionId=e['azure.subscription_id'],AADTenantId=e['azure.tenant_id'],
                        ServicePrincipalId=e[fx.ECLAIM+'objectidentifier'],CorrelationId=e['azure.correlation_id']))
                elif t=='azure.signinlogs':
                    emit('AADServicePrincipalSignInLogs',e,i,dict(Category=e['azure.signinlogs.category'],
                        ResultType='0' if e['event.outcome']=='success' else '?',AADTenantId=e['azure.tenant_id'],
                        ServicePrincipalId=e['azure.signinlogs.properties.service_principal_id']))
                elif t=='azure.auditlogs':
                    attrs='azure.auditlogs.'
                    emit('AuditLogs',e,i,dict(Id=e[attrs+'Id'],AADTenantId=e[attrs+'AADTenantId'],
                        OperationName=e['event.action'],Result=e['event.outcome'],CorrelationId=e[attrs+'CorrelationId'],
                        target_types=e[attrs+'TargetResources.type'],target_ids=e[attrs+'TargetResources.id']))
                elif t=='system.security':
                    n={k.removeprefix('winlog.event_data.'):v for k,v in e.items() if k.startswith('winlog.event_data.')}
                    n.update(EventID=int(e['event.code']),Computer=e['winlog.computer_name'],EventRecordId=str(e['winlog.record_id']),
                        Keywords={'success':'0x8020000000000000','failure':'0x8010000000000000'}.get(e['event.outcome'],''))
                    emit('SecurityEvent',e,i,n)
                else:raise ValueError(t)
    return out,azure

def enrich(tbl):
    for source in ('AzureActivity','AADServicePrincipalSignInLogs'):
        for r in tbl[source]:
            r['TenantKey']=norm(r['AADTenantId']);r['PrincipalKey']=norm(r['ServicePrincipalId'])
            if source=='AzureActivity':
                for f in ('SubscriptionId','_ResourceId','CorrelationId'):r[f]=norm(r[f])
                key=[r['_ResourceId'],r['CorrelationId']]
                r['guest']='|'.join(key) if all(key) and not any('|' in x for x in key) else ''
    for t,col in [('AGWFirewallLogs','TransactionId'),('MizanIIS_CL','TraceId')]:
        for r in tbl[t]:
            tr=r[col].replace('-','').lower()
            r['TraceKey']=tr if re.fullmatch('[0-9a-f]{32}',tr) else ''
    for r in tbl['AuditLogs']:
        r['NormalizedOperationName']=r['OperationName'].strip()
        r['ApplicationObjectId']=''
        if 'TargetResources' in r:
            targets=r['TargetResources']
            if len(targets)==1 and norm(targets[0]['type'])=='application':r['ApplicationObjectId']=targets[0]['id']
            r['UserRoleTemplateId']=[p['newValue'].strip('"') for obj in targets if norm(obj['type'])=='user'
                for p in obj.get('modifiedProperties',[]) if norm(p['displayName'])=='role.templateid']
        elif len(r['target_types'])==len(r['target_ids'])==1 and norm(r['target_types'][0])=='application':
            r['ApplicationObjectId']=r['target_ids'][0]

def correlated(docs,tbl):
    stages=[d for d in docs if 'detection' in d]
    hits=[[r for r in tbl[src(d)] if select(d,r)] for d in stages]
    cor=next((x['correlation'] for x in docs if 'correlation' in x),None)
    if not cor:return [[h] for h in hits],hits
    ensure(cor['rules']==[d['name'] for d in stages],'stage order')
    time=int(cor['timespan'].removesuffix('m'))*60000
    fields=cor['group-by']
    def key(r):return tuple(r.get(f) for f in fields)
    byStage=[groups(h,key) for h in hits]
    bundles=[]
    for k in sorted(set.intersection(*(set(g) for g in byStage))):
        if any(v is None or v=='' for v in k):continue
        cells=[g[k] for g in byStage]
        millis=[r['_ms'] for rows in cells for r in rows]
        ensure(max(millis)-min(millis)<time,'unexpected bucket width')
        c=cor.get('condition',{});typ=cor['type']
        if typ=='event_count':ok=len(cells[0])>=c['gte']
        elif typ=='value_count':
            cells[0]=[r for r in cells[0] if r.get(c['field'])]
            ok=len({r[c['field']] for r in cells[0]})>=c['gte']
        elif typ=='temporal_ordered':
            ensure(len(cells)==2,'two stages expected')
            ok=min(r['_ms'] for r in cells[0])<max(r['_ms'] for r in cells[1])
        elif typ=='temporal':ok=True
        else:raise ValueError(typ)
        if ok:bundles.append(cells)
    return bundles,hits

def partition(rows,attrs,bucket=None,checkid=False):
    """External reporting stage, outside Sigma syntax. Preserve incomplete identities."""
    def key(r):
        vv=tuple(r[k] if bucket else norm(r[k]) for k in attrs)
        missing=not all(norm(v) for v in vv) or (checkid and not norm(r['EventRecordId']))
        return vv+(r.get(bucket), r['_id'] if missing else None)
    return list(groups(rows,key).values())

def project(rule,docs,tbl):
    bundles,hits=correlated(docs,tbl)
    rows=hits[0];result=[]
    if rule=='WEB-001':
        for r in rows:
            result.append(dict(ResponseKind={200:'OK',206:'Partial Content'}[r['sc-status']],_id=r['_id'],_index=r['_index']))
    elif rule=='WEB-002':
        for (rs,) in bundles:
            def sample(k):return sorted({q[k] for q in rs if q.get(k)})[:8]
            result.append(dict(Requests=len(rs),PathExamples=sample('cs-uri-stem'),SourceExamples=sample('c-ip')))
    elif rule=='WEB-003':
        for rs in partition(rows,['Computer','s-sitename','cs-uri-stem'],'Bucket5m'):
            r=rs[0];h=r['Computer'];s=r['s-sitename'];p=r['cs-uri-stem'];t=at(r['Bucket5m']*300000)
            item=dict(Computer=h,sSiteName=s,csUriStem=p,TimeGenerated=t,Bucket5m=t,Requests=len(rs),
                      EvidenceHost=h.lower() if s.strip() else '',EvidenceSite=s.lower() if h.strip() else '',EvidencePath=p.lower())
            item.update({'host.name':h,'iis.access.site_name':s,'url.path':p})
            result.append(item)
    elif rule=='CLD-001':
        for r in rows:
            result.append(dict(TenantKey=r['TenantKey'],CallerObjectKey=r['PrincipalKey'],CorrelationKey=r['CorrelationId'],GuestKey=r['guest']))
    elif rule=='CLD-002':
        for (rs,) in bundles:
            keys=[r['guest'] for r in rs if r['guest']]
            result.append(dict(SubKey=rs[0]['SubscriptionId'],VMCount=len(set(r['_ResourceId'] for r in rs)),FailureRows=len(rs),
                        KnownCallerRows=sum(bool(r['TenantKey'] and r['PrincipalKey']) for r in rs),
                        KeyedFailureRows=len(keys),GuestKeys=sorted(set(keys))))
    elif rule=='CLD-003':
        for r in rows:
            item=r['OperationNameValue'].split('/')[-2].lower()
            result.append(dict(StorageOperation={'listaccountsas':'listAccountSas','listservicesas':'listServiceSas','listkeys':'listKeys'}[item]))
    elif rule=='CLD-004':
        for doc,rs in zip(docs,hits,strict=True):
            for r in rs:
                stage='provisional' if 'UserRoleTemplateId' in doc['detection']['selection'] else 'notice'
                result.append({'Id':r['Id'],'azure.auditlogs.Id':r['Id'],'Stage':stage})
    elif rule=='CLD-005':
        for r in rows:
            result.append({'Id':r['Id'],'azure.auditlogs.Id':r['Id'],'ApplicationObjectId':r['ApplicationObjectId']})
    elif rule=='AD-001':
        attrs=['Computer','RequestId','Requester','SerialNumber']
        for rs in partition(rows,attrs,checkid=True):
            r=rs[0];first=min(q['_ms'] for q in rs);last=max(q['_ms'] for q in rs)
            full=all(norm(r[k]) for k in attrs+['EventRecordId'])
            rec=[x for x in tbl['SecurityEvent'] if x['EventID']==4886 and all(norm(x[k])==norm(r[k]) for k in attrs[:-1])]
            state=('insufficient_keys' if not full else 'unseen' if not rec else 'ambiguous' if len(rec)>1 else
                   'unique_receipt' if first-300000<=rec[0]['_ms']<=first else 'outside_window')
            result.append(dict(KeyState='complete' if full else 'incomplete',AuditRows=len(rs),
                 ContextState='check_4886' if full else 'insufficient_keys',ReceiptState=state,ReceiptReviewFrom=at(first-300000),
                 LastEvent=at(last),TimeGenerated=at(last)))
    elif rule=='AD-002':
        for r in rows:
            ctx=all(norm(r[k]) for k in ['Computer','SubjectUserSid','TargetSid'])
            outcome={'0x8020000000000000':'success','0x8010000000000000':'failure'}.get(r['Keywords'],'unknown')
            result.append(dict(AuditResult=outcome,ContextState='check_4738' if ctx else 'insufficient_keys',_id=r['_id'],_index=r['_index']))
    elif rule=='AD-003':
        attrs=['Computer','SubjectDomainName','SubjectUserName','SubjectUserSid']
        for rs in partition(rows,attrs,checkid=True):
            r=rs[0];full=all(norm(r[k]) for k in attrs+['EventRecordId'])
            known=[x for x in rs if full and norm(x['SubjectLogonId']) not in ('','0','0x0','-')]
            refs=[];last=max(x['_ms'] for x in rs)
            for x in known:
                logons=[z for z in tbl['SecurityEvent'] if z['EventID']==4624 and z['LogonType']=='3'
                    and norm(x['Computer'])==norm(z['Computer']) and norm(x['SubjectUserSid'])==norm(z['TargetUserSid'])
                    and norm(x['SubjectLogonId'])==norm(z['TargetLogonId'])]
                if len(logons)==1 and x['_ms']-300000<=logons[0]['_ms']<=x['_ms'] and norm(logons[0]['IpAddress']) not in ('','-'):
                    refs.append(x['EventRecordId']+'/'+logons[0]['IpAddress'])
            name=norm(r['SubjectUserName'])
            result.append(dict(KeyState='complete' if full else 'incomplete',FailureRows=len(rs),
                NamePattern='dollar_suffix' if name.endswith('$') else 'other' if name else 'unknown',KnownSessionRows=len(known),
                MatchedSourceRows=len(refs),ReviewSources=sorted(set(refs)),LastEvent=at(last),TimeGenerated=at(last)))
    elif rule=='COR-001':
        for ins,runs in bundles:
            earliest=min(r['_ms'] for r in ins);last=max(r['_ms'] for r in runs)
            later=[r for r in runs if r['_ms']>earliest]
            refs=[x['guest'] for x in later if x['guest']]
            result.append(dict(TenantKey=ins[0]['TenantKey'],PrincipalKey=ins[0]['PrincipalKey'],SignInRows=len(ins),RunRows=len(runs),
                RunsAfterSignIn=len(later),FirstRunAfterSignIn=at(min(x['_ms'] for x in later)),LinkableRows=len(refs),
                OperationRefs=sorted(set(refs)),LastRun=at(last),TimeGenerated=at(last)))
    elif rule=='COR-002':
        for waf,iis in bundles:
            w=min(x['_ms'] for x in waf);i=max(x['_ms'] for x in iis)
            result.append(dict(TraceKey=waf[0]['TraceKey'],WafRows=len(waf),WafSeconds=len(set(x['_ms']//1000 for x in waf)),
                IISRows=len(iis),FirstWaf=at(w),LastIIS=at(i),TimeGenerated=at(max(w,i))))
    else:raise ValueError(rule)
    return result,[len(h) for h in hits]

notes={
 'WEB-001':'Normalize IIS field names and status type. Match each backup response.',
 'WEB-002':'Precompute full UTC minute, reject missing host and preserve samples outside YAML.',
 'WEB-003':'Selection only. Reporting groups by site, host and path. Incomplete keys stay separate.',
 'AD-001':'Selection only. External grouping by authority and request identity. Receipt lookup is external.',
 'AD-002':'Map event IDs and keywords. Context completeness and result label are derived.',
 'AD-003':'Selection only. Group failures and resolve network logons downstream. Require scalar AccessMask for ES semantics.',
 'CLD-001':'Derive guest and caller context from claims and operation IDs.',
 'CLD-002':'Normalize nonempty VM and subscription IDs, precompute UTC minute and preserve reference sets.',
 'CLD-003':'Preserve original operation and project the storage action category.',
 'CLD-004':'Elastic flattened fixture lacks role template. The strict selectors match one notice only, versus three ES candidates. Structured enrichment restores a provisional grant. Use the same stage for comparison.',
 'CLD-005':'Trim the operation and derive NormalizedOperationName. Resolve a unique application ID when available.',
 'COR-001':'Derive tenant, principal, fixed five-minute UTC buckets and strict order. Link only later runs.',
 'COR-002':'Normalize trace keys and two-minute UTC buckets. Count distinct WAF seconds separately from raw rows.'}
def load_rules():
    pinned=json.loads((POLICY/'sigma-results.json').read_text())['files']
    rules={}
    for p in sorted(ROOT.glob('0[1238]-*/detections/AOF-*/tuned/sigma.yml')):
        rid=p.parents[1].name
        ensure(pinned[rid]['sha256']==digest(p),'unrecognized Sigma hash '+rid)
        rules[rid.removeprefix('AOF-')]=list(yaml.safe_load_all(p.read_text()))
    ensure(set(rules)==set(notes),'rule set')
    return rules
def compare():
    rules=load_rules()
    report={'scope':'Offline interpretation of the current YAML subset with manual field mapping and reporting adapters. No engine execution or converter parity implied.',
            'rules':{k:{'note':notes[k]} for k in rules}}
    for kql in (True,False):
        tbl,azure=normalize(kql);engine='kql' if kql else 'esql'
        expected=native['prepare'](engine)[3]
        # Selector counts after alias and type mapping, before custom fields or grouping.
        mapped={k:[sum(select(d,r) for r in tbl[src(d)]) for d in docs if 'detection' in d] for k,docs in rules.items()}
        enrich(tbl)
        for k,docs in rules.items():
            output,hits=project(k,docs,tbl);cols,rows=expected[k]
            result=dict(mapped_selector_hits=mapped[k],enriched_selector_hits=hits,expected_rows=len(rows),
                        model_rows=len(output),checked_fields=cols.split(),status='pass')
            if k=='CLD-004' and not kql:
                ensure([(x['Id'],x['Stage']) for x in output]==[('audit2','notice')],'unexpected strict ES stage')
                ensure(set(rows)=={('audit1','needs_template_check'),('audit3','needs_template_check'),('audit2','notice')},'changed expected ES candidates')
                # Diagnostic adapter. Keep the two branch conditions but postpone role verification until a structured lookup.
                direct=next(d for d in docs if 'UserRoleTemplateId' in d['detection']['selection'])
                provisional={k:v for k,v in direct['detection']['selection'].items() if k!='UserRoleTemplateId'}
                candidates=[{'azure.auditlogs.Id':r['Id'],'Stage':'needs_template_check'} for r in tbl['AuditLogs']
                            if all(eval_atom(n,v,r) for n,v in provisional.items())]
                native['verify'](k,candidates+output,expected[k])
                # Cross-source enrichment models the lookup explicitly. Never invent template data for an Elastic row.
                source=groups(azure['AuditLogs'],lambda z:(z['AADTenantId'],z['Id'],z['CorrelationId']))
                for z in tbl['AuditLogs']:
                    matches=source[(z['AADTenantId'],z['Id'],z['CorrelationId'])]
                    ensure(len(matches)==1,'ambiguous or missing source')
                    z['TargetResources']=matches[0]['TargetResources']
                enrich(tbl)
                reconciled,_=project(k,docs,tbl)
                native['verify'](k,reconciled,native['expected'](True)[k])
                retained=set(r['Id'] for r in reconciled if r['Stage']=='provisional')
                candidate_ids=set(r['azure.auditlogs.Id'] for r in candidates)
                ensure(retained<=candidate_ids,'enrichment added unknown direct event')
                result.update(status='different_stage',checked_fields=['azure.auditlogs.Id','Stage'],
                              widened_first_stage_rows=len(candidates)+len(output),
                              widened_first_stage='matches Elastic expectations only after deferring role check',
                              deferred_ids_excluded_after_lookup=sorted(candidate_ids-retained),
                              strict_after_structured_lookup=len(reconciled),structured_comparison='matches KQL expectation')
            else:
                native['verify'](k,output,expected[k])
            report['rules'][k][engine]=result
    return report,rules
if __name__=='__main__':
    report,rules=compare()
    sys.modules['sigma13']=sys.modules[__name__]
    from boundaries import exercise
    report['stress']=exercise(rules)
    report['counts']={engine:dict(Counter(row[engine]['status'] for row in report['rules'].values())) for engine in ('kql','esql')}
    print(json.dumps(report,indent=2,sort_keys=True))
