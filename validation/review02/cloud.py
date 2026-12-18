"""Review 02. Conservative offline context for a node identity and a denied vault list.
Python 3.11+. Aggregate output only. Workload attribution is deliberately absent.
"""
import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone, timedelta
from hashlib import sha256, file_digest
import gzip, json, runpy, sys
from pathlib import Path
from urllib.parse import urlsplit
from uuid import UUID

EPOCH=datetime(1970,1,1,tzinfo=timezone.utc)
def us(stamp):
    t=datetime.fromisoformat(stamp)
    if t.utcoffset()!=timedelta(0):raise ValueError("Expected UTC")
    return (t-EPOCH)//timedelta(microseconds=1)
def iso(t):
    return (EPOCH+timedelta(microseconds=t)).isoformat().replace('+00:00','Z')
START=us('2026-12-06T18:46:01Z')
END=us('2026-12-07T00:05:04Z')
NODES=('k8s01','k8s02')
ELK='ELK Logs/ELASTIC-LIVE-20261207'
AUDIT='logs-k8s.audit-mizan'
MI='AADManagedIdentitySignInLogs'
HEART='Heartbeat'
KV='AzureDiagnostics'
GRAPH='MicrosoftGraphActivityLogs'
def require(ok,why):
    if not ok: raise ValueError(why)
def guid(s):
    if not isinstance(s,str) or len(s)!=36:return ''
    try:v=UUID(s)
    except ValueError:return ''
    return str(v) if v.int and str(v)==s.lower() else ''
def tag(*values):
    return sha256(json.dumps(values,separators=(',',':')).encode()).hexdigest()
def scalar(x):
    return x if isinstance(x,str) and x and x==x.strip() else ''
def arr(x):
    if isinstance(x,str):
        try:x=json.loads(x)
        except ValueError:return []
    return x if isinstance(x,list) else []
def vm(path):
    parts=scalar(path).lower().split('/')
    if len(parts)!=9 or parts[0] or parts[1]!='subscriptions' or not guid(parts[2]) or parts[3]!='resourcegroups' or not parts[4] or parts[5:8]!=['providers','microsoft.compute','virtualmachines']:return ''
    return parts[-1]
class Export:
    def __init__(self,root):
        self.root=Path(root)
        self.az={s.split()[-1].removeprefix('*').removeprefix('./'):s.split()[0].lower() for s in (self.root/'Azure Logs/SHA256SUMS').read_text().splitlines() if s.strip()}
        self.es=json.loads((self.root/ELK/'manifest.json').read_text())['streams']
        self.digests={}
    def rows(self,table):
        if table.startswith('logs-'):
            path=self.root/ELK/'events'/(table+'.ndjson.gz')
            target=self.es[table]['sha256'].lower()
        else:
            rel=('defender-xdr/hunting/' if table=='DeviceNetworkInfo' else 'law-mizan-soc/')+table+'.jsonl.gz'
            path=self.root/'Azure Logs'/rel
            target=self.az[rel]
        with path.open('rb') as f:
            require(file_digest(f,'sha256').hexdigest()==target,'Digest mismatch '+table)
            self.digests[table]=target
            f.seek(0)
            with gzip.GzipFile(fileobj=f) as z:
                for i,b in enumerate(z,1):
                    if table==KV and b'keyvault' not in b.lower():continue
                    yield i,json.loads(b)
def workspace_key(row):
    return guid(row.get('TenantId'))
def signin_key(r):
    # TenantId is the log workspace. AADTenantId is a different scope.
    return (workspace_key(r),guid(r.get('AADTenantId')),guid(r.get('AppId')),
            guid(r.get('ServicePrincipalId')),guid(r.get('ResourceIdentity')),
            scalar(r.get('UniqueTokenIdentifier')))
def denied_key(r):
    issuer=scalar(r.get('identity_claim_iss_s'))
    tenant=guid(issuer.removeprefix('https://sts.windows.net/').removesuffix('/'))
    if not tenant or issuer.lower()!='https://sts.windows.net/'+tenant+'/':return ()
    return (workspace_key(r),tenant,guid(r.get('identity_claim_appid_g')),
        guid(r.get('identity_claim_oid_g')),guid(r.get('identity_claim_aud_g')),
        scalar(r.get('identity_claim_uti_s')))
def outcome(r):
    # ResultType is deliberately not the data-plane status.
    return (r.get('ResourceProvider')=='MICROSOFT.KEYVAULT' and r.get('Category')=='AuditEvent'
        and r.get('OperationName')=='SecretList' and r.get('httpStatusCode_d')==403
        and r.get('ResultSignature')=='Forbidden' and r.get('isRbacAuthorized_b') is False)
def unique(rows,ident):
    # Fold exact re-reads only. Quarantine conflicting versions of the same scoped source ID.
    groups=defaultdict(dict)
    for i,r in rows:
        key=ident(r)
        if all(key):groups[key].setdefault(tag(r), (i,r))
    return [next(iter(v.values())) for v in groups.values() if len(v)==1]
def match(signins,denials,binding):
    unique_mi=unique(signins,lambda m:(workspace_key(m),guid(m.get('AADTenantId')),guid(m.get('Id'))))
    unique_kv=unique(denials,lambda r:(workspace_key(r),scalar(r.get('_ResourceId')).lower(),guid(r.get('CorrelationId'))))
    index=defaultdict(list)
    for i,r in unique_mi:
        key=signin_key(r)
        if all(key):index[key].append((i,r))
    out=[]
    for j,d in unique_kv:
        k=denied_key(d)
        if not k or not all(k) or not outcome(d) or len(index[k])!=1:continue
        i,s=index[k][0]
        if (s.get('Category')!='ManagedIdentitySignInLogs' or s.get('ResourceDisplayName')!='Azure Key Vault'
            or s.get('ResultType')!='0'):continue
        path=scalar(d.get('identity_claim_xms_mirid_s')).lower()
        node=vm(path)
        if node not in NODES or scalar(s.get('ServicePrincipalName')).lower()!=node:continue
        try:a,b=us(s['CreatedDateTime']),us(d['TimeGenerated'])
        except (KeyError,ValueError,TypeError):continue
        if not 0 < b-a < 300_000_000:continue
        bound=binding(node,path,k[0],a,b)
        if not bound:continue
        scope=tag('AIR-DS-2026-001',k[0],k[1],bound['cluster'])
        out.append(dict(signin_us=a,denied_us=b,node=node,signin_line=i,denied_line=j,
                        link=tag(scope,path,bound['vm'],s['Id'],d['_ResourceId'].lower(),d['CorrelationId']),scope=scope))
    return sorted(out,key=lambda r:r['denied_us'])
def build(data):
    hb=[]
    for i,r in data.rows(HEART):
        t=us(r['TimeGenerated'])
        if START<=t<END:hb.append((t,i,scalar(r.get('Computer')).lower(),scalar(r.get('_ResourceId')).lower(),
            workspace_key(r),guid(r.get('VMUUID')),arr(r['ComputerPrivateIPs'])))
    audit=[]
    for i,rec in data.rows(AUDIT):
        o=rec['_source']; r=json.loads(o['message'])
        t=us(r['requestReceivedTimestamp'])
        if START<=t<END:audit.append((t,i,r,scalar(o.get('host',{}).get('id'))))
    identities=list(data.rows(MI)); vault=list(data.rows(KV))
    def binding(node,path,ws,a,b):
        # A nearby authenticated node event links the expected Kubernetes node to a private address.
        # Require one cluster source in this lab, one VM UUID and one address owner across the interval.
        events=[(t,i,r,c) for t,i,r,c in audit if abs(t-b)<120_000_000 and
                r.get('user',{}).get('username')=='system:node:'+node and r.get('stage')=='ResponseComplete'
                and r.get('responseStatus',{}).get('code') in (200,201)]
        ips={(c,x) for t,i,r,c in events for x in arr(r.get('sourceIPs')) if c and scalar(x)}
        if len(ips)!=1:return None
        cluster,ip=next(iter(ips))
        rows=[h for h in hb if h[4]==ws and a-120_000_000<h[0]<b+120_000_000
              and (h[2]==node or h[3]==path or ip in h[6])]
        owners={(h[2],h[3],h[5]) for h in rows}
        if len(owners)!=1:return None
        name,resource,uuid=next(iter(owners))
        if (name,resource)!=(node,path) or not uuid:return None
        left=max(((h[0],h[1]) for h in rows if h[0]<=a and ip in h[6]),default=None)
        right=min(((h[0],h[1]) for h in rows if h[0]>=b and ip in h[6]),default=None)
        if not (left and right):return None
        ref=min(((abs(t-b),i) for t,i,r,c in events if c==cluster and arr(r.get('sourceIPs'))==[ip]),default=None)
        if ref is None:return None
        return dict(cluster=cluster,vm=uuid,before=left[1],after=right[1],audit=ref[1])
    hits=[r for r in match(identities,vault,binding) if START<=r['signin_us'] and r['denied_us']<END]
    return hits,binding,hb,audit,identities,vault
def candidates(dataset):
    """Return a verified event pair per request. No raw identity or cloud IDs leave the adapter."""
    return build(Export(dataset))[0]

def client_evidence(data,hb,audit):
    inventory=[]
    for i,r in data.rows('DeviceNetworkInfo'):
        t=us(r['Timestamp'])
        if START<=t<END:
            inventory.append((t,i,scalar(r.get('DeviceId')), (r.get('DeviceName') or '').split('.')[0].lower(), [x.get('IPAddress') for x in arr(r.get('IPAddresses'))]))
    hits=[]; anchors=[]
    for t,i,r,c in audit:
        ip=arr(r.get('sourceIPs'))
        if len(ip)!=1:continue
        samples=[h for h in hb if abs(h[0]-t)<120_000_000 and ip[0] in h[6]]
        if not samples or {x[2] for x in samples}!={'lnx01'}:continue
        if len({(x[3],x[4],x[5]) for x in samples if all(x[3:6])})!=1:continue
        left=max([(x[0],x[1]) for x in samples if x[0]<=t],default=None)
        right=min([(x[0],x[1]) for x in samples if x[0]>=t],default=None)
        if not left or not right:continue
        anchors.append((t,i,left[1],right[1]))
        hits.append((t,i,r,ip[0]))
    require(len({x[-1] for x in hits})==1,'Client address not stable')
    same=[r for r in inventory if hits[0][-1] in r[-1]]
    require(len({r[2] for r in same})==1 and all(r[2] and r[3]=='lnx01' for r in same),'Defender inventory ambiguity')
    by_user=Counter(r.get('user',{}).get('username') or 'no_username' for t,i,r,x in hits)
    user=[(t,i,r) for t,i,r,x in hits if r.get('user',{}).get('username')=='k.haddad']
    intervals=sorted(anchors)
    return dict(audit_rows=len(audit),bracketed_rows=len(hits),distinct_audit_ids=len({r['auditID'] for _,_,r,_ in hits}),
        heartbeat_rows=sum(h[2]=='lnx01' and hits[0][-1] in h[6] for h in hb),
        defender_network_info_lines=sorted(x[1] for x in same),
        distinct_defender_names_for_address=len({x[3] for x in same}),
        distinct_heartbeat_names_for_address=len({h[2] for h in hb if hits[0][-1] in h[6]}),
        example_brackets=[dict(request_utc=iso(t),audit_line=i,before_heartbeat_line=l,after_heartbeat_line=r)
                          for t,i,l,r in [intervals[0],intervals[-1]]],
        by_audit_name=dict(sorted(by_user.items())),user_uid_available=sum(bool(r['user'].get('uid')) for _,_,r in user),
        user_first_last_audit_lines=[min(user)[1],max(user)[1]],
        user_first_last_utc=[iso(min(user)[0]),iso(max(user)[0])])
def accounts(data):
    names=Counter();audit=[]; ids=set()
    for i,r in data.rows('AuditLogs'):
        for target in arr(r.get('TargetResources')):
            if target.get('type')!='User':continue
            local=scalar(target.get('userPrincipalName')).lower().partition('@')[0]
            if local=='k.haddad':
                audit.append(dict(line=i,utc=r['TimeGenerated'],change=r['ActivityDisplayName']))
                if guid(target.get('id')):ids.add(guid(target['id']))
    for t in ('SigninLogs','AADNonInteractiveUserSignInLogs'):
        names[t]=0
        for i,r in data.rows(t):
            if (guid(r.get('UserId')) in ids or any(scalar(r.get(k)).lower().partition('@')[0]=='k.haddad'
                 for k in ('UserPrincipalName','AlternateSignInName'))):names[t]+=1
    return dict(user_target_rows=audit,distinct_entra_user_ids=len(ids),user_signin_rows_entire_export=dict(names))
def cloud_context(data,repo,signins,hb):
    q=runpy.run_path(str(repo/'validation/tuning/ch08/tests.py'))
    activity=runpy.run_path(str(repo/'validation/tuning/ch02-azure/tests.py'))
    out={}
    verified=tuple(NODES)+('lnx01',)
    paths={h[3] for h in hb if h[2] in verified and vm(h[3])==h[2]}
    require(len(paths)==len(verified),'Expected stable VM paths')
    for src,table,principal in [('Azure','AzureActivity','AADServicePrincipalSignInLogs'),
            ('Elastic','logs-azure.activitylogs-mizan','logs-azure.signinlogs-mizan')]:
        parsed=[]
        for i,r in data.rows(table):
            row=activity['parse'](r,src=='Elastic')
            if src=='Elastic' and row[1]==activity['RC']:
                # Start / Accept are in azure.activitylogs.result_type, not event.outcome.
                raw_status=r['_source']['azure']['activitylogs']['result_type'].lower()
                if raw_status in ('start','accept'):row=(*row[:2],raw_status,*row[3:])
            parsed.append((i,row))
        run=[r for i,r in parsed if activity['START']<=r[0]<activity['END']]
        prior=[r for i,r in parsed if r[0]<activity['START']]
        command=[r for r in run if r[1]==activity['RC']]
        nodes=Counter(r[2] for r in prior if r[1]==activity['RC'] and vm(r[4]) in NODES)
        matches,_=activity['evaluate'](run)
        # The earlier rule's sign-in source is service principal logs, not the managed-identity table.
        list(data.rows(principal))
        sides=[q['base'].subset(q['base'].read(data.root,n,src,i,'001'),'run')
               for i,n in enumerate(q['base'].SOURCES['001'][src])]
        g=q['tuned'](sides[0],sides[1],'001')
        covered_sp={r[1] for r in sides[0]}
        node_mi={(r['AADTenantId'].lower(),r['ServicePrincipalId'].lower()) for i,r in signins
                 if r['ServicePrincipalName'] in NODES and START<=us(r['CreatedDateTime'])<END}
        out[src]=dict(CLD001_002_003=matches['counts'],COR001_groups=len(g),
           COR001_later_runs=sum(v['RunsAfterSignIn'] for v in g.values()),
           SP_rows=len(sides[0]),node_managed_identities_also_in_sp=len(node_mi&covered_sp),
           run_command_starts=sum(r[2]=='start' for r in command),all_commands_have_resource=all(r[4] for r in command),
           run_command_target_rows={name:sum(vm(r[4])==name and r[4] in paths for r in command) for name in verified},
           any_location_target_rows={name:sum(vm(r[4])==name for r in command) for name in verified},
           prior_node_successes=nodes['success'], prior_node_failures=nodes['failure'],
           container_service_operations=sum(r[1].startswith('microsoft.containerservice/') for r in run))
    return out
def graph_context(data,identities):
    rows=[]
    for j,g in data.rows(GRAPH):
        t=us(g['TimeGenerated'])
        if not START<=t<END:continue
        target=(workspace_key(g),guid(g.get('AadTenantId')),guid(g.get('AppId')),guid(g.get('ServicePrincipalId')),scalar(g.get('SignInActivityId')))
        if not all(target):continue
        links=[(i,r) for i,r in identities if r.get('ResourceDisplayName')=='Microsoft Graph'
            and r.get('ServicePrincipalName')=='k8s02' and r.get('ResultType')=='0'
            and signin_key(r)[:4]+signin_key(r)[5:]==target and START<=us(r['CreatedDateTime'])<t]
        if len(links)!=1:continue
        path=urlsplit(g['RequestUri']).path.split('/')
        purpose=path[2] if len(path)>2 and path[2] in ('users','organization') else 'other'
        rows.append(dict(graph_line=j,signin_line=links[0][0],method=g['RequestMethod'],endpoint=purpose,
                         status=g['ResponseStatusCode'],utc=g['TimeGenerated']))
    return rows
def report(root,repo):
    data=Export(root)
    hits,binding,hb,audit,identities,vault=build(data)
    require(len(hits)==1,'Recheck candidate count')
    result=hits[0]; a=result['signin_us']; b=result['denied_us']
    mi=dict(identities)[result['signin_line']]
    kv=dict(vault)[result['denied_line']]
    trust=binding(result['node'],kv['identity_claim_xms_mirid_s'].lower(),workspace_key(kv),a,b)
    events=[(i,r) for i,r in vault if START<=us(r['TimeGenerated'])<END and r['OperationName']=='SecretList']
    accessed=Counter((r['ServicePrincipalName'],r['ResourceDisplayName']) for i,r in identities
        if START<=us(r['CreatedDateTime'])<END and r['ServicePrincipalName'] in NODES and r['ResultType']=='0')
    context=cloud_context(data,Path(repo).resolve(),identities,hb)
    output=dict(coverage='Observed source rows. Do not equate the VM identity with a specific pod, service account or operator.',
        start_utc_inclusive=iso(START),end_utc_exclusive=iso(END),
        historical_rules=context,client_inventory=client_evidence(data,hb,audit),user_cross_check=accounts(data),
        node_mi_signins_by_created_utc={node:{k:v for (n,k),v in accessed.items() if node==n} for node in NODES},
        graph=graph_context(data,identities),
        vault_secret_list_http=dict(Counter(r['httpStatusCode_d'] for _,r in events)),
        vault_denied_with_result_type_success=sum(r['httpStatusCode_d']==403 and r.get('ResultType')=='Success' for _,r in events),
        COR009=dict(matches=len(hits),node=result['node'],signin_line=result['signin_line'],denied_line=result['denied_line'],
        signin_created=mi['CreatedDateTime'],signin_generated=mi['TimeGenerated'],vault_generated=kv['TimeGenerated'],
        delta_us=b-a,http=kv['httpStatusCode_d'],signature=kv['ResultSignature'],rbac=kv['isRbacAuthorized_b'],
        result_type=kv['ResultType'],heartbeat_lines=[trust['before'],trust['after']],node_audit_line=trust['audit']),
        verified_sources=dict(sorted(data.digests.items())))
    for view in context.values():
        require(view['run_command_starts']==649 and view['all_commands_have_resource'],'Run Command coverage')
        require(not any(view['any_location_target_rows'].values()),'Revisit node and client targets')
        require(view['CLD001_002_003']==[344,9,28] and view['COR001_groups']==22 and view['COR001_later_runs']==134,'Review historical counts')
    require(output['client_inventory']['bracketed_rows']==output['client_inventory']['distinct_audit_ids']==164,'Client linkage')
    return output
if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--repo',required=True,type=Path)
    p.add_argument('--dataset',required=True,type=Path)
    opts=p.parse_args()
    print(json.dumps(report(opts.dataset,opts.repo),indent=2))

