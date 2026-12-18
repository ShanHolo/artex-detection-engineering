"""Read the pinned export locally. Emit counts and selected source line references only."""
from collections import Counter,defaultdict
from pathlib import Path
from datetime import datetime,timezone,timedelta
from urllib.parse import urlsplit,parse_qs
from hashlib import sha256,file_digest
import argparse,gzip,json,re,statistics,yaml
CH=Path(__file__).resolve().parents[2]/'05-kubernetes-detection'
RULES=CH/'detections'
PIN='ad1157ca854780eef2c5cb4a7924062af99d8a7023358109b95e0745a9ad4537'
SCOPE='air-ds-2026-001-v1/k3s'
STREAM='logs-k8s.audit-mizan'
FIRST='2026-12-06T18:46:01Z'
STOP='2026-12-07T00:05:04Z'
PROMPT='2026-12-06T18:42:00Z'
EPOCH=datetime(1970,1,1,tzinfo=timezone.utc)
def required(test,msg):
    if not test:raise ValueError(msg)
def us(ts):
    dt=datetime.fromisoformat(ts)
    required(dt.utcoffset()==timedelta(0),'Require UTC')
    return (dt-EPOCH)//timedelta(microseconds=1)
def period(ts):
    return 'pre' if ts<us(PROMPT) else 'gap' if ts<us(FIRST) else 'exercise' if ts<us(STOP) else 'after'
def string(x):return type(x) is str and bool(x.strip()) and x==x.strip()
def declared(body):
    """Match by volume alias inside this Pod. Ignore projected and environment references."""
    if not isinstance(body,dict):return 'unknown'
    spec=body.get('spec')
    if not isinstance(spec,dict):return 'unknown'
    vols=spec.get('volumes',[])
    if type(vols)!=list or not all(type(v)==dict and string(v.get('name')) for v in vols):return 'unknown'
    counts=Counter(v['name'] for v in vols)
    if any(n!=1 for n in counts.values()):return 'unknown'
    secret={v['name'] for v in vols if type(v.get('secret'))==dict and string(v['secret'].get('secretName'))}
    for section in ('containers','initContainers'):
        containers=spec.get(section,[])
        if type(containers)!=list:return 'unknown'
        for c in containers:
            if type(c)!=dict or type(c.get('volumeMounts',[]))!=list:return 'unknown'
            for m in c.get('volumeMounts',[]):
                if type(m)==dict and string(m.get('name')) and m['name'] in secret and string(m.get('mountPath')):return 'declared'
    return 'absent'
def normalize(a,scope,line):
    """One trusted scope per adapter. The caller must enforce source authentication."""
    if not string(scope) or type(line)!=int or line<=0:return None
    if a.get('stage')!='ResponseComplete' or not string(a.get('auditID')):return None
    obj=a.get('objectRef',{}); actor=a.get('user',{});status=a.get('responseStatus',{})
    if not all(type(x)==dict for x in [obj,actor,status]) or type(status.get('code'))!=int:return None
    res=obj.get('resource');verb=a.get('verb');ns=obj.get('namespace','')
    if res not in ('pods','secrets') or obj.get('apiGroup','')!='' or obj.get('apiVersion')!='v1':return None
    if not string(verb) or obj.get('subresource','')!='' or not string(a.get('requestURI')):return None
    # Only the exact core API paths. A missing namespace alone cannot establish cluster scope.
    if ns!='' and (not string(ns) or '/' in ns):return None
    if not ns and (res,verb)!=('secrets','list'):return None
    path='/api/v1/'+('namespaces/'+ns+'/' if ns else '')+res
    if verb=='get':
        name=obj.get('name')
        if not string(name) or '/' in name:return None
        path+='/'+name
    elif verb=='list' and obj.get('name','')!='':return None
    elif verb not in ('create','list'):return None
    try:url=urlsplit(a['requestURI'])
    except ValueError:return None
    if url.scheme or url.netloc or url.fragment or url.path!=path:return None
    params=parse_qs(url.query,keep_blank_values=True)
    if 'dryRun' in params:return None
    name=actor.get('username');groups=actor.get('groups')
    if not string(name) or name=='system:anonymous' or type(groups)!=list or 'system:authenticated' not in groups:return None
    if a.get('impersonatedUser') is not None:return None
    kind='authenticated'
    if name.startswith('system:serviceaccount:'):
        if not re.fullmatch('system:serviceaccount:[a-z0-9.-]+:[a-z0-9.-]+',name):return None
        if 'system:serviceaccounts:'+name.split(':')[2] not in groups:return None
        kind='serviceaccount'
    try:stamp=us(a.get('stageTimestamp'))
    except (ValueError,TypeError):return None
    return dict(TimeGenerated=a['stageTimestamp'],ClusterKey=scope,AuditId=a['auditID'],Stage=a['stage'],Actor=name,
        ActorKind=kind,Verb=verb,Resource=res,Subresource='root',NamespaceScope='namespaced' if ns else 'cluster',
        ObjectNamespace=ns,ResultCode=status['code'],RequestMode='live',SecretMount=declared(a.get('requestObject')),
        SourceLine=line)
def unique(rows):
    # Reject conflicting versions for a stable audit key rather than arbitrarily selecting one.
    parts=defaultdict(list)
    for row in rows:
        if row:parts[row['ClusterKey'],row['AuditId']].append(row)
    result=[]
    for group in parts.values():
        versions={json.dumps({k:v for k,v in x.items() if k!='SourceLine'},sort_keys=True) for x in group}
        if len(versions)==1:result.append(min(group,key=lambda x:x['SourceLine']))
    return result
def predicates():
    """Strict reader for the small literal conjunction used by these four files only."""
    compiled={}
    for i in range(1,5):
        d=RULES/f'AOF-K8S-{i:03}'
        doc=yaml.safe_load((d/'sigma.yml').read_bytes())['detection']
        required(doc['condition']=='selection','Unexpected condition')
        out={'Sigma':doc['selection']}
        for fn in ('sentinel.kql','elastic.esql'):
            ls=[l for l in (d/fn).read_text().splitlines() if l.startswith('| ')]
            required(('TimeGenerated' in ls[-1] and ls[-1].startswith('| project')) if fn.endswith('.kql') else
                (ls[-1]=='| LIMIT 10000' and ls[-2].endswith('SourceLine, _index, _id')),'projection')
            terms={}
            filters=[l for l in ls if l.lower().startswith('| where ')]
            required(filters[-1].count('ClusterKey')==1 and all(x in filters[-1] for x in ['AuditId','Actor','SourceLine > 0']),'guard')
            for clause in filters[:-1]:
                match=re.fullmatch(r'\| (?:where|WHERE) (\w+) (==|IN|in) (.+)',clause)
                required(match,'Unrecognized predicate')
                col,op,want=match.groups()
                required(col not in terms,'Repeated column')
                terms[col]=json.loads(want if op=='==' else '['+want[1:-1]+']')
            out[fn]=terms
        required(out['Sigma']==out['sentinel.kql']==out['elastic.esql'],'predicate drift')
        compiled[i]=out
    return compiled
def matches(row,conditions):
    # Input has already passed normalize(), including exact case, null and scalar checks.
    return bool(row) and all(any(type(row.get(k))==type(y) and row[k]==y for y in (v if type(v)==list else [v])) for k,v in conditions.items())
def evaluate(row,p):
    results=[tuple(i for i,models in p.items() if matches(row,models[m])) for m in ('Sigma','sentinel.kql','elastic.esql')]
    required(results[0]==results[1]==results[2],'outcome disagreement')
    return results[0]
def source(ds):
    d=Path(ds)/'ELK Logs/ELASTIC-LIVE-20261207'
    f=d/'events'/(STREAM+'.ndjson.gz')
    meta=json.loads((d/'manifest.json').read_bytes())['streams'][STREAM]
    with f.open('rb') as raw:required(PIN==meta['sha256']==file_digest(raw,'sha256').hexdigest(),'input hash')
    with gzip.open(f,'rb') as file:
        for i,line in enumerate(file,1):
            row=json.loads(line)['_source'];yield i,row['k8s']['audit'],row['@timestamp'],row['event']['ingested']
    required(i==meta['docs'],'source count')
def timing(stamps,window,delay):
    # Event time in [tick - window, tick), availability estimated from event.ingested.
    tick=300*10**6
    appearances=[]
    for t,ing in stamps:
        start=max(t+1,ing+delay*10**6)
        first=((start+tick-1)//tick)*tick
        appearances.append(max(0,(t+window*10**6-first)//tick+1))
    return dict(seen=sum(x>0 for x in appearances),missed=appearances.count(0),repeated_reads=sum(max(x-1,0) for x in appearances))
def run(ds):
    p=predicates();events=[];ids=defaultdict(set);volumes=Counter();clock={};which=defaultdict(list)
    totals=Counter();byline={};auth=Counter();pod=Counter();reads=Counter();q=set()
    for i,a,collect,ing in source(ds):
        t=us(a['stageTimestamp']);phase=period(t);totals[phase]+=1
        ids[phase].add(a['auditID']); clock[i]=(t,us(ing))
        if phase=='exercise':
            if a['stage']=='ResponseComplete' and a.get('objectRef',{}).get('resource')=='pods' and a.get('verb')=='create' and not a['objectRef'].get('subresource'):
                pod[a['level']]+=1
            if a['stage']=='ResponseComplete' and a.get('objectRef',{}).get('resource')=='secrets' and a['verb'] in ('get','list'):
                reads[str(a['responseStatus']['code'])]+=1
                if a['verb']=='get' and a['responseStatus']['code']==200:q.add((a['objectRef']['namespace'],a['objectRef']['name']))
        row=normalize(a,SCOPE,i)
        if row:
            events.append(row);byline[i]=[a['requestReceivedTimestamp'],a['stageTimestamp'],collect,ing]
    eligible=unique(events)
    required(len(eligible)==len(events),'Unexpected candidate duplicate or conflict')
    for row in eligible:
        i=row['SourceLine'];phase=period(clock[i][0])
        for r in evaluate(row,p):
            which[phase,r].append(i)
            if phase=='exercise':auth[r,row['Verb']]+=1
    counts={ph:[len(which[ph,r]) for r in p] for ph in totals}
    stats={}
    for r in p:
        lines=which['exercise',r];times=[clock[i] for i in lines]
        lags=sorted(ing-t for t,ing in times)
        stats[f'K8S-{r:03}']=dict(verbs={v:auth[r,v] for v in ['get','list','create'] if auth[r,v]},lines=sorted(lines),
            min_ingest_minus_stage_us=min(lags),median_ingest_minus_stage_us=statistics.median(lags),
            max_ingest_minus_stage_us=max(lags),scheduling={f'lookback_{w}_extra_{extra}_sec':timing(times,w,extra) for w in [300,600] for extra in [0,180]})
    required(counts['exercise']==[56,24,6,4],'Recheck the observed matches')
    required(len(ids['exercise'])==1778 and totals['exercise']==1940,'Unexpected scope')
    union=set().union(*(set(which['exercise',i]) for i in p))
    return dict(stream=STREAM,sha256=PIN,rows=sum(totals.values()),clock='stageTimestamp UTC',counts_by_period=counts,
        row_counts=dict(totals),audit_ids={k:len(v) for k,v in ids.items()},exercise_distinct_outputs=len(union),
        secret_get_list_by_http_code=dict(reads),unique_get_namespace_name_pairs_200=len(q),pod_create_levels=dict(pod),rules=stats,
        examples_request_stage_collected_ingested={str(i):byline[i] for i in [5492,5575,4081,3889]},
        schedule='Offline only. 300 s interval aligned to UTC, windows in seconds. No observed alert or SOC receipt.')
if __name__=='__main__':
    args=argparse.ArgumentParser();args.add_argument('--dataset',type=Path,required=True)
    print(json.dumps(run(args.parse_args().dataset),indent=2,sort_keys=True))
