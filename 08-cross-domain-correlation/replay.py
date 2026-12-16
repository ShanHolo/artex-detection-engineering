"""Offline cross-source correlation. No network, command text, or credentials.
Run: python replay.py /path/to/AIR-DS-2026-001
Add --examples /private/path.json only to export the selected lab evidence.
"""
from pathlib import Path
import argparse, datetime as dt, json, gzip, hashlib, re
from collections import defaultdict, Counter

ROOT=Path("Azure Logs/law-mizan-soc")
EVENTS=Path("ELK Logs/ELASTIC-LIVE-20261207")
OP="microsoft.compute/virtualmachines/runcommand/action"
CLAIM='http://schemas.microsoft.com/identity/claims/'
ECLAIM='http://schemas_microsoft_com/identity/claims/'
SOURCES={
 '001':{'Azure':['AADServicePrincipalSignInLogs','AzureActivity'],
        'Elastic':['azure.signinlogs','azure.activitylogs']},
 '002':{'Azure':['AGWFirewallLogs','MizanIIS_CL'],
        'Elastic':['azure.application_gateway','iis.access']}}
def ms(iso):
    date=dt.datetime.fromisoformat(iso.replace('Z','+00:00'))
    return int(date.timestamp())*1000+date.microsecond//1000
START=ms('2026-12-06T18:46:01Z')
END=ms('2026-12-07T00:05:04Z')
def fmt(ts):
    return dt.datetime.fromtimestamp(ts/1000,dt.timezone.utc).isoformat(timespec='milliseconds').replace('+00:00','Z')
def norm(v): return str(v or '').lower()
def trace(v):return norm(v).replace('-','')
def check_sha(path,want):
    h=hashlib.sha256()
    with path.open('rb') as f:
        for buf in iter(lambda:f.read(1024*1024),b''): h.update(buf)
    if h.hexdigest()!=want.lower(): raise ValueError(f'Checksum failed for {path.name}')
def names(p,src,provider):
    if provider=='Azure':return p/ROOT/(src+'.jsonl.gz')
    return p/EVENTS/'events'/('logs-'+src+'-mizan.ndjson.gz')
def read(p,source,provider,idx,rule):
    filename=names(p,source,provider)
    az=provider=='Azure'
    with gzip.open(filename,'rb') as f:
        for i,line in enumerate(f,1):
            o=json.loads(line)
            r=o.get('_source',o)
            ev=r.get('event',{})
            ts=r.get('TimeGenerated') if az else r['@timestamp']
            if rule=='001':
                if idx==0:
                    if az:
                        if str(r.get('ResultType'))!='0':continue
                        key=r.get('AADTenantId'),r.get('ServicePrincipalId')
                        label=r.get('ServicePrincipalName')
                    else:
                        b=r['azure']['signinlogs']
                        if ev.get('dataset')!='azure.signinlogs' or norm(b.get('category'))!='serviceprincipalsigninlogs' or norm(ev.get('outcome'))!='success':continue
                        key=r['azure'].get('tenant_id'),b['properties'].get('service_principal_id')
                        label=b['properties'].get('service_principal_name')
                else:
                    if az:
                        if norm(r.get('OperationNameValue'))!=OP or norm(r.get('ActivityStatusValue')) not in ('success','succeeded'):continue
                        c=r.get('Claims_d') or {}
                        if isinstance(c,str): c=json.loads(c)
                        key=c.get(CLAIM+'tenantid'),c.get(CLAIM+'objectidentifier')
                        label=r.get('_ResourceId','').split('/')[-1]
                    else:
                        if ev.get('dataset')!='azure.activitylogs' or norm(ev.get('action'))!=OP or norm(ev.get('outcome')) not in ('success','succeeded'):continue
                        c=r['azure']['activitylogs']['identity']['claims']
                        key=r['azure'].get('tenant_id'),c.get(ECLAIM+'objectidentifier')
                        if key[0]!=c.get(ECLAIM+'tenantid'):raise ValueError('Tenant divergence')
                        label=r['azure']['resource'].get('name')
                key=tuple(map(norm,key))
                if not all(key):continue
            else:
                if idx==0:
                    if az:
                        if norm(r.get('Action'))!='detected':continue
                        t=r.get('TransactionId')
                    else:
                        if ev.get('dataset')!='azure.application_gateway' or norm(ev.get('action'))!='detected':continue
                        t=r.get('mizan',{}).get('trace_id')
                    label='Detected'
                else:
                    if az:
                        method,status,path,t=r.get('Method'),r.get('Status'),r.get('UriStem'),r.get('TraceId')
                    else:
                        if ev.get('dataset')!='iis.access':continue
                        http=r.get('http',{})
                        method,status,path,t=http.get('request',{}).get('method'),http.get('response',{}).get('status_code'),r.get('url',{}).get('path'),r.get('mizan',{}).get('trace_id')
                    if norm(method)!='get' or str(status)!='200' or '/backups/' not in norm(path) or not norm(path).endswith('.sql'):continue
                    label=path
                if not re.fullmatch('[a-f0-9]{32}',trace(t)): continue
                key=(trace(t),)
            stamp=ms(ts)
            yield (stamp,key,i,ms(ev['ingested']) if not az else None,label)
def correlate(left,right,rule):
    """Select both sides in one period before grouping. Emit at most one result per key and UTC bucket."""
    width=300000 if rule=='001' else 120000
    windows=defaultdict(lambda:[[],[]])
    for side,rows in enumerate([left,right]):
        for row in rows:
            windows[(row[0]//width*width,*row[1])][side].append(row)
    result={}
    for bucket,(a,b) in windows.items():
        if not a or not b: continue
        lead=min(a);tail=max(b)
        if rule=='001' and lead[0]>=tail[0]:continue
        result[bucket]=(lead,tail,len(a),len(b))
    return result
def available(left,right,groups,rule):
    # First instant with at least one valid pair. Late rows can still change extrema.
    width=300000 if rule=='001' else 120000
    windows=defaultdict(lambda:[[],[]])
    for side,rows in enumerate([left,right]):
        for row in rows:
            key=(row[0]//width*width,*row[1])
            if key in groups: windows[key][side].append(row)
    result={}
    for key,(a,b) in windows.items():
        result[key]=min(max(x[3],y[3]) for x in a for y in b if rule=='002' or x[0]<y[0])
    return result
def subset(rows,period):
    return [v for v in rows if ('before' if v[0]<START else 'run' if v[0]<END else 'after')==period]
def summary(res):
    return [(g,a[0],b[0],m,n)for g,(a,b,m,n) in sorted(res.items())]
def replay(p,examples):
    az={s.split()[-1].lstrip('*'):s.split()[0].lower() for s in (p/ROOT.parent/'SHA256SUMS').read_text().splitlines() if s.strip()}
    el=json.loads((p/EVENTS/'manifest.json').read_text())['streams']
    out={'start_utc_inclusive':fmt(START),'end_utc_exclusive':fmt(END),'sha256_verified':0}
    samples={}
    for rid,spec in SOURCES.items():
        result=out[rid]={}
        run={}
        waf={}
        for provider,sources in spec.items():
            vals=[]
            for idx,src in enumerate(sources):
                f=names(p,src,provider)
                check_sha(f,az['law-mizan-soc/'+f.name] if provider=='Azure' else el['logs-'+src+'-mizan']['sha256'])
                out['sha256_verified']+=1
                vals.append(list(read(p,src,provider,idx,rid)))
            result[provider]={}
            for period in ('before','run','after'):
                x,y=[subset(rows,period) for rows in vals]
                groups=correlate(x,y,rid)
                metrics={'left':len(x),'right':len(y),'groups':len(groups)}
                result[provider][period]=metrics
                if period!='run':continue
                run[provider]=groups
                if rid=='002':
                    waf[provider]=Counter((row[1],row[0]//1000) for row in x)
                    metrics['distinct_waf_trace_keys']=len({row[1] for row in x})
                    metrics['repeated_waf_rows_by_trace_and_second']=len(x)-len(waf[provider])
                metrics['distinct_keys']=len({k[1:]for k in groups})
                metrics['utc_buckets']=[fmt(w[0]) for w in sorted(groups)]
                if provider=='Elastic':
                    avail=available(x,y,groups,rid)
                    width=300000 if rid=='001' else 120000
                    metrics['first_available_utc_by_bucket']=[fmt(avail[w]) for w in sorted(groups)]
                    metrics['first_available_at_or_after_bucket_end']=sum(v>=k[0]+width for k,v in avail.items())
                    metrics['first_available_at_or_after_run_end']=sum(v>=END for v in avail.values())
                    metrics['first_available_5m_or_more_after_bucket_end']=sum(v>=k[0]+width+300000 for k,v in avail.items())
                    times=[(a[0],b[0],a[3],b[3]) for a,b,_,_ in groups.values()]
                    metrics['extrema_with_reversed_ingestion']=sum((q-p)*(v-u)<0 for p,q,u,v in times)
                    metrics['extrema_ingested_after_bucket_end']=sum(max(a[3],b[3])>=bucket[0]+(300000 if rid=='001' else 120000) for bucket,(a,b,_,_) in groups.items())
                    metrics['extrema_ingested_after_run_end']=sum(max(u,v)>=END for p,q,u,v in times)
        if rid=='002':
            result['same_waf_trace_and_second_set']=set(waf['Azure'])==set(waf['Elastic'])
            result['extra_elastic_waf_rows_by_utc_second']=dict(sorted(Counter(fmt(t*1000) for _,t in (waf['Elastic']-waf['Azure']).elements()).items()))
        result['same_group_keys']=set(run['Azure'])==set(run['Elastic'])
        result['same_keys_counts_and_extrema_ms']=summary(run['Azure'])==summary(run['Elastic'])
        keys=sorted(set(run['Azure'])&set(run['Elastic']))
        if not keys:continue
        first=keys[0]
        result['first_bucket_utc']=fmt(first[0])
        samples[rid]={'bucket':fmt(first[0]),'key':first[1:]}
        for provider in spec:
            a,b,m,n=run[provider][first]
            samples[rid][provider]=[
              {'file':names(p,src,provider).name,'line':row[2],'event':fmt(row[0]),'ingested':fmt(row[3]) if row[3] else None,'label':row[4],'matching_input_rows':count}
              for row,src,count in zip((a,b),spec[provider],(m,n))]
    if examples:examples.write_text(json.dumps(samples,indent=2)+'\n')
    return out
if __name__=='__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('dataset',type=Path)
    cli.add_argument('--examples',type=Path)
    args=cli.parse_args()
    print(json.dumps(replay(args.dataset,args.examples),indent=2))
