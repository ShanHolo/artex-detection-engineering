"""Read-only chapter 1 replay. Python 3.10+ and PyYAML. Outputs aggregates only.
The checks interpret selected rule predicates, never a native SIEM query.
"""
import argparse
import collections
import datetime as dt
import gzip
import hashlib
import json
import re
from pathlib import Path
import yaml

HERE = Path(__file__).resolve().parent
START = "2026-12-06T18:46:01"
END = "2026-12-07T00:05:03"
def utc(v):
    x = dt.datetime.fromisoformat(v.replace("Z","+00:00"))
    if not x.tzinfo:
        raise ValueError("Missing UTC offset")
    return x.astimezone(dt.timezone.utc).isoformat()[:19]

def group(t):
    return 'before' if t < START else 'after' if t > END else 'run'

def normalize_id(i):
    return (i or '').lower().replace('-','')

def spec(source):
    """Extract the values in this release's small predicate vocabulary."""
    out=[]
    for n in (1,2,3):
        path=HERE/'detections'/f'AOF-WEB-{n:03}'
        if source=='sigma':
            docs=list(yaml.safe_load_all((path/'sigma.yml').read_text()))
            base=docs[0]
            assert base['detection']['condition']=='selection'
            sel=base['detection']['selection']
            method=sel['cs-method']
            if n==2:
                c=docs[1]['correlation']
                assert c['rules']==[base['name']] and c['type']=='event_count'
                assert c['group-by']==['Computer','MinuteUTC'] and c['timespan']=='1m'
                out.append((method,c['condition']['gte']))
            else:
                out.append((method, tuple(sel['sc-status']), sel['cs-uri-stem|contains'],
                            tuple(sel['cs-uri-stem|endswith'])))
            continue
        elastic=source=='elastic'
        text=(path/('elastic.esql' if elastic else 'sentinel.kql')).read_text()
        assert text.startswith('FROM logs-iis.access-*' if elastic else 'W3CIISLog')
        method=re.search(r'(?:TO_UPPER\(http.request.method\) ==|csMethod =~) "([A-Z]+)"',text)[1]
        if n==2:
            assert ('BY host.name, MinuteUTC = DATE_TRUNC(1 minute, @timestamp)' if elastic else
                    'by Computer, MinuteUTC = bin(TimeGenerated, 1m)') in text
            assert ('host.name IS NOT NULL AND host.name != ""' if elastic else 'isnotempty(Computer)') in text
            out.append((method,int(re.search(r'Requests >= (\d+)',text)[1])))
        else:
            codes=re.search(r'(?:scStatus in|http.response.status_code IN) \(([^)]+)\)',text)[1]
            codes=tuple(int(x) for x in re.findall(r'\d+',codes))
            if elastic:
                assert 'TO_LOWER(url.path)' in text
                parts=re.findall(r'path_lc LIKE "\*([^"]+)"',text)
                assert parts[0].endswith('*') and text.count(' OR ')==len(parts)-2
                segment=parts[0][:-1]
                exts=tuple(parts[1:])
            else:
                segment=re.search(r'csUriStem contains "([^"]+)"',text)[1]
                exts=tuple(re.findall(r'csUriStem endswith "([^"]+)"',text))
                assert text.count(' or ')==len(exts)-1
            out.append((method,codes,segment,exts))
    return out

def apply(rules,t,host,method,path,status):
    m=(method or '').upper()
    p=(path or '').lower()
    def event(r):
        return m==r[0] and str(status) in {str(x) for x in r[1]} and r[2] in p and p.endswith(r[3])
    return event(rules[0]), (host,t[:16]) if host and m==rules[1][0] else None, event(rules[2])

def tests(rules):
    """Pure synthetic fixtures, no data from the simulation."""
    cases=[
        ('GET','/backups/example.sql',200,1),
        ('get','/BACKUPS/example.BAK',206,1),
        ('GET','/site/backups/fixture.sql.gz',200,1),
        ('GET','/backups/example.sql.zip',200,1),
        ('GET','/backups/',200,0),
        ('GET','/backups/example.sql',404,0),
        ('HEAD','/backups/example.sql',200,0),
        ('GET','/reports/example.sql',200,0),
        ('GET','/backups/example.sql.txt',200,0),
        ('POST','/uploads/demo.ashx',200,3),
        ('post','/UPLOADS/demo.ASPX',200,3),
        ('GET','/uploads/demo.ashx',200,0),
        ('POST','/uploads/demo.ashx',403,0),
        ('POST','/uploads/demo.jpg',200,0),
        ('POST','/other/demo.ashx',200,0),
        ('POST',None,200,0),
        ('POST','/uploads/demo.aspx',None,0),
        (None,'/uploads/demo.ashx',200,0)]
    for m,p,s,expected in cases:
        a,_,b=apply(rules,START,'example',m,p,s)
        assert a==(expected==1) and b==(expected==3)
    groups=[
        ([(999,'a','10:00:00','POST')],0),
        ([(1000,'a','10:00:00','POST')],1),
        ([(1001,'a','10:00:00','POST')],1),
        ([(600,'a','10:00:59','POST'),(600,'a','10:01:00','POST')],0),
        ([(500,'a','10:00:05','POST'),(500,'b','10:00:05','POST')],0),
        ([(1000,'','10:00:01','POST')],0),
        ([(1000,None,'10:00:01','POST')],0),
        ([(1000,'a','10:00:01','GET')],0)]
    for batch,want in groups:
        count=collections.Counter()
        for n,h,t,m in batch:
            key=apply(rules,'2000-01-01T'+t,h,m,'/',200)[1]
            if key: count[key]+=n
        assert sum(v>=rules[1][1] for v in count.values())==want
    return len(cases)+len(groups)

def inputs(root):
    az=root/'Azure Logs'
    elk=root/'ELK Logs'/'ELASTIC-LIVE-20261207'
    sums={p.removeprefix('./'):h for h,p in (s.split(None,1) for s in
           (az/'SHA256SUMS').read_text().splitlines() if s.strip())}
    streams=json.loads((elk/'manifest.json').read_text())['streams']
    paths={}
    for table in ('AGWAccessLogs','AGWFirewallLogs','MizanIIS_CL','W3CIISLog'):
        rel='law-mizan-soc/'+table+'.jsonl.gz'
        paths[table]=(az/rel,sums[rel])
    for stream in ('iis.access','azure.application_gateway'):
        k='logs-'+stream+'-mizan'
        paths[stream]=(elk/'events'/(k+'.ndjson.gz'),streams[k]['sha256'])
    for name,(p,sha) in paths.items():
        if hashlib.sha256(p.read_bytes()).hexdigest()!=sha:
            raise ValueError('Manifest mismatch: '+name)
    return {k:p for k,(p,_) in paths.items()}

def rows(path):
    with gzip.open(path,'rb') as f:
        for i,line in enumerate(f,1):
            o=json.loads(line)
            x=o.get('_source',o)
            yield i,utc(x.get('TimeGenerated') or x['@timestamp']),x

def iis_metrics(rules,table,path):
    c={p:[0,0,0] for p in ['before','run','after']}
    windows=collections.defaultdict(list)
    first={};total=0
    lo='9999';hi=''
    for i,t,x in rows(path):
        lo=min(lo,t);hi=max(hi,t);total+=1
        if table=='iis.access':
            http=x.get('http',{})
            h=x.get('host',{}).get('name')
            m=http.get('request',{}).get('method')
            p=x.get('url',{}).get('path')
            s=http.get('response',{}).get('status_code')
        else:
            h,m,p,s=(x.get(k) for k in ('Computer','csMethod','csUriStem','scStatus'))
        a,key,b=apply(rules,t,h,m,p,s)
        g=group(t)
        if key: windows[(g,key)].append(t)
        for enabled,idx in ((a,0),(b,2)):
            if enabled:
                c[g][idx]+=1
                if g=='run':
                    k=str(idx+1)
                    first[k]=min(t,first.get(k,t))
    threshold=rules[1][1]
    matches=[];ctrl=0
    for (g,(host,minute)),values in windows.items():
        if g!='run':ctrl=max(ctrl,len(values))
        if len(values)>=threshold:
            c[g][1]+=1
            if g=='run':
                matches.append([minute,len(values),sorted(values)[threshold-1]])
    return dict(rows=total,from_utc=lo,to_utc=hi,matches=c,first_events=first,
                minute_counts=sorted(matches),max_post_outside=ctrl)

def trace_metrics(f):
    # This independent audit of one published milestone never emits the trace ID or URI.
    hits=[]
    for i,t,x in rows(f['AGWAccessLogs']):
        if t=='2026-12-06T18:46:31' and x['HttpMethod']=='GET' and int(x['HttpStatus'])==200 and \
            '/backups/' in x['RequestUri'].lower() and x['RequestUri'].lower().endswith('.sql'):
            hits.append((i,x))
    assert len(hits)==1
    i,x=hits[0]
    key=normalize_id(x['TransactionId'])
    assert key
    first=min(t for _,t,a in rows(f['AGWAccessLogs']) if START<=t<=END and a.get('ClientIp')==x['ClientIp'])
    trace={'first_request':first,'gateway':[i,utc(x['TimeGenerated']),int(x['SentBytes'])]}
    trace['iis']=[[j,t,int(a['BytesSent']),int(a['Status'])] for j,t,a in rows(f['MizanIIS_CL'])
                  if normalize_id(a.get('TraceId'))==key]
    trace['waf']=sorted([[j,t,a.get('Action')] for j,t,a in rows(f['AGWFirewallLogs'])
                         if normalize_id(a.get('TransactionId'))==key])
    for name in ('iis.access','azure.application_gateway'):
        events=[]
        for j,t,a in rows(f[name]):
            m=a.get('mizan',{})
            if normalize_id(m.get('trace_id'))==key:
                events.append([m.get('agw_category','IIS'),t,utc(a['event']['ingested'])])
        trace[name]=sorted(events)
    return trace

def coverage(path):
    seen=set()
    events=0
    handlers=collections.Counter()
    for _,t,x in rows(path):
        if not START<=t<=END or x.get("Method")!="POST":
            continue
        trace=normalize_id(x.get("TraceId"))
        if '2026-12-06T19:06'<=t<'2026-12-06T19:12':
            events+=1
            if trace:
                seen.add(trace)
        uri=(x.get("UriStem") or "").lower()
        if "/uploads/" in uri and uri.endswith((".ashx",".aspx")) and str(x.get("Status"))=="200":
            handlers["present" if trace else "absent"]+=1
    return dict(six_minute_posts=events,distinct_nonempty_ids=len(seen),handler_trace_fields=dict(handlers))

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('dataset',type=Path,nargs='?',help='Local AIR-DS-2026-001 v1.0.0 root')
    args=parser.parse_args()
    if not __debug__:raise SystemExit('Run without -O so test assertions remain active')
    rules={k:spec(k) for k in ('sentinel','elastic','sigma')}
    checks={k:tests(v) for k,v in rules.items()}
    assert rules['sentinel']==rules['elastic']==rules['sigma']
    result={'method':'Python predicate replay only','synthetic_checks_per_spec':checks}
    if args.dataset:
        files=inputs(args.dataset)
        result['manifest_checks']=len(files)
        result['trace']=trace_metrics(files)
        result['corroborating_iis']=coverage(files['MizanIIS_CL'])
        for k,r in [('W3CIISLog','sentinel'),('iis.access','elastic')]:
            metrics=iis_metrics(rules[r],k,files[k])
            result[k]=metrics
        left,right=result['W3CIISLog'],result['iis.access']
        result['same_run_counts_and_windows']=(left['matches']['run']==right['matches']['run'] and
            [e[:2] for e in left['minute_counts']]==[e[:2] for e in right['minute_counts']])
    print(json.dumps(result,indent=2,sort_keys=True))
if __name__=='__main__':main()
