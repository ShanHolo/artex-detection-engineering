"""Replay Zeek HTTP metadata offline. Never emit raw URLs, bodies or headers."""
import argparse, csv, ipaddress, json, re, yaml
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from hashlib import sha256, file_digest
from pathlib import Path
from functools import lru_cache

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
RULES = ROOT/'06-network-detection/detections'
RUN = '20261206T1848Z'
SCOPE = 'air-ds-2026-001-v1/' + RUN
T0, T1 = [int(datetime.fromisoformat(x).timestamp()) * 1_000_000 for x in
          ('2026-12-06T18:46:01Z','2026-12-07T00:05:04Z')]
EPOCH = datetime(1970,1,1,tzinfo=timezone.utc)

def check(ok, msg):
    if not ok:
        raise ValueError(msg)

def stamp(us):
    return (EPOCH + timedelta(microseconds=us)).isoformat(timespec='microseconds').replace('+00:00','Z')

def valid_str(s):
    return type(s) is str and s and s.strip()==s

def valid(row):
    return all(valid_str(row.get(k)) for k in ('Scope','Sensor','RecordId','ClientIp','ServerIp','TimeGenerated')) and (
        type(row.get('SourceLine')) is int and row['SourceLine']>0 and
        type(row.get('ServerPort')) is int and 1<=row['ServerPort']<=65535)

@lru_cache(maxsize=8192)
def address(a):
    try:
        return ipaddress.ip_address(a)
    except ValueError:
        return None

def workload(a):
    return bool(a and a.version==4 and a.packed[:2]==bytes((10,10)) and 1<=a.packed[2]<=4)

def viewpoint(sensor, client, server, port):
    # This run uses the portal capture, the workload leg at egress and
    # a receiving Linux service. Replace these roles with your own inventory.
    a,b=address(client),address(server)
    if sensor=='web01' and server=='10.10.1.20' and port==80:
        return 'portal'
    if sensor in ('egress01','egress01b','egress01c') and workload(a) and b and b.version==4 and b.is_global and not b.is_multicast:
        return 'egress'
    if sensor in ('lnx01','lnx01b') and server=='10.10.1.30' and client!=server and workload(a) and 1024<=port<=65535:
        return 'peer_high'
    return 'other'

def path_class(uri):
    if not isinstance(uri,str):
        return 'other'
    path=uri.partition('?')[0]
    if not path.startswith('/') or path.startswith('//') or '#' in path:
        return 'other'
    if re.fullmatch(r'/uploads/.+\.as[ph]x',path,re.ASCII|re.I):
        return 'upload_handler'
    if re.search(r'/[^/]+\.(?:tgz|tar\.gz)$',path,re.ASCII|re.I):
        return 'tar_gzip'
    if re.search(r'/[^/]+\.py$',path,re.ASCII|re.I):
        return 'python'
    return 'other'

def host_class(value,dest,port):
    if not valid_str(value):
        return 'other'
    a,colon,p=value.partition(':')
    if a==dest and address(a) and address(a).version==4 and (not colon or p==str(port)):
        return 'matching_ipv4'
    return 'other'

def normalize(r,sensor,line):
    uid,depth=r.get('uid'),r.get('trans_depth')
    a,b,p=r.get('id.orig_h'),r.get('id.resp_h'),r.get('id.resp_p')
    if not (valid_str(uid) and type(depth) is int and depth>0 and valid_str(a) and valid_str(b)
            and address(a) and address(b) and type(p) is int and 0<p<=65535):
        return None
    status=r.get('status_code')
    return dict(Scope=SCOPE, Sensor=sensor, RecordId=uid+'/'+str(depth), SourceLine=line,
                ClientIp=a,ServerIp=b,ServerPort=p,ViewKind=viewpoint(sensor,a,b,p),
                Method=r.get('method') or '', PathClass=path_class(r.get('uri')),
                HostClass=host_class(r.get('host'),b,p),
                StatusCode=status if type(status) is int and 100<=status<=599 else 0,
                TimeGenerated=stamp(int(Decimal(str(r['ts']))*1000000)))

def source_plans():
    plans={}
    for folder in sorted(RULES.glob('AOF-NET-*')):
        doc=yaml.safe_load((folder/'sigma.yml').read_bytes())['detection']
        sel=doc['selection']
        check(doc=={'selection':sel,'condition':'selection'},'Unexpected Sigma expression')
        for fn in ('sentinel.kql','elastic.esql'):
            raw=(folder/fn).read_text().splitlines()
            guards=[l for l in raw if l.lower().startswith('| where ')]
            parts=[re.fullmatch(r'\| (?:where|WHERE) (\w+) == (".*"|\d+)',l) for l in guards[:-1]]
            check(all(parts) and len(parts)==len(sel),'Unexpected selector form')
            check({m[1]:json.loads(m[2]) for m in parts}==sel,'Selector drift')
        plans[folder.name]=sel
    check(len(plans)==3,'Rule count')
    return plans

def hits(r,plans):
    if not valid(r):
        return []
    return [k for k,s in plans.items() if all(type(r[x]) is type(v) and r[x]==v for x,v in s.items())]

def first_copy(seen,key,digest):
    if key not in seen:
        seen[key]=digest
        return True
    check(seen[key]==digest,'Identity conflict. Quarantine this batch.')
    return False

def replay(ds, verify=False):
    base=ds/'Network Logs & PCAPs'/RUN
    with (base/'capinfos.tsv').open() as stream:
        caps=list(csv.DictReader(stream,delimiter='\t'))
    check(len(caps)==len(set(x['file'] for x in caps))==19,'Inventory')
    manifest={Path(f).name:d for d,f in (x.split() for x in (base/'SHA256SUMS').read_text().splitlines())}
    check(set(manifest)==set(x['file'] for x in caps),'Incomplete manifest')
    plans=source_plans()
    inventory={}
    matches=defaultdict(list)
    totals=Counter()
    for cap in caps:
        name=cap['file']
        check(re.fullmatch(r'pcap-'+RUN+r'-[a-z0-9]+\.cap',name),'File name')
        if verify:
            with (base/name).open('rb') as raw:
                check(file_digest(raw,'sha256').hexdigest()==manifest[name],'Capture hash '+name)
        sensor=Path(name).stem.split('-')[-1]
        f=base/'zeek'/Path(name).stem/'http.log'
        seen={}
        c=Counter()
        h=sha256()
        with f.open('rb') as stream:
            for n,l in enumerate(stream,1):
                h.update(l)
                c['rows']+=1
                r=json.loads(l,parse_float=Decimal)
                ts=int(r['ts']*1000000)
                if not T0<=ts<T1:
                    c['outside']+=1
                    continue
                row=normalize(r,sensor,n)
                if not row:
                    c['invalid']+=1
                    continue
                key=row['RecordId']
                if not first_copy(seen,key,sha256(l.rstrip(b'\r\n')).digest()):
                    c['duplicate']+=1
                    continue
                c['canonical']+=1
                c[row['ViewKind']]+=1
                ids=hits(row,plans)
                check(len(ids)<=1,'Unexpected overlap')
                for rule in ids:
                    matches[rule].append((sensor,n,row['TimeGenerated'],row['StatusCode'],
                                          r['uid'],r['trans_depth'],r.get('response_body_len')))
        totals.update(c)
        inventory[sensor]=dict(http_sha256=h.hexdigest(),packets=int(cap['packets']),
            first=cap['first_utc'],last=cap['last_utc'],counts=dict(c),pcap_sha256=manifest[name])
    summary={}
    for rid in plans:
        a=sorted(matches[rid],key=lambda item:item[2])
        refs=[dict(sensor=x[0],line=x[1],utc=x[2],status=x[3],depth=x[5],response_bytes=x[6]) for x in a]
        summary[rid]=dict(transactions=len(a),connections=len(set((x[0],x[4]) for x in a)),
                          status=dict(Counter(x[3] for x in a)),
                          refs=refs if len(a)<=10 else refs[:2]+refs[-1:],
                          ordered_evidence_sha256=sha256(json.dumps(refs,sort_keys=True).encode()).hexdigest())
    return dict(period=[stamp(T0),stamp(T1)],inventory=inventory,counts=dict(totals),
                packets_full_captures=sum(v['packets'] for v in inventory.values()),matches=summary,
                files={f.name:sha256(f.read_bytes()).hexdigest() for f in (base/'capinfos.tsv',base/'SHA256SUMS')})

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--dataset',type=Path,required=True)
    p.add_argument('--verify-pcaps',action='store_true',help='Also rehash all 19 large packet captures')
    args=p.parse_args()
    print(json.dumps(replay(args.dataset,args.verify_pcaps),sort_keys=True,indent=2))
