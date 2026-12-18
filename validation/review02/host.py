"""Review 02. Reconcile pod bindings with Linux process starts, offline.

This adapter is for AIR-DS-2026-001 v1.0.0. All candidate identifiers stay in
memory. The command field is examined only for the anchored final path.
"""
from pathlib import Path
from collections import defaultdict, Counter
import argparse, gzip, hashlib, json, re, shlex
import identity
from identity import SCOPE, START, END, us, check

DPE='DeviceProcessEvents'
DNI='DeviceNetworkInfo'
DNE='DeviceNetworkEvents'
K8='logs-k8s.audit-mizan'
FALCO='logs-falco.events-mizan'
PIN={
    DPE:'13d026f47ba798829ba380548649d34e9e896f438e3e57ac5d9213cffd0df8c8',
    DNI:'41f230e583d58e95a56b047792c7720284003bebe54c766012c9445abf9128d5',
    DNE:'2db5375bf30df81fd7469f7d2b5e737ebf5b9aaf309cb9748c3daeaedf9b0829',
    K8:identity.PIN,
    FALCO:'83652bab61e142fc3b701bda588a45c3e487cf38ed011d1f42ed6c59c1009cfb'
}
VOLUME=re.compile(r'/var/lib/kubelet/pods/([a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12})/volumes/kubernetes\.io~(secret|projected)/([a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?)')
BRACKET=75*60*1_000_000

def rows(dataset,source):
    iselastic=source.startswith('logs-')
    folder=Path(dataset)/('ELK Logs/ELASTIC-LIVE-20261207' if iselastic else 'Azure Logs/defender-xdr/hunting')
    path=folder/('events/'+source+'.ndjson.gz' if iselastic else source+'.jsonl.gz')
    meta=json.loads((folder/'manifest.json').read_bytes())['streams' if iselastic else 'tables'][source]
    with path.open('rb') as f:
        check(hashlib.file_digest(f,'sha256').hexdigest()==meta['sha256']==PIN[source],source+' digest')
    n=0
    with gzip.open(path,'rb') as f:
        for n,b in enumerate(f,1):
            d=json.loads(b)
            yield n,d['_source'] if iselastic else d
    check(n==meta['docs' if iselastic else 'rows'],source+' rows')

def inventory(dataset):
    inv=defaultdict(list)
    for i,r in rows(dataset,DNI):
        t=us(r['Timestamp'])
        if START-BRACKET<=t<END+BRACKET:
            for addr in json.loads(r['IPAddresses'] or '[]'):
                if addr.get('IPAddress'):
                    inv[addr['IPAddress']].append((t,r['DeviceName'].lower(),r['DeviceId'],i))
    return inv

def device(inv,ip,t):
    """Require one name and device ID in nearby observations on both sides."""
    nearby=[row for row in inv.get(ip,[]) if abs(row[0]-t)<=BRACKET]
    unique={row[1:3] for row in nearby}
    if len(unique)!=1 or not all(next(iter(unique))):return None
    if not any(row[0]<t for row in nearby) or not any(row[0]>t for row in nearby):return None
    return next(iter(unique))

def mount_record(i,r):
    if (r.get('ActionType')!='ProcessCreated' or r.get('FileName')!='mount'
        or r.get('FolderPath')!='/usr/bin/mount' or r.get('InitiatingProcessFileName')!='k3s'
        or not (r.get('InitiatingProcessFolderPath') or '').endswith('/k3s')
        or not r.get('ProcessCreationTime') or not r.get('DeviceId') or not r.get('DeviceName')
        or r.get('ReportId') in (None,'')): return None
    try: args=shlex.split(r.get('ProcessCommandLine') or '')
    except ValueError:return None
    if len(args)<2 or args[0] not in ('mount','/usr/bin/mount'):return None
    m=VOLUME.fullmatch(args[-1])
    if not m:return None
    uid,kind,alias=m.groups()
    return dict(scope=SCOPE,uid=uid,kind=kind,volume=alias,node=r['DeviceName'].lower(),
                device_id=r['DeviceId'],mount_us=us(r['ProcessCreationTime']),mount_line=i,
                source_id=(r['DeviceId'],r['Timestamp'],r['ReportId']))

def join(links,mounts):
    """Reject ambiguous records. No relative ordering or time filter across hosts."""
    by_uid=Counter((k['scope'],k['uid']) for k in links)
    events={}
    conflicts=set()
    for m in mounts:
        event=m['source_id']
        if not event or not all(x not in ('',None) for x in event):continue
        if event in events and any(m[k]!=events[event][k] for k in m if k!='mount_line'):
            conflicts.add(event)
        else:events.setdefault(event,m)
    out=[]
    for k in links:
        if not all(k.get(f) for f in ('scope','uid','namespace','name','node','device_id','volumes')):continue
        if by_uid[k['scope'],k['uid']]!=1:continue
        options=[m for m in events.values() if m['kind']=='secret' and m['volume'] in k['volumes']
                 and (m['scope'],m['uid'])==(k['scope'],k['uid'])]
        if len(options)!=1 or options[0]['source_id'] in conflicts:continue
        m=options[0]
        if (m['node'],m['device_id'])!=(k['node'],k['device_id']):continue
        out.append(dict(k,mount_us=m['mount_us'],mount_line=m['mount_line']))
    return out

def regression(k,m,inv,src):
    tests=[]
    def expect(name,links,rows,n):
        check(len(join(links,rows))==n,name)
        tests.append(name)
    expect('unique',[k],[m],1)
    expect('same read twice',[k],[m,m],1)
    expect('independent source key',[k],[m,dict(m,source_id=('other','time',7))],0)
    expect('conflict same source key',[k],[m,dict(m,mount_us=m['mount_us']+10)],0)
    expect('ambiguous namespace',[k,dict(k,namespace='other')],[m],0)
    expect('missing scope',[dict(k,scope='')],[m],0)
    expect('new UID same name',[dict(k,uid='other')],[m],0)
    for key in ('scope','uid','node','device_id','volume','kind'):
        expect('nonmatching '+key,[k],[dict(m,**{key:'other'})],0)
    expect('no source key',[k],[dict(m,source_id=())],0)
    expect('projected volume',[k],[dict(m,kind='projected')],0)
    expect('reordered',[k],[dict(m,kind='projected',source_id=('other','time',9)),m],1)
    check(device(inv,src,k['patch_us'])==(k['node'],k['device_id']),'inventory')
    bad={src:list(inv[src])+[(k['patch_us'],'other','other',-1)]}
    check(device(bad,src,k['patch_us']) is None,'conflicting IP')
    check(device({src:[r for r in inv[src] if r[0]<k['patch_us']]},src,k['patch_us']) is None,'one-sided')
    tests.extend(['conflicting IP','one-sided inventory'])
    return tests

def replay(dataset):
    links=identity.extract(dataset)
    inv=inventory(dataset)
    patches={}
    origins=[]
    for i,x in rows(dataset,K8):
        k=x['k8s']['audit']
        t=us(k['stageTimestamp'])
        if START<=t<END and len(k.get('sourceIPs',[]))==1:
            src=k['sourceIPs'][0]
            val=device(inv,src,t)
            if val:
                if val[0]=='lnx01':origins.append((i,k['auditID'],k.get('userAgent','').split('/')[0],val[1]))
                if k.get('user',{}).get('username')=='system:node:'+val[0]:
                    patches[i]=(val[1],src)
    for k in links:
        k['device_id']=patches.get(k['patch_line'],(None,))[0]
    mounts=[]
    clients=defaultdict(list)
    for i,r in rows(dataset,DPE):
        if not START<=us(r['Timestamp'])<END:continue
        row=mount_record(i,r)
        if row:
            check(row['mount_us']==us(r['Timestamp']),'mount clock')
            mounts.append(row)
        if r['DeviceName']=='lnx01' and r.get('ProcessCreationTime') and r.get('ActionType')=='ProcessCreated':
            clients[r['DeviceId'],int(r['ProcessId']),us(r['ProcessCreationTime']),r['FileName']].append(i)
    out=join(links,mounts)
    check(len(out)==4,'Unexpected number of Secret volume links')
    sample=out[0]
    m=next(m for m in mounts if m['mount_line']==sample['mount_line'])
    tests=regression(sample,m,inv,patches[sample['patch_line']][1])
    details=[]
    for y in out:
        detail={key:y[key] for key in ('create_line','binding_line','patch_line','mount_line','delete_line')}
        detail['mount_minus_binding_us']=y['mount_us']-y['binding_us']
        detail['create_to_binding_us']=y['binding_us']-y['create_us']
        detail['mount_utc']=(identity.EPOCH+y['mount_us']*identity.MICRO).isoformat().replace('+00:00','Z')
        details.append(detail)
    stats={'mounts_by_type':dict(Counter(m['kind'] for m in mounts)),
           'reviewed_mounts_by_type':dict(Counter(m['kind'] for m in mounts if m['uid'] in {r['uid'] for r in out})),
           'unique_uids':len({r['uid'] for r in out}),'linked':details,'join_tests':tests}
    return out,stats,inv,clients,origins

def candidates(dataset):
    return replay(dataset)[0]

def report(dataset):
    out,stats,inv,clients,origins=replay(dataset)
    connections=[]
    source_ids={d for _,_,_,d in origins}
    check(len(source_ids)==1,'Unexpected API source host')
    for i,r in rows(dataset,DNE):
        t=us(r['Timestamp'])
        if (not START<=t<END or r.get('RemotePort')!=6443 or r.get('Protocol')!='Tcp'
                or r.get('ActionType')!='ConnectionRequest' or r['DeviceId'] not in source_ids):continue
        remote=device(inv,r.get('RemoteIP'),t)
        if not remote or remote[0]!='k8s01':continue
        program=r['InitiatingProcessFileName']
        key=(r['DeviceId'],int(r['InitiatingProcessId']),us(r['InitiatingProcessCreationTime']),program)
        found=clients.get(key,[])
        connections.append(dict(network_line=i,program=program,local_ip_present=bool(r.get('LocalIP')),
            at_utc=r['Timestamp'],process_line=found[0] if len(found)==1 else None,
            exact_process_candidates=len(found)))
    events=Counter()
    for i,s in rows(dataset,FALCO):
        f=s['falco']
        t=us(f['time'])
        body=f['output_fields']
        has_pod=all(body.get(k) not in ('','<NA>','None',None) for k in ('k8s.ns.name','k8s.pod.name','container.id'))
        phase='pre' if t<START else 'run' if t<END else 'post'
        events[phase]+=1
        if has_pod:events[phase+'_pod_context']+=1
    stats.update(
        scope='AIR-DS-2026-001 v1.0.0, single lab cluster, 2026-12-06T18:46:01Z inclusive to 2026-12-07T00:05:04Z exclusive',
        source_digests=PIN,
        client=dict(rows=len(origins),distinct_audit_ids=len({r[1] for r in origins}),
            reported_agent_families=dict(Counter(r[2] for r in origins)),connections=connections),
        falco={k:events[k] for k in ('pre','pre_pod_context','run','run_pod_context','post','post_pod_context')},
        limits=['Pod UID and mounted volume alias match a process start. No exit status or Secret read is inferred.',
                'Identity is retrospective. The adapter requires an accepted delete and status evidence.',
                'Unique IP assignment in snapshots on either side within 75 minutes is supporting context.',
                'A process connection request does not identify a Kubernetes HTTP request or a particular credential.',
                'Cross-host clock deltas are signed. Candidate selection has no host-order check.'])
    check(stats['mounts_by_type']=={'secret':9,'projected':9} and stats['reviewed_mounts_by_type']=={'secret':4,'projected':4},'mount inventory')
    check(len(connections)==4 and len(origins)==164 and events['run']==0,'coverage drift')
    return stats

if __name__=='__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('--repo',type=Path,help='Optional project root. host.py uses its adjacent identity.py.')
    cli.add_argument('--dataset',type=Path,required=True)
    opt=cli.parse_args()
    print(json.dumps(report(opt.dataset),indent=2))

