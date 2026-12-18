"""Offline Kubernetes workload identities, AIR-DS-2026-001 v1.0.0 only.

Only aggregate evidence is printed. The correlation adapter can import extract().
All input is bound to the exact export, and no API or network service is used.
"""
from collections import Counter, defaultdict
from datetime import datetime, timezone, timedelta
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
import argparse
import gzip
import hashlib
import json

EXPORT = 'logs-k8s.audit-mizan'
PIN = 'ad1157ca854780eef2c5cb4a7924062af99d8a7023358109b95e0745a9ad4537'
SCOPE = 'air-ds-2026-001-v1'
PREFIX = 'system:serviceaccount:'
NODE = 'system:node:'
DEPLOYER = PREFIX + 'payments:deployer'
MATCH = ('payments', 'pentest-hijack-check')
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
MICRO = timedelta(microseconds=1)


def check(condition, message):
    if not condition:
        raise ValueError(message)


def us(instant):
    dt = datetime.fromisoformat(instant)
    check(dt.utcoffset() == timedelta(0), 'UTC clock required')
    return (dt - EPOCH) // MICRO


START = us('2026-12-06T18:46:01Z')
END = us('2026-12-07T00:05:04Z')


def read(dataset):
    folder = Path(dataset) / 'ELK Logs/ELASTIC-LIVE-20261207'
    source = folder / 'events' / (EXPORT + '.ndjson.gz')
    manifest = json.loads((folder / 'manifest.json').read_bytes())['streams'][EXPORT]
    with source.open('rb') as raw:
        check(hashlib.file_digest(raw, 'sha256').hexdigest() == manifest['sha256'] == PIN,
              'Input integrity mismatch')
    rows = []
    with gzip.open(source, 'rb') as raw:
        for i, line in enumerate(raw, 1):
            src = json.loads(line)['_source']
            a = src['k8s']['audit']
            obj = a.get('objectRef', {})
            user = a.get('user', {})
            annotations = a.get('annotations', {})
            req = a.get('requestObject', {})
            meta = req.get('metadata', {})
            spec = req.get('spec', {})
            secret = {v['name']: v['secret'].get('secretName')
                      for v in spec.get('volumes', []) if v.get('secret', {}).get('secretName')}
            mounts = [v for c in spec.get('containers', []) for v in c.get('volumeMounts', [])
                      if v.get('name') in secret]
            aliases = sorted({v['name'] for v in mounts})
            stage_us = us(a['stageTimestamp'])
            recv_us = us(a['requestReceivedTimestamp'])
            rows.append(dict(line=i, scope=SCOPE, key=a['auditID'], stage=a['stage'],
                             start=recv_us, t=stage_us, arrival=us(src['@timestamp']),
                             ingested=us(src['event']['ingested']),
                             verb=a['verb'], code=a['responseStatus'].get('code'),
                             decision=annotations.get('authorization.k8s.io/decision'),
                             reason=annotations.get('authorization.k8s.io/reason', ''),
                             actor=user.get('username', ''), actor_uid=user.get('uid'),
                             extra=user.get('extra', {}), resource=obj.get('resource'),
                             sub=obj.get('subresource'), ns=obj.get('namespace'), name=obj.get('name'),
                             uid=obj.get('uid'), meta_ns=meta.get('namespace'), meta_name=meta.get('name'),
                             volumes=aliases, refs={secret[n] for n in aliases},
                             read_only=bool(mounts) and all(v.get('readOnly') is True for v in mounts),
                             dry='dryRun' in parse_qs(urlsplit(a['requestURI']).query, keep_blank_values=True)))
    check(len(rows) == manifest['docs'] == 16723, 'Input length mismatch')
    return rows


def complete(row):
    return row['stage'] == 'ResponseComplete' and not row['dry'] and row['decision'] == 'allow'


def link(rows):
    """Match a unique binding to each successful named creation delimited by deletes.

    Group keys retain trusted cluster scope, API namespace and name. The lifecycle
    check is intentionally conservative. Incomplete or ambiguous cohorts contribute
    no links. The first status patch gives the node actor, never the sensor name.
    """
    groups = defaultdict(list)
    seen = {}
    bad = set()
    for r in rows:
        k = r['scope'], r['ns'], r['name']
        if r['resource'] != 'pods' or not all(k) or not complete(r):
            continue
        if not r['key']:
            bad.add(k)
            continue
        ek = r['scope'], r['key'], r['stage']
        if ek in seen:
            prior, old = seen[ek]
            if any(r[f] != old[f] for f in r.keys() - {'line', 'ingested', 'arrival'}):
                bad.update((k, prior))
            continue
        seen[ek] = k, r
        groups[k].append(r)
    result = []
    for k, members in groups.items():
        if k in bad:
            continue
        seq = sorted(members, key=lambda x:x['t'])
        creates = [r for r in seq if not r['sub'] and r['verb'] == 'create' and r['code'] == 201]
        for j,c in enumerate(creates):
            if (not c['volumes'] or not c['actor'].startswith(PREFIX)
                    or not c['actor_uid'] or (c['meta_ns'], c['meta_name']) != k[1:]):
                continue
            if (j and creates[j-1]['t'] == c['t']) or (j+1 < len(creates) and creates[j+1]['t'] == c['t']):
                continue
            stop = creates[j+1]['t'] if j+1 < len(creates) else END
            section = [r for r in seq if c['t'] <= r['t'] < stop]
            bindings = [r for r in section if r['sub']=='binding' and r['verb']=='create' and r['code']==201]
            deletes = [r for r in section if not r['sub'] and r['verb']=='delete' and r['code']==200
                       and r['actor']==c['actor'] and r['actor_uid']==c['actor_uid']]
            if len(bindings)!=1 or len(deletes)!=1:
                continue
            b,d = bindings[0],deletes[0]
            if b['actor']!='system:kube-scheduler' or not b['uid'] or c['uid'] not in (None,b['uid']):
                continue
            patches = [r for r in section if r['sub']=='status' and r['verb']=='patch'
                       and r['code']==200 and r['actor'].startswith(NODE) and r['t']<=d['t']]
            if not patches or len({r['actor'] for r in patches})!=1:
                continue
            p=patches[0]
            if not (c['start']<=c['t']<b['start']<=b['t']<p['start']<=p['t']<d['start']<=d['t']<stop):
                continue
            if any(r['uid'] and r['uid']!=b['uid'] for r in section):
                continue
            if j+1 < len(creates) and d['t']>=creates[j+1]['start']:
                continue
            node=p['actor'][len(NODE):].lower()
            if not node:
                continue
            item=dict(scope=k[0],namespace=k[1],name=k[2],uid=b['uid'],actor=c['actor'],
                      actor_uid=c['actor_uid'],node=node,node_uid=None,volumes=c['volumes'],
                      read_only=c['read_only'])
            for stage,r in [('create',c),('binding',b),('patch',p),('delete',d)]:
                item[stage+'_us']=r['t']
                item[stage+'_line']=r['line']
            result.append(item)
    counts=Counter((x['scope'],x['uid']) for x in result)
    return sorted([x for x in result if counts[x['scope'],x['uid']]==1],key=lambda x:x['create_us'])


def extract(dataset):
    links=link([r for r in read(dataset) if START<=r['t']<END])
    check(len(links)==4 and all((x['namespace'],x['name'])==MATCH for x in links),
          'Unexpected identity cohort')
    return links



def controls():
    """Generated metadata exercises accepted observations and ambiguous evidence."""
    def sample(scope='cluster-a', ns='sample', node='worker-a', uid='pod-a',
               serial='1', dt=0, account='user-id'):
        base=dict(scope=scope, ns=ns, name='test', code=201, resource='pods', sub=None, uid=None,
                  meta_ns=ns, meta_name='test', actor=PREFIX+ns+':maintenance', actor_uid=account,
                  volumes=['config'], read_only=True, dry=False, decision='allow', stage='ResponseComplete')
        out=[]
        for i,changes in enumerate([
            dict(verb='create'),
            dict(verb='create',sub='binding',actor='system:kube-scheduler',actor_uid=None,uid=uid),
            dict(verb='patch',sub='status',actor=NODE+node,actor_uid=None,code=200),
            dict(verb='delete',code=200)
        ]):
            t=START+dt+1000*i
            out.append(dict({**base,**changes},t=t,start=t-100,line=i+1,key=serial+'-'+str(i)))
        return out
    def changed(seq,i,**edits):
        return [dict(row,**(edits if j==i else {})) for j,row in enumerate(seq)]
    passed=[]
    def test(name, rows, expected):
        got=[(m['scope'],m['namespace'],m['node'],m['uid']) for m in link(rows)]
        check(sorted(got)==sorted(expected), 'Failed identity test '+name)
        passed.append(name)
    a=sample()
    hit=('cluster-a','sample','worker-a','pod-a')
    test('approved maintenance still observable',a,[hit])
    test('reversed arrival',a[::-1],[hit])
    test('repeated delivery',a+a,[hit])
    test('late binding absent',a[:1]+a[2:],[])
    test('late binding recovered once',a[:1]+a[2:]+[a[1],a[1]],[hit])
    test('same name and IDs in two clusters',a+sample(scope='cluster-b'),
         [hit,('cluster-b','sample','worker-a','pod-a')])
    test('same name in two namespaces',a+sample(ns='other',uid='pod-b',serial='2'),
         [hit,('cluster-a','other','worker-a','pod-b')])
    test('same name recreated on another node',a+sample(node='worker-b',uid='pod-b',serial='2',dt=5000),
         [hit,('cluster-a','sample','worker-b','pod-b')])
    test('UID reused in one scope',a+sample(node='worker-b',serial='2',dt=5000),[])
    test('conflicting duplicate',a+[dict(a[1],uid='pod-b')],[])
    test('conflicting bindings',a+[dict(a[1],uid='pod-b',key='another')],[])
    test('conflicting nodes',a+[dict(a[2],actor=NODE+'worker-b',key='second')],[])
    test('two creates at same time',a+[dict(a[0],key='second')],[])
    test('two actor deletes',a+[dict(a[3],key='second')],[])
    test('node cleanup separate from actor delete',a+[dict(a[3],actor=NODE+'worker-a',key='second')],[hit])
    for name,i,edit in [
        ('missing audit ID',2,dict(key='')),
        ('missing binding UID',1,dict(uid=None)),
        ('empty actor UID',0,dict(actor_uid=None)),
        ('missing scope',0,dict(scope='')),
        ('cross namespace',1,dict(ns='second')),
        ('cross cluster',2,dict(scope='cluster-b')),
        ('actor name reused with another UID',3,dict(actor_uid='other')),
        ('different delete actor',3,dict(actor=PREFIX+'sample:other')),
        ('deny despite 201',0,dict(decision='forbid')),
        ('allow despite 400',0,dict(code=400)),
        ('dry run',0,dict(dry=True)),
        ('response still open',0,dict(stage='ResponseStarted')),
        ('no mounted reference',0,dict(volumes=[])),
        ('request namespace mismatch',0,dict(meta_ns='elsewhere')),
        ('request name mismatch',0,dict(meta_name='elsewhere')),
        ('binding at create completion',1,dict(start=a[0]['t'])),
        ('binding starts too early',1,dict(start=a[0]['t']-1)),
        ('untrusted binding agent',1,dict(actor='other')),
        ('status at binding completion',2,dict(start=a[1]['t'])),
        ('delete before status',3,dict(start=a[2]['t']-1)),
        ('other endpoint before delete',3,dict(uid='other')),
        ('wrong resource',3,dict(resource='jobs')),
    ]:
        test(name,changed(a,i,**edit),[])
    test('one microsecond after create',changed(a,1,start=a[0]['t']+1),[hit])
    return passed


def describe(rows):
    current=[r for r in rows if START<=r['t']<END]
    links=link(current)
    check(len(links)==4 and all((x['namespace'],x['name'])==MATCH for x in links),
          'Unexpected identity cohort')
    def keyset(field):
        data=[r for r in rows if START<=r[field]<END]
        return dict(rows=len(data), audit_ids=len({r['key'] for r in data}),
                    different_rows_from_stage=len({r['line'] for r in data}^{r['line'] for r in current}))
    def bindings(data):
        byname=defaultdict(set)
        for r in data:
            if complete(r) and (r['resource'],r['sub'],r['verb'],r['code'])==('pods','binding','create',201):
                byname[r['scope'],r['ns'],r['name']].add(r['uid'])
        return dict(namespace_name_keys=len(byname),distinct_pod_uids=len(set().union(*byname.values())),
                    keys_with_multiple_uids=sum(len(keys)>1 for keys in byname.values()))
    def actor_summary(data):
        pairs=Counter((r['decision'],r['code']) for r in data)
        read=Counter((r['verb'],r['code']) for r in data if r['resource']=='secrets')
        def uids(k):
            return [x for r in data for x in r['extra'].get('authentication.kubernetes.io/'+k,[]) if x]
        return dict(rows=len(data),actor_uids=len({r['actor_uid'] for r in data if r['actor_uid']}),
                    pod_uid_rows=len(uids('pod-uid')),pod_uids=len(set(uids('pod-uid'))),
                    node_uids=len(set(uids('node-uid'))), node_names=sorted(set(uids('node-name'))),
                    allow_2xx=sum(v for (decision,code),v in pairs.items()
                                  if decision=='allow' and code is not None and 200<=code<300),
                    allow_400=pairs['allow',400],forbid_403=pairs['forbid',403],
                    rolebinding_deployer=sum(r['reason'].startswith('RBAC: allowed by RoleBinding "deployer/payments"')
                                             for r in data),
                    clusterrolebinding_platform=sum(r['reason'].startswith('RBAC: allowed by ClusterRoleBinding "mizan-platform-admins"')
                                                     for r in data),
                    secret_reads={verb+'_'+str(code):v for (verb,code),v in sorted(read.items())})
    actors={}
    for label,actor in [('payments/deployer',DEPLOYER),('payments/mizanpay-api',PREFIX+'payments:mizanpay-api'),
                        ('kyc/default',PREFIX+'kyc:default')]:
        actors[label]=actor_summary([r for r in current if r['actor']==actor])
    user=[r for r in current if r['reason'].startswith('RBAC: allowed by ClusterRoleBinding "mizan-platform-admins"')]
    check(len({r['actor'] for r in user})==1,'Platform identity changed')
    actors['platform_user']=actor_summary(user)
    cohorts=[]
    for op in links:
        c,b,p,d=[rows[op[k+'_line']-1] for k in ('create','binding','patch','delete')]
        check(c['actor']==DEPLOYER and all(not rec['uid'] for rec in (c,p,d)), 'Actor or UID evidence changed')
        rec={k:v for k,v in op.items() if k.endswith('_line') or k in ('node','read_only')}
        rec["pod_uid_prefix"]=b["uid"][:8]
        for stage,r in [('create',c),('binding',b),('patch',p),('delete',d)]:
            rec[stage+'_utc']=(EPOCH+r['t']*MICRO).isoformat(timespec='microseconds').replace('+00:00','Z')
        rec.update(create_to_binding_us=b['t']-c['t'], create_binding_timestamp_tie=c['arrival']==b['arrival'],
                   create_binding_ingestion_tie=c['ingested']==b['ingested'], mounted_aliases=len(op['volumes']))
        cohorts.append(rec)
    refs=set().union(*(rows[x['create_line']-1]['refs'] for x in links))
    gets=[r for r in current if r['ns']==MATCH[0] and r['name'] in refs and r['resource']=='secrets'
          and r['verb']=='get' and r['stage']=='ResponseComplete']
    test=controls()
    check(len(refs)==1 and len(gets)==5 and max(r['t'] for r in gets)<min(x['create_us'] for x in links),
          'Unexpected Secret context')
    check(len(current)==1940 and len({(r['key'],r['stage']) for r in current})==len(current),
          'Unexpected stage cohort')
    return dict(source=EXPORT, sha256=PIN, export_rows=len(rows), scope=SCOPE,
                window_utc='[2026-12-06T18:46:01Z, 2026-12-07T00:05:04Z)',
                clocks={k:keyset(k) for k in ['t','start','arrival','ingested']},
                clock_names={'t':'stageTimestamp (primary)','start':'requestReceivedTimestamp',
                             'arrival':'@timestamp','ingested':'event.ingested'},
                stages=dict(Counter(r['stage'] for r in current)),
                bindings_full=bindings(rows),bindings_exercise=bindings(current),actors=actors,
                distinct_secret_references=len(refs),
                prior_same_namespace_named_reads=[{'line':r['line'],'response':r['code']} for r in sorted(gets,key=lambda x:x['t'])],
                additional_node_deletes=[r['line'] for r in current if (r['ns'],r['name'])==MATCH and
                                         r['verb']=='delete' and r['actor'].startswith(NODE) and r['code']==200],
                links=cohorts, control_count=len(test), controls_passed=test)


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('--dataset',type=Path,required=True)
    opt=parser.parse_args()
    print(json.dumps(describe(read(opt.dataset)),indent=2,sort_keys=True))

