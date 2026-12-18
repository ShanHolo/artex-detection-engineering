"""Synthetic fixtures for the three network rules and three Review 03 correlations."""
import argparse
from collections import Counter
from datetime import datetime, timezone, timedelta
from hashlib import sha256
import json
from pathlib import Path
import sys
from unittest.mock import patch

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
BASE = 1768478699900  # just before an aligned UTC minute
NETWORK, EVIDENCE = 'ArtexNetwork_CL', 'ArtexEvidence_CL'
STREAM = {NETWORK: 'artex-network', EVIDENCE: 'artex-evidence'}
FIELDS = {
    NETWORK: 'TimeGenerated Scope Sensor RecordId SourceLine ClientIp ServerIp ServerPort '
             'ViewKind Method PathClass HostClass StatusCode',
    EVIDENCE: 'Scope Device LinkId RecordId Stream Stage EventMs',
}
NET = tuple(f'AOF-NET-{i:03d}' for i in range(1, 4))
COR = ('AOF-COR-010', 'AOF-COR-011', 'AOF-COR-012')
NOUT = 'TimeGenerated Scope Sensor RecordId ClientIp ServerIp ServerPort StatusCode SourceLine'.split()


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def iso(ms):
    return (EPOCH + timedelta(milliseconds=ms)).isoformat(timespec='milliseconds').replace('+00:00', 'Z')


def network_cases():
    rows, labels, names = [], {rid: [] for rid in NET}, []
    def add(name, row, hit=None, **changes):
        i=len(rows)
        rec=dict(row, RecordId='http-'+str(i), SourceLine=i+1, TimeGenerated=iso(BASE+i))
        rec.update(changes)
        rows.append(rec)
        names.append(name)
        if hit:
            labels[hit].append(i)
    p=dict(Scope='unit', Sensor='web', ClientIp='192.0.2.1', ServerIp='192.0.2.3', ServerPort=80,
           Method='POST', ViewKind='portal', HostClass='other', PathClass='upload_handler', StatusCode=200)
    a=dict(p, Sensor='edge', Method='GET', ViewKind='egress', PathClass='tar_gzip',
           HostClass='matching_ipv4', StatusCode=308)
    t=dict(a, Sensor='workload', ViewKind='peer_high', ServerPort=9911, PathClass='python', StatusCode=404)
    for rid,row in zip(NET,(p,a,t),strict=True):
        add('approved '+rid,row,rid)
        add('other transaction '+rid,row,rid)
        add('same identifier in another scope '+rid,row,rid,Scope='unit-2',RecordId=rows[-1]['RecordId'])
        if rid==NET[0]:
            add('HTTP error',p,StatusCode=403)
            add('missing status',p,StatusCode=0)
            add('same UID on another sensor',p,rid,Sensor='portal2',RecordId='http-0')
        else:
            add('observed success '+rid,row,rid,StatusCode=200)
            add('unknown status '+rid,row,rid,StatusCode=0)
            add('other host '+rid,row,HostClass='other')
        for label, change in (
                ('wrong role',dict(ViewKind='mirror')), ('different path',dict(PathClass='other')),
                ('wrong verb',dict(Method='HEAD')), ('case',dict(Method=row['Method'].lower())),
                ('blank scope',dict(Scope='')), ('blank sensor',dict(Sensor='')),
                ('blank ID',dict(RecordId='')), ('client',dict(ClientIp='')), ('server',dict(ServerIp='')),
                ('zero port',dict(ServerPort=0)), ('large port',dict(ServerPort=65536)),
                ('line',dict(SourceLine=0)), ('null time',dict(TimeGenerated=None))):
            add(label+' '+rid,row,**change)
    return rows, labels, names


def correlation_cases():
    rows, labels, names = [], {rid: [] for rid in COR}, {}
    for rid, stream, stages, width in (
            (COR[0], 'drs', ('process','rpc','failure'), 5000),
            (COR[1], 'ca', ('process','rpc','issued'), 5000),
            (COR[2], 'kube', ('tls','read'), 300000)):
        accepted = {'approved', 'within', 'duplicate', 'across_bucket'}
        cases = ['approved','within','duplicate','across_bucket','boundary','outside','tie',
                 'reversed','wrong_stream','missing','conflict','reused_record','split_scope',
                 'split_device','split_link','blank_scope','blank_device','blank_link',
                 'blank_record','zero_time','wrong_stage']
        accepted.add('tie')
        if len(stages)==3:
            cases+=['last_reversed','last_tied','missing_middle']
            accepted.add('last_tied')
        names[rid] = cases
        for name in cases:
            key = rid + '-' + name
            batch = [dict(Scope='unit', Device='test-node', LinkId=key, RecordId=key+'-'+s,
                          Stream=stream, Stage=s, EventMs=BASE+idx) for idx,s in enumerate(stages)]
            first, second, last = batch[0], batch[1], batch[-1]
            if name in ('within','boundary','outside'):
                last['EventMs'] = BASE + width + {'within':-1,'boundary':0,'outside':1}[name]
            if name=='across_bucket':
                last['EventMs'] = BASE + 250
            if name=='last_reversed':
                last['EventMs']=first['EventMs']
            if name=='last_tied':
                last['EventMs']=second['EventMs']
            if name=='missing_middle':
                del batch[1]
            if name=='tie':
                second['EventMs'] = first['EventMs']
            if name=='reversed':
                second['EventMs'] = first['EventMs'] - 1
            if name=='wrong_stream':
                last['Stream']='another'
            if name=='wrong_stage':
                last['Stage']='another'
            if name=='missing':
                batch.pop()
            if name=='conflict':
                batch.append(last | {'RecordId':key+'-extra'})
            if name=='reused_record':
                last['RecordId'] = first['RecordId']
            if name.startswith(('split_', 'blank_')):
                mode, field = name.split('_')
                last[{'scope':'Scope','device':'Device','link':'LinkId','record':'RecordId'}[field]] = (
                    'other' if mode=='split' else '')
            if name=='zero_time':
                first['EventMs']=0
            if name in accepted:
                labels[rid].append(dict(Scope='unit', Device='test-node', LinkId=key,
                    TimeGenerated=iso(max(r['EventMs'] for r in batch)),
                    SourceRecords=sorted(r['RecordId'] for r in batch),
                    **{r['Stage'].capitalize()+'Ms': r['EventMs'] for r in batch}))
            if name=='duplicate':
                batch.append(first.copy())
            rows.extend(reversed(batch))
    return rows, labels, names



def inputs(schema, rows):
    fields = ', '.join(f'{key}:{typ}' for key, typ in schema.items())
    def render(kind, val):
        if kind == 'datetime':
            return 'datetime(null)' if val is None else 'datetime('+val+')'
        return json.dumps(val)
    body = ',\n'.join(', '.join(render(kind,r[k]) for k,kind in schema.items()) for r in rows)
    def esfield(key):
        return '@timestamp' if key=='TimeGenerated' else key
    props = {esfield(k): {'type': {'datetime':'date','long':'long','string':'keyword'}[v]}
             for k,v in schema.items()}
    bulk=[]
    for i,r in enumerate(rows):
        check(set(r)==set(schema), 'Unexpected input schema')
        doc = {esfield(k):v for k,v in r.items()}
        pair = [json.dumps({'create': {'_id': str(i)}}), json.dumps(doc)]
        check(json.loads(pair[1])==doc, 'Changed bulk row')
        bulk.extend(pair)
    return fields,body,({'dynamic':'strict', 'properties':props}, ('\n'.join(bulk)+'\n').encode())


def verify(rows, expected):
    def canonical(row):
        check(row.keys()==expected[0].keys(), 'Unexpected columns')
        values = []
        for field in sorted(row):
            val=row[field]
            if field in ('TimeGenerated','@timestamp'):
                check(type(val) is str, 'Missing time')
                val=datetime.fromisoformat(val.replace("Z","+00:00"))
                check(val.utcoffset()==timedelta(0), 'UTC clock required')
            if field=='SourceRecords':
                if isinstance(val,str):
                    val=json.loads(val)
                check(type(val) is list and all(type(x) is str for x in val), 'Source IDs missing')
                val=tuple(sorted(val))
            values.append((field,type(val),val))
        return tuple(values)
    check(Counter(map(canonical,rows))==Counter(map(canonical,expected)),
          'Unexpected identity, evidence, time or multiplicity')


def exercise(expected):
    verify(expected[::-1],expected)
    row=expected[0]
    if 'SourceRecords' in row:
        verify([r | {'SourceRecords':json.dumps(r['SourceRecords'][::-1])} for r in expected],expected)
    bad = [expected[:-1], expected+[row], [dict(row, Unknown=True)]+expected[1:]]
    for field in row:
        wrong = [] if field=='SourceRecords' else None
        bad.append([row | {field:wrong}]+expected[1:])
    for trial in bad:
        try:
            verify(trial,expected)
        except ValueError:
            continue
        raise RuntimeError('Comparator failed to reject altered result')
    return len(bad)



def prepare(repo):
    schemas={t:{key: ('datetime' if key=='TimeGenerated' else 'long' if key in
        ('SourceLine','ServerPort','StatusCode','EventMs') else 'string') for key in fields.split()}
        for t,fields in FIELDS.items()}
    network,select,a_names=network_cases()
    events,groups,c_names=correlation_cases()
    data={'kql':{},'esql':{}}
    plan={'status':'Synthetic expectations only. No engines contacted.',
          'cases':{'network':a_names,**c_names}, 'counts':{}, 'input_sha256':{},
          'row_ids':select,'mapping':{},'sha256':{},'expected':{},'rejected_output_mutations':0}
    for table,rows in ((NETWORK,network),(EVIDENCE,events)):
        schema=schemas[table]
        check(list(schema)==FIELDS[table].split(), 'Unexpected field order')
        columns,body,packed=inputs(schema,rows)
        decl=f'let {table} = datatable({columns})[\n{body}\n];\n'
        data['kql'][table]=decl
        data['esql'][STREAM[table]]=packed
        plan['mapping'][STREAM[table]]=packed[0]
        plan['counts'][table]=len(rows)
        plan['input_sha256'][table]=dict(datatable=sha256(decl.encode()).hexdigest(),
                                         bulk=sha256(packed[1]).hexdigest())
    queries={}
    for rid in NET + COR:
        table = NETWORK if rid in NET else EVIDENCE
        location=repo/('06-network-detection/detections' if rid in NET else 'reviews/03')/rid
        wanted=plan['expected'][rid]={}
        if rid in NET:
            wanted['kql']=[{k:network[i][k] for k in NOUT} for i in select[rid]]
            wanted['esql']=[{**{k:network[i][k] for k in NOUT[1:]}, '@timestamp':network[i]['TimeGenerated'],
                             '_index':STREAM[NETWORK], '_id':str(i)} for i in select[rid]]
        else:
            wanted['kql']=wanted['esql']=groups[rid]
        queries[rid]={}
        plan['sha256'][rid]={}
        for engine, filename in [('kql','sentinel.kql'),('esql','elastic.esql')]:
            raw=(location/filename).read_bytes()
            digest=sha256(raw).hexdigest()
            plan['sha256'][rid][filename]=digest
            sql=raw.decode()
            target='\n'+table+'\n' if engine=='kql' else 'FROM '+STREAM[table]+'-*'
            check(sql.count(target)==1,'Unexpected query source')
            queries[rid][engine]=sql
            plan['rejected_output_mutations']+=exercise(wanted[engine])
    return plan,data,queries


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    modes=parser.add_mutually_exclusive_group(required=True)
    modes.add_argument('--dry-run',action='store_true')
    modes.add_argument('--engine',choices=('kql','esql'))
    parser.add_argument('--confirm-disposable',action='store_true')
    parser.add_argument('--repo',type=Path,default=ROOT,help='Trusted checkout for dry runs only')
    args=parser.parse_args()
    if args.engine and (not args.confirm_disposable or args.repo.resolve()!=ROOT):
        parser.error('Use --confirm-disposable only for a dedicated fresh loopback lab and this checkout')
    with patch('socket.socket',side_effect=AssertionError('Offline preparation')):
        plan,data,queries=prepare(args.repo.resolve())
    text=json.dumps(plan,indent=2,sort_keys=True)+'\n'
    if args.dry_run:
        print(text,end='')
        return
    check((HERE/'plan.json').read_text()==text,'Review changes in fixture plan')
    sys.path.insert(0,str(ROOT/'validation/engine/native'))
    from local_lab import Elastic,Kusto
    is_kql=args.engine=='kql'
    lab=Kusto() if is_kql else Elastic()
    counts=plan['counts'] if is_kql else {STREAM[t]:n for t,n in plan['counts'].items()}
    lab.prepare(data[args.engine], counts)
    verified={}
    for rid,variants in queries.items():
        table=NETWORK if rid in NET else EVIDENCE
        sql=variants[args.engine]
        expected=plan['expected'][rid][args.engine]
        if is_kql:
            sql=data['kql'][table]+sql
        else:
            stream=STREAM[table]
            aliases=[alias for alias in lab.owned if alias.startswith('logs-'+stream+'-artex')]
            check(len(aliases)==1,'Unexpected fixture alias')
            alias=aliases[0]
            sql=sql.replace('FROM '+stream+'-*','FROM '+alias)
            if table==NETWORK:
                expected=[r | {'_index':lab.owned[alias]} for r in expected]
        observed=lab.query(sql)
        verify(observed,expected)
        verified[rid]={'expected':expected,'observed':observed}
    print(json.dumps(dict(engine=args.engine,sha256=plan['sha256'],results=verified), indent=2))


if __name__=='__main__':
    main()

