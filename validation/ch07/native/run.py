"""Synthetic fixtures for the three forensic rules and four Review 04 correlations."""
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
BASE = 1768435199900  # just before an UTC midnight
FORENSICS, EVIDENCE = 'ArtexForensics_CL', 'ArtexEvidence_CL'
STREAM = {FORENSICS: 'artex-forensics', EVIDENCE: 'artex-evidence'}
FIELDS = {
    FORENSICS: 'TimeGenerated Scope Device RecordId Artifact Location ItemKind ContentClass State Reference SourceLine',
    EVIDENCE: 'Scope Device LinkId RecordId Stream Stage EventMs',
}
FOR = tuple(f'AOF-FOR-{i:03d}' for i in range(1, 4))
COR = ('AOF-COR-013', 'AOF-COR-014', 'AOF-COR-015', 'AOF-COR-016')
NOUT = 'TimeGenerated Scope Device RecordId Artifact Reference SourceLine'.split()


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def iso(ms):
    return (EPOCH + timedelta(milliseconds=ms)).isoformat(timespec='milliseconds').replace('+00:00', 'Z')


def forensic_cases():
    rows, labels, names = [], {rid: [] for rid in FOR}, []
    def add(name, row, hit=None, **changes):
        i=len(rows)
        rec=dict(row, RecordId='obs-'+str(i), SourceLine=i+1, TimeGenerated=iso(BASE+i))
        rec.update(changes)
        rows.append(rec)
        names.append(name)
        if hit:
            labels[hit].append(i)
    p=dict(Scope='unit', Device='portal', Artifact='disk', Location='upload',
           ItemKind='handler', ContentClass='aspnet', State='allocated', Reference='mft:10-7')
    a=dict(p, ItemKind='executable', ContentClass='pe', Reference='mft:11-3')
    t=dict(p, Device='app', Artifact='socket', Location='temporary', State='wildcard_listen',
           ItemKind='script', ContentClass='python', Reference='socket:18')
    for rid,row in zip(FOR,(p,a,t),strict=True):
        add('approved '+rid,row,rid)
        add('unrelated observation '+rid,row,rid,Reference='other-reference')
        add('same identifier in another scope '+rid,row,rid,Scope='unit-2',RecordId=rows[-1]['RecordId'])
        add('same identifier on another device '+rid,row,rid,Device='another',RecordId=rows[-1]['RecordId'])
        for label, change in (
                ('wrong source',dict(Artifact='other')),('wrong location',dict(Location='other')),
                ('other kind',dict(ItemKind='text')), ('other content',dict(ContentClass='other')),
                ('wrong state',dict(State='unknown')), ('case',dict(ContentClass=row['ContentClass'].upper())),
                ('blank scope',dict(Scope='')), ('blank host',dict(Device='')),
                ('blank ID',dict(RecordId='')), ('empty pivot',dict(Reference='')),
                ('line',dict(SourceLine=0)), ('null time',dict(TimeGenerated=None))):
            add(label+' '+rid,row,**change)
    add('non-handler reference file',p,ItemKind='document')
    add('renamed text file',a,ContentClass='text')
    add('loopback service',t,State='loopback_listen')
    add('deleted version',p,State='deleted')
    add('marker with no directive',p,ContentClass='text')
    add('interpreter only',t,ItemKind='interpreter')
    return rows, labels, names


def correlation_cases():
    rows, labels, names = [], {rid: [] for rid in COR}, {}
    for rid, stream, stages, width in (
            (COR[0], 'webfile', ('transfer','write','execute'), 300000),
            (COR[1], 'file', ('close','process'), 300000),
            (COR[2], 'linux', ('shell','python','accept'), 60000),
            (COR[3], 'revision', ('initial','latest','snapshot'), 86400000)):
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
        ('SourceLine','EventMs') else 'string') for key in fields.split()}
        for t,fields in FIELDS.items()}
    forensic,select,a_names=forensic_cases()
    events,groups,c_names=correlation_cases()
    data={'kql':{},'esql':{}}
    plan={'status':'Synthetic expectations only. No engines contacted.',
          'cases':{'forensic':a_names,**c_names}, 'counts':{}, 'input_sha256':{},
          'row_ids':select,'mapping':{},'sha256':{},'expected':{},'rejected_output_mutations':0}
    for table,rows in ((FORENSICS,forensic),(EVIDENCE,events)):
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
    for rid in FOR + COR:
        table = FORENSICS if rid in FOR else EVIDENCE
        location=repo/('07-malware-forensic-research/detections' if rid in FOR else 'reviews/04')/rid
        wanted=plan['expected'][rid]={}
        if rid in FOR:
            wanted['kql']=[{k:forensic[i][k] for k in NOUT} for i in select[rid]]
            wanted['esql']=[{**{k:forensic[i][k] for k in NOUT[1:]}, '@timestamp':forensic[i]['TimeGenerated'],
                             '_index':STREAM[FORENSICS], '_id':str(i)} for i in select[rid]]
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
        table=FORENSICS if rid in FOR else EVIDENCE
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
            if table==FORENSICS:
                expected=[r | {'_index':lab.owned[alias]} for r in expected]
        observed=lab.query(sql)
        verify(observed,expected)
        verified[rid]={'expected':expected,'observed':observed}
    print(json.dumps(dict(engine=args.engine,sha256=plan['sha256'],results=verified), indent=2))


if __name__=='__main__':
    main()
