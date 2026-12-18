"""Synthetic fixtures for the four Kubernetes rules and two Review 02 correlations."""
import argparse
from collections import Counter
from datetime import datetime, timezone, timedelta
from hashlib import sha256
import json
from pathlib import Path
import sys
import sqlite3
import runpy
from contextlib import closing
from unittest.mock import patch

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
BASE = 1768478699900  # just before an aligned UTC minute
AUDIT, EVIDENCE = 'ArtexKubeAudit_CL', 'ArtexEvidence_CL'
STREAM = {AUDIT: 'artex-kube-audit', EVIDENCE: 'artex-evidence'}
FIELDS = {
    AUDIT: 'TimeGenerated ClusterKey AuditId Stage Verb Resource Subresource NamespaceScope '
           'ObjectNamespace ActorKind Actor ResultCode SecretMount RequestMode SourceLine',
    EVIDENCE: 'Scope Device LinkId RecordId Stream Stage EventMs',
}
K8S = tuple(f'AOF-K8S-{i:03d}' for i in range(1, 5))
COR = ('AOF-COR-008', 'AOF-COR-009')
KOUT = 'TimeGenerated ClusterKey AuditId Actor ObjectNamespace Verb ResultCode SourceLine'.split()


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def iso(ms):
    return (EPOCH + timedelta(milliseconds=ms)).isoformat(timespec='milliseconds').replace('+00:00', 'Z')


def audit_cases():
    """Each label is declared independently, including intentional cross-rule hits."""
    rows, labels, names = [], {rid: [] for rid in K8S}, []
    base = dict(ClusterKey='alpha', Stage='ResponseComplete', Verb='get', Resource='secrets',
                Subresource='root', NamespaceScope='namespaced', ObjectNamespace='shop',
                ActorKind='serviceaccount', Actor='system:serviceaccount:shop:deploy',
                ResultCode=200, SecretMount='unknown', RequestMode='live')
    denied = dict(base, ResultCode=403)
    cluster = dict(base, Verb='list', ObjectNamespace='', NamespaceScope='cluster',
                   ActorKind='authenticated', Actor='lab-reviewer')
    pod = dict(base, Resource='pods', Verb='create', ResultCode=201, SecretMount='declared')

    def add(name, row, hits=(), **changes):
        i = len(rows)
        rec = dict(row, AuditId='audit-'+str(i), SourceLine=i+1, TimeGenerated=iso(BASE+i))
        rec.update(changes)
        rows.append(rec)
        names.append(name)
        for hit in hits:
            labels[K8S[hit-1]].append(i)

    add('service account get', base, (1,))
    add('approved namespaced inventory', base, (1,), Verb='list')
    add('same audit ID in another cluster', base, (1,), AuditId='audit-0', ClusterKey='beta')
    add('approved permission check', denied, (2,))
    add('forbidden list', denied, (2,), Verb='list')
    add('forbidden cluster list', denied, (2,), Verb='list', NamespaceScope='cluster', ObjectNamespace='')
    add('approved platform inventory', cluster, (3,))
    add('service account cluster list', cluster, (1, 3), ActorKind='serviceaccount', Actor=base['Actor'])
    add('approved workload', pod, (4,))
    add('separate pod creation', pod, (4,), ObjectNamespace='lab')
    add('unrelated object', base, Resource='configmaps')
    add('not found', base, ResultCode=404)
    add('unauthenticated', denied, ResultCode=401)
    add('list limited to namespace', cluster, NamespaceScope='namespaced', ObjectNamespace='shop')
    add('user get', cluster, Verb='get')
    add('anonymous list', cluster, ActorKind='anonymous', Actor='system:anonymous')
    add('no mounted Secret', pod, SecretMount='absent')
    add('unknown mount', pod, SecretMount='unknown')
    add('pod creation rejected', pod, ResultCode=403)
    add('update with mount', pod, Verb='update')
    add('pod with wrong scope', pod, NamespaceScope='cluster')
    add('case sensitivity', base, Resource='Secrets')
    for i, template in enumerate((base, denied, cluster, pod), 1):
        for label, change in (
                ('wrong resource', dict(Resource='jobs')),
                ('open stage', dict(Stage='ResponseStarted')),
                ('dry run', dict(RequestMode='dryrun')),
                ('subresource', dict(Subresource='status')),
                ('blank scope', dict(ClusterKey='')),
                ('blank request', dict(AuditId='')),
                ('blank actor', dict(Actor='')),
                ('zero source line', dict(SourceLine=0)),
                ('null timestamp', dict(TimeGenerated=None)),
                ('unrelated verb', dict(Verb='watch')),
                ('wrong actor kind', dict(ActorKind='other'))):
            add(f'K8S-{i:03d} {label}', template, **change)
    # The audit adapter canonicalizes a redelivery before either native engine.
    canonical = {}
    for i, row in enumerate(rows + [rows[0].copy()]):
        key = row['ClusterKey'], row['AuditId']
        if not all(key):
            key = ('malformed', i)  # Deliberately pass each invalid row to the engine filter.
        check(canonical.setdefault(key, row) == row, 'Conflicting audit identity')
    check(list(canonical.values()) == rows, 'Audit redelivery changed the batch')
    return rows, labels, names


def correlation_cases():
    rows, labels, names = [], {rid: [] for rid in COR}, {}
    for rid, stream, stages, width in (
            (COR[0], 'podvolume', ('create','binding','mount'), 2000),
            (COR[1], 'nodevault', ('signin','denied'), 300000)):
        accepted = {'approved', 'within', 'duplicate', 'across_bucket'}
        cases = ['approved','within','duplicate','across_bucket','boundary','outside','tie',
                 'reversed','wrong_stream','missing','conflict','reused_record','split_scope',
                 'split_device','split_link','blank_scope','blank_device','blank_link',
                 'blank_record','zero_time','wrong_stage']
        if rid == COR[0]:
            cases += ['mount_before_create','early_mount_at_boundary','mount_tied_with_binding']
            accepted.update(('mount_before_create','mount_tied_with_binding'))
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
            if name=='mount_before_create':
                last['EventMs'] = BASE - 375
            if name=='mount_tied_with_binding':
                last['EventMs'] = second['EventMs']
            if name=='early_mount_at_boundary':
                last['EventMs'] = second['EventMs'] - width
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
                val=datetime.fromisoformat(val)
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



def cross_check(repo, audit, select, events, groups):
    # Independent adapters, in-memory SQL models and literal KQL/ES|QL/Sigma checks only.
    util = runpy.run_path(str(repo/'validation/ch05/replay.py'))
    terms = util['predicates']()
    actual = {k: [] for k in K8S}
    for i, row in enumerate(audit):
        if not (row['Actor'] and row['ClusterKey'] and row['AuditId']
                and row['TimeGenerated'] and row['SourceLine'] > 0):
            continue
        for n in util['evaluate'](row, terms):
            actual[K8S[n - 1]].append(i)
    check(actual == select, 'Independent Kubernetes labels disagree')
    review = runpy.run_path(str(repo/'validation/review02/test_review.py'))
    with closing(sqlite3.connect(':memory:')) as db:
        db.execute('PRAGMA temp_store=MEMORY')
        db.execute('CREATE TABLE evidence('+','.join(review['FIELDS'])+')')
        for rid, labels in groups.items():
            folder = repo/'reviews/02'/rid
            spec = review['sigma_plan'](folder/'sigma.yml')
            expected = {}
            for r in labels:
                key = tuple(r[k] for k in review['KEY'])
                times = tuple(r[s.capitalize()+'Ms'] for s in spec[1])
                expected[key] = (max(times), times, tuple(r['SourceRecords']))
            check(review['mapped'](events, spec) == expected, 'Sigma adapter differs')
            for fname in ('sentinel.kql','elastic.esql'):
                model = review['read_query'](folder/fname, rid[-3:])
                check(review['query'](db, model, events) == expected, 'SQL model differs')


def prepare(repo):
    report=json.loads((repo/'validation/ch05/engine/results.json').read_bytes())
    schemas=report['kql']['schemas']
    audit,select,a_names=audit_cases()
    events,groups,c_names=correlation_cases()
    cross_check(repo, audit, select, events, groups)
    data={'kql':{},'esql':{}}
    plan={'status':'Synthetic expectations only. No engines contacted.',
          'cases':{'audit':a_names,**c_names}, 'counts':{}, 'input_sha256':{},
          'row_ids':select,'mapping':{},'sha256':{},'expected':{},'rejected_output_mutations':0}
    for table,rows in ((AUDIT,audit),(EVIDENCE,events)):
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
    for rid in K8S + COR:
        table = AUDIT if rid in K8S else EVIDENCE
        location=repo/('05-kubernetes-detection/detections' if rid in K8S else 'reviews/02')/rid
        wanted=plan['expected'][rid]={}
        if rid in K8S:
            wanted['kql']=[{k:audit[i][k] for k in KOUT} for i in select[rid]]
            wanted['esql']=[{**{k:audit[i][k] for k in KOUT[1:]}, '@timestamp':audit[i]['TimeGenerated'],
                             '_index':STREAM[AUDIT], '_id':str(i)} for i in select[rid]]
        else:
            wanted['kql']=wanted['esql']=groups[rid]
        check(set(wanted['kql'][0])==set(report['kql']['outputs'][rid]), 'KQL output schema drift')
        queries[rid]={}
        plan['sha256'][rid]={}
        for engine, filename in [('kql','sentinel.kql'),('esql','elastic.esql')]:
            raw=(location/filename).read_bytes()
            digest=sha256(raw).hexdigest()
            check(digest==report['sha256'][rid][filename], 'Check updated query '+rid)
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
        table=AUDIT if rid in K8S else EVIDENCE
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
            if table==AUDIT:
                expected=[r | {'_index':lab.owned[alias]} for r in expected]
        observed=lab.query(sql)
        verify(observed,expected)
        verified[rid]={'expected':expected,'observed':observed}
    print(json.dumps(dict(engine=args.engine,sha256=plan['sha256'],results=verified), indent=2))


if __name__=='__main__':
    main()

