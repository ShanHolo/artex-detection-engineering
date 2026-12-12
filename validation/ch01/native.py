"""One-off verification. All cases here are synthetic, local to the job."""
import ast
from collections import Counter
import datetime as dt
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
CHAPTER = Path('01-web-application-detection')


def fixture():
    # Reuse the 26 *inputs* and labels from the reviewed replay, never its evaluator.
    suite = next(n for n in ast.parse((CHAPTER/'replay.py').read_text()).body
                 if isinstance(n, ast.FunctionDef) and n.name == 'tests')
    def literal(name):
        return ast.literal_eval(next(n.value for n in suite.body
                          if isinstance(n, ast.Assign) and n.targets[0].id == name))
    cases, groups = literal('cases'), literal('groups')
    assert (len(cases), len(groups)) == (18, 8)
    cases += [('GET','/backups/test.BaK',200,1), ('PoSt','/x/Uploads/abc.ashX',200,3),
              ('POST','/x/uploads2/demo.ashx',200,0), ('GET','/backupsX/abc.sql',200,0)]
    groups += [([(1000,'case','10:00:30','post')],1),
               ([(1000,'west','10:00:30','POST'),(1001,'east','10:00:30','POST')],2),
               ([(1001,'utc','10:00:59','POST'),(1000,'utc','10:01:00','POST')],2)]
    rows = []
    want = {1:[], 2:[], 3:[]}
    def add(t,h,m,p,s,number,repeat=1):
        row = dict(TimeGenerated=t,Computer=h,csMethod=m,csUriStem=p,
                   scStatus=None if s is None else str(s),scBytes=number,
                   MinuteUTC=t[:16]+':00Z')
        rows.extend([row]*repeat)
    for i,(m,p,s,w) in enumerate(cases,1):
        host = f'test-{i:02d}'
        add(f'2026-01-01T00:00:{i:02d}Z',host,m,p,s,i)
        if w: want[w].append(host)
    # Distinct dates isolate the independent aggregation scenarios.
    for i, (batch,expected) in enumerate(groups,1):
        for n,h,t,m in batch:
            time = f'2026-02-{i:02d}T{t}Z'
            add(time,h,m,'/',200,10,n)
        labels={2:[('a','10:00',1000)],3:[('a','10:00',1001)],
                9:[('case','10:00',1000)],10:[('west','10:00',1000),('east','10:00',1001)],
                11:[('utc','10:00',1001),('utc','10:01',1000)]}.get(i,[])
        assert len(labels)==expected
        want[2].extend((h,f'2026-02-{i:02d}T{m}',n) for h,m,n in labels)
    return rows, want


def verify(result,engine,i,want):
    host='Computer' if engine=='kql' else 'host.name'
    if i!=2:
        got=[r[host] for r in result]
    else:
        def key(r):
            t=r['TimeGenerated'] if 'TimeGenerated' in r else r['MinuteUTC']
            t=dt.datetime.fromisoformat(t.replace('Z','+00:00')).astimezone(dt.timezone.utc)
            assert t.second==0 and t.microsecond==0
            return r[host],t.strftime('%Y-%m-%dT%H:%M'),int(r.get('Requests',r.get('event_count')))
        got=[key(r) for r in result]
    missing=list((Counter(want[i])-Counter(got)).elements())
    extra=list((Counter(got)-Counter(want[i])).elements())
    return missing,extra


def queries(engine):
    conv=json.loads((HERE/'converted.json').read_text())
    for i in [1,2,3]:
        file='sentinel.kql' if engine=='kql' else 'elastic.esql'
        q=(CHAPTER/'detections'/f'AOF-WEB-{i:03d}'/file).read_text().strip()
        yield 'original',i,q
        if engine=='kql':
            if i==2:
                # The pinned backend cannot convert event_count. This adapter is manual.
                yield 'manual-correlation',i,('W3CIISLog | where '+conv['kql2_base']+
                    ' and isnotempty(Computer) | summarize Requests=count() by Computer, MinuteUTC'
                    ' | where Requests >= 1000')
            else:
                yield 'sigma-mapped',i,'W3CIISLog | where '+conv[f'kql{i}']
        else:
            generated=conv[f'esql{i}']
            yield 'sigma-mapped',i,generated
            if i!=2:
                dedup=q.replace('FROM logs-iis.access-*','FROM logs-iis.access-* METADATA _id')
                yield 'id-preserved',i,dedup.replace('| KEEP @timestamp','| KEEP _id, @timestamp')
            # Keep the converted predicate and aggregation intact. Adapt the input.
            prep=' | eval http.request.method=to_upper(http.request.method)'
            if i==2:
                prep+=' | where host.name is not null and host.name != ""'
            else:
                prep+=' | eval url.path=to_lower(url.path)'
            yield 'sigma-normalized',i,generated.replace(' | where ',prep+' | where ',1)


def run(engine):
    rows,want=fixture()
    if engine=='esql':
        from elastic_lab import ElasticLab
        lab=ElasticLab(rows)
        print('Elastic version',lab.version)
    else:
        from kusto_lab import KustoLab
        lab=KustoLab(rows)
    print('Synthetic rows',len(rows),'expected counts',[len(want[i]) for i in (1,2,3)])
    failed=False
    for mode,i,query in queries(engine):
        label=f'{engine} {mode} AOF-WEB-{i:03d}'
        try:
            result=lab.query(query)
            missing,extra=verify(result,engine,i,want)
            if mode=='id-preserved':
                assert len({r['_id'] for r in result if r.get('_id')})==len(result)
            if missing or extra:
                print('DIFF',label,'rows',len(result),'missing',missing,'extra',extra)
                if not (engine=='esql' and mode=='sigma-mapped'):
                    failed=True
            else:
                print('PASS',label,'rows',len(result))
        except Exception as exc:
            print('ERROR',label,str(exc)[:1300])
            failed=True
    if failed: raise SystemExit(1)


if __name__=='__main__':
    run(sys.argv[1])
