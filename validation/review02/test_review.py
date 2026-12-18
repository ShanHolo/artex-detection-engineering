"""Review 02 offline controls. Python 3.11+ and PyYAML 6. No service access.

SQL models cover the two exact query shapes here. The strict Sigma adapter
requires case-preserving keyword fields, scoped identities, whole candidates,
full evidence checks, strict event spans and same-clock order. This module
does not run native Kusto, Elasticsearch, a Sigma backend or an alert service.
"""
from argparse import ArgumentParser
from collections import defaultdict
from contextlib import closing
from hashlib import sha256
from pathlib import Path
import json
import re
import sqlite3

import yaml


KEY = ('Scope', 'Device', 'LinkId')
FIELDS = (*KEY, 'Stream', 'Stage', 'RecordId', 'EventMs')
PLANS = {
    '008': ('podvolume', ('create', 'binding', 'mount'), 2_000, 'temporal'),
    '009': ('nodevault', ('signin', 'denied'), 300_000, 'temporal_ordered'),
}


def require(value, message):
    if not value:
        raise ValueError(message)


def valid(r):
    # Reject non-scalar keys before any per-language field mapping.
    return (all(isinstance(r.get(k), str) and r[k].strip() for k in FIELDS[:-1])
            and type(r.get('EventMs')) is int and 0 < r['EventMs'] < 253402300800000)


def mapped(rows, plan):
    stream, stages, width, order = plan
    grouped = defaultdict(set)
    for r in rows:
        if valid(r) and r['Stream'] == stream and r['Stage'] in stages:
            grouped[tuple(r[k] for k in KEY)].add((r['Stage'], r['EventMs'], r['RecordId']))
    result = {}
    for key, items in grouped.items():
        by_stage = {stage: (ms, rid) for stage, ms, rid in items}
        if len(items) != len(stages) or set(by_stage) != set(stages):
            continue
        times, ids = zip(*(by_stage[s] for s in stages))
        if len(set(ids)) != len(stages) or max(times)-min(times) >= width:
            continue
        # The API create and binding share a clock. Do not order the host clock.
        ordered = times if order == 'temporal_ordered' else times[:2]
        if all(a < b for a, b in zip(ordered, ordered[1:])):
            result[key] = (max(times), times, tuple(sorted(ids)))
    return result


def evaluate(rows, num):
    """Return unique (Scope, Device, LinkId) keys for '008' or '009'."""
    return set(mapped(rows, PLANS[num]))


def sigma_plan(path):
    docs = list(yaml.safe_load_all(path.read_text(encoding='utf-8')))
    relation = docs.pop()['correlation']
    require(set(relation) == {'type', 'rules', 'group-by', 'timespan'}, 'Unexpected correlation term')
    require(tuple(relation['group-by']) == KEY, 'Sigma grouping drift')
    by_name = {d['name']: d for d in docs}
    require(len(docs) == len(by_name) == len(relation['rules']) and
            set(by_name) == set(relation['rules']), 'Unresolved or duplicate Sigma selectors')
    streams, stages = set(), []
    for name in relation['rules']:
        doc = by_name[name]
        require(doc['logsource'] == {'product': 'artex', 'service': 'evidence'}, 'Sigma source')
        det = doc['detection']
        require(set(det) == {'selection', 'condition'} and det['condition'] == 'selection'
                and set(det['selection']) == {'Stream', 'Stage'}, 'Unsupported Sigma selection')
        streams.add(det['selection']['Stream'])
        stages.append(det['selection']['Stage'])
    require(len(streams) == 1, 'Mixed streams')
    value = relation['timespan']
    width = int(value[:-1]) * {'m': 60_000, 's': 1000}[value[-1]]
    return streams.pop(), tuple(stages), width, relation['type']


def read_query(path, num):
    """Recognize only this audited grammar. Fail closed if any operator changes."""
    contents = path.read_text(encoding='utf-8')
    no_comments = '\n'.join(line for line in contents.splitlines() if not line.lstrip().startswith('//'))
    query = ' '.join(no_comments.split())
    kql = path.suffix == '.kql'
    stream, stages, width, _ = PLANS[num]
    n = len(stages)
    fields = [s.title()+'Ms' for s in stages]
    keys = ', '.join(KEY)
    cols = keys+', Stage, EventMs, RecordId'
    values = ', '.join(json.dumps(s) for s in stages)
    checks = (' and ' if kql else ' AND ').join(f'{x} > 0' for x in fields)
    before = fields[0] + ' < ' + fields[1]
    result = keys + ', ' + ', '.join(fields) + ', SourceRecords'
    if kql:
        nonempty = ' and '.join('isnotempty('+f+')' for f in (*KEY, 'RecordId'))
        minima = ', '.join(f'{f} = minif(EventMs, Stage == "{s}")' for f,s in zip(fields,stages))
        expect = (
            f'ArtexEvidence_CL | where Stream == "{stream}" and Stage in ({values}) '
            f'| where {nonempty} and EventMs > 0 | distinct {cols} '
            f'| summarize StageRows = count(), SourceRecords = make_set(RecordId, 4), '
            f'FirstMs = min(EventMs), LastMs = max(EventMs), {minima} by {keys} '
            f'| where StageRows == {n} and array_length(SourceRecords) == {n} '
            f'| where {checks} and {before} and LastMs - FirstMs < {width} '
            f'| project TimeGenerated = unixtime_milliseconds_todatetime(LastMs), {result}')
        dedup = 'SELECT DISTINCT '+cols+' FROM filtered'
        project = ', '.join(f'MIN(CASE WHEN Stage=? THEN EventMs END) AS {f}' for f in fields)
    else:
        nonempty = ' AND '.join(f'{f} != ""' for f in (*KEY, 'RecordId'))
        minima = ', '.join(f'{f} = MIN(EventMs) WHERE Stage == "{s}"' for f,s in zip(fields,stages))
        expect = (
            f'FROM artex-evidence-* | WHERE Stream == "{stream}" AND Stage IN ({values}) '
            f'| WHERE {nonempty} AND EventMs > 0 | STATS Copies = COUNT(*) BY {cols} '
            f'| STATS StageRows = COUNT(*), SourceRecords = VALUES(RecordId), '
            f'FirstMs = MIN(EventMs), LastMs = MAX(EventMs), {minima} BY {keys} '
            f'| WHERE StageRows == {n} AND MV_COUNT(SourceRecords) == {n} '
            f'| WHERE {checks} AND {before} AND LastMs - FirstMs < {width} '
            f'| EVAL TimeGenerated = TO_DATETIME(LastMs) | KEEP TimeGenerated, {result} | LIMIT 10000')
        dedup = 'SELECT '+cols+',COUNT(*) AS Copies FROM filtered GROUP BY '+cols
        project = ', '.join(f'MIN(EventMs) FILTER(WHERE Stage=?) AS {f}' for f in fields)
    require(query == expect, 'Recheck the SQL model for '+str(path))
    # make_set(RecordId,4) and VALUES are equivalent for groups with n<=3 rows.
    predicates = ' AND '.join(f"{k} != ''" for k in (*KEY, 'RecordId'))
    sql = f"""
    WITH filtered AS (SELECT * FROM evidence WHERE Stream=? AND Stage IN ({','.join('?'*n)})
                      AND {predicates} AND EventMs>0),
    collapsed AS ({dedup}),
    grouped AS (
        SELECT {keys}, MAX(EventMs) AS LastMs, MIN(EventMs) AS FirstMs, {project},
               COUNT(*) AS StageRows, COUNT(DISTINCT RecordId) AS Ids,
               json_group_array(DISTINCT RecordId) AS SourceRecords
        FROM collapsed GROUP BY {keys}
    )
    SELECT {keys}, LastMs, {', '.join(fields)}, SourceRecords FROM grouped
    WHERE StageRows=? AND Ids=? AND {checks} AND {before} AND LastMs - FirstMs < ?
    """ + ('' if kql else ' LIMIT 10000')
    return sql, [stream, *stages, *stages, n, n, width]


def query(db, instructions, rows):
    db.execute('DELETE FROM evidence')
    # Field mapping excludes invalid types. Null and empty fields also exercise
    # SQL filters. Keep raw zero and negative clocks to test the predicates.
    def project(r):
        for f in FIELDS[:-1]:
            v = r.get(f)
            yield v if isinstance(v, str) and (not v or v.strip()) else None
        clock = r.get('EventMs')
        yield clock if type(clock) is int and clock < 253402300800000 else None
    db.executemany('INSERT INTO evidence VALUES (?,?,?,?,?,?,?)', (tuple(project(r)) for r in rows))
    result = {}
    for row in db.execute(*instructions):
        key = row[:3]
        require(key not in result, 'Duplicate output key')
        result[key] = row[3], row[4:-1], tuple(sorted(json.loads(row[-1])))
    return result


def scenario(num, times=None):
    stream, stages, _, _ = PLANS[num]
    times = times or ([100, 120, -270] if num == '008' else [100, 275])
    return [dict(Scope='cluster-A', Device='node', LinkId='group', Stream=stream,
                 Stage=s, RecordId='id-'+s, EventMs=1_800_000_000_000+t)
            for s,t in zip(stages, times, strict=True)]


def expected(*groups):
    return {tuple(g[0][k] for k in KEY): (
        max(r['EventMs'] for r in g), tuple(r['EventMs'] for r in g),
        tuple(sorted(r['RecordId'] for r in g))) for g in groups}


def cases(num):
    base = scenario(num)
    want = expected(base)
    stream, stages, w, _ = PLANS[num]

    def replace(i, **delta):
        out = list(base)
        out[i] = out[i] | delta
        return out

    yield 'observed_shape', base, want
    yield 'authorized_workload_or_policy_test', base, want
    yield 'out_of_order_delivery', base[::-1], want
    yield 'late_first_stage', base[1:] + base[:1], want
    yield 'exact_replays', base * 3, want
    yield 'empty', [], {}
    yield 'wrong_stream', replace(0, Stream='elsewhere'), {}
    yield 'stream_case', replace(0, Stream=stream.upper()), {}
    yield 'stage_case', replace(0, Stage=stages[0].upper()), {}
    yield 'unknown_extra_stage', base+[base[0] | {'Stage':'unrelated'}], want
    yield 'unrelated_stream', base+[base[0] | {'Stream':'other'}], want
    yield 'same_record_two_stages', replace(1, RecordId=base[0]['RecordId']), {}
    yield 'same_record_two_clocks', base+[base[1] | {'EventMs':base[1]['EventMs']+1}], {}
    yield 'duplicate_plus_missing', base[1:]+[base[1] | {'RecordId':'extra'}], {}
    yield 'distant_conflict', base+[base[1] | {'EventMs':base[1]['EventMs']+w+10, 'RecordId':'extra'}], {}
    yield 'extra_null_record', base+[base[1] | {'RecordId':None}], want
    yield 'extra_zero_clock', base+[base[1] | {'EventMs':0}], want
    yield 'one_complete_one_partial', base+[base[1] | {'LinkId':'second'}], want
    for f in KEY:
        other = [r | {f:'second'} for r in base]
        yield 'isolated_'+f, [r for pair in zip(base, other) for r in pair], expected(base, other)
        yield 'split_'+f, replace(1, **{f:'second'}), {}
    for f in FIELDS:
        for label, x in [('null',None),('array',['x']),('empty',''),('blank',' ')]:
            yield label+'_'+f, replace(1, **{f:x}), {}
        yield 'absent_'+f, [base[0],{k:v for k,v in base[1].items() if k!=f}]+base[2:], {}
    for i, stage in enumerate(stages):
        yield 'missing_'+stage, base[:i]+base[i+1:], {}
        yield 'conflict_'+stage, base+[base[i] | {'RecordId':'another'}], {}
    for k,v in [('bool',True),('zero',0),('negative',-1),('float',5.0),('typed_string','1000')]:
        yield 'clock_'+k, replace(0,EventMs=v), {}
    for k,t in [('span_min',1),('span_minus_one',w-1),('span_exact',w),('span_plus_one',w+1),
                ('tied',0),('reverse',-1)]:
        rows=scenario(num,[0,t,0] if num=='008' else [0,t])
        yield k,rows,expected(rows) if k in ('span_min','span_minus_one') else {}
    crossing=scenario(num,[-1,1,2] if num=='008' else [-1,1])
    yield 'fixed_boundary_crossing',crossing,expected(crossing)
    if num=='008':
        for k,last,ok in [('early_host_limit',-1980,False),('early_host_inside',-1979,True),
                          ('host_at_binding',20,True),('host_after',300,True),
                          ('host_between',7,True),('host_too_late',2000,False)]:
            rows=scenario(num,[0,20,last])
            yield k,rows,expected(rows) if ok else {}


def run(repo,num):
    folder=repo/'reviews'/'02'/('AOF-COR-'+num)
    files=['sentinel.kql','elastic.esql','sigma.yml']
    plan=sigma_plan(folder/'sigma.yml')
    require(plan==PLANS[num], 'Sigma contract drift')
    models={name:read_query(folder/name,num) for name in files[:2]}
    labels={}
    with closing(sqlite3.connect(':memory:')) as db:
        db.execute('PRAGMA temp_store=MEMORY')
        db.execute('CREATE TABLE evidence('+','.join(FIELDS)+')')
        def check(name,rows,want):
            for filename,model in models.items():
                require(query(db,model,rows)==want, f'{num}/{name} {filename} discrepancy')
            require(mapped(rows,plan)==want and evaluate(rows,num)==set(want),num+'/'+name+' Sigma mismatch')
        for name,rows,want in cases(num):
            require(name not in labels, 'Duplicate label')
            check(name,rows,want)
            labels[name] = len(want)
        # One held-back stage. A full-context revisit updates only one logical case.
        # This is an in-memory replay control, not a notification or SIEM simulation.
        group=scenario(num)
        want=expected(group)
        state={}
        deliveries=[]
        for i, batch in enumerate((group[1:],group[::-1],group*2,group)):
            target=want if i else {}
            check(f'revisit-{i}',batch,target)
            out=mapped(batch,plan)
            deliveries.append(len(set(out)-set(state)))
            state.update(out)
        require(deliveries==[0,1,0,0] and state==want,'Replay state')
        # Rolling vs. a deliberately fixed benchmark. Split each stage by UTC bin.
        crossing=next(r for k,r,w in cases(num) if k=='fixed_boundary_crossing')
        chunks=defaultdict(list)
        for row in crossing:
            chunks[row['EventMs']//plan[2]].append(row)
        require(len(chunks)==2,'Expected two bins')
        for chunk in chunks.values():
            check('fixed',chunk,{})
    return dict(sha256={p:sha256((folder/p).read_bytes()).hexdigest() for p in files},
                cases=len(labels), with_groups=sum(bool(v) for v in labels.values()),
                without_groups=sum(not v for v in labels.values()), discrepancies=0,
                authorized_positive_controls=1, new_keys_per_revisit=deliveries,
                boundary_control={'rolling_groups':1,'fixed_groups':0}, expected_groups=labels)


def main():
    parser=ArgumentParser(description=__doc__)
    parser.add_argument('--repo',type=Path,required=True)
    args=parser.parse_args()
    result={k:run(args.repo.resolve(),k) for k in PLANS}
    print(json.dumps(dict(method='Offline SQLite models of checked KQL and ES|QL operators plus a YAML-driven Sigma adapter on normalized synthetic facts. No native engine or alert delivery.',
                          cases=sum(v['cases'] for v in result.values()), rules=result),indent=2))


if __name__=='__main__':
    main()

