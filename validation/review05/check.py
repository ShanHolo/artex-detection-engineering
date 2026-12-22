"""Normalized evidence model and offline checks. Does not run native query engines."""
from argparse import ArgumentParser
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
import re
import sqlite3
import uuid

import yaml

from fixtures import RULES, build

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
GROUP = ('Scope', 'Device', 'LinkId')
COLS = (*GROUP, 'RecordId', 'Stream', 'Stage', 'EventMs')


def need(test, message):
    if not test:
        raise ValueError(message)


def verify_sources(n, stream, stages, span, ids):
    base = REPO / 'reviews/05' / ('AOF-COR-'+n)
    files = [base / name for name in ['sigma.yml', 'sentinel.kql', 'elastic.esql']]
    *sel, corr = yaml.safe_load_all(files[0].read_text())
    for item in [*sel, corr]:
        ref = uuid.UUID(item['id'])
        need(ref not in ids and item['status'] == 'experimental', 'Invalid or reused UUID')
        ids.add(ref)
    rule = corr['correlation']
    need(rule == {'type':'temporal', 'rules':[s['name'] for s in sel],
                  'group-by':list(GROUP), 'timespan':str(span//1000)+'s'}, 'Sigma contract')
    for s, d in zip(stages, sel, strict=True):
        need(d['detection'] == {'selection':{'Stream':stream,'Stage':s},'condition':'selection'}
             and d['logsource'] == {'product':'artex','service':'evidence'}, 'Sigma selector')
    for path in files[1:]:
        q = path.read_text()
        es = path.suffix == '.esql'
        checks = [f'Stream == "{stream}"', f'StageRows == {len(stages)}',
                  f'LastMs - FirstMs < {span}', 'Scope, Device, LinkId, Stage, EventMs, RecordId',
                  'EventMs > 0', 'TimeGenerated', 'Scope, Device, LinkId',
                  ('MV_COUNT' if es else 'array_length') + f'(SourceRecords) == {len(stages)}']
        checks += [f'{s} != ""' if es else f'isnotempty({s})' for s in (*GROUP,'RecordId')]
        if es:
            checks += ['LIMIT 10000', 'SourceRecords = VALUES(RecordId)']
        names = [s.title()+'Ms' for s in stages]
        for s, name in zip(stages,names):
            checks += [f'{name} > 0', f'{name} = MIN(EventMs) WHERE Stage == "{s}"'
                       if es else f'{name} = minif(EventMs, Stage == "{s}")']
        checks += [f'{a} <= {b}' for a,b in zip(names, names[1:])]
        need(all(c in q for c in checks) and re.findall('Stage == "([a-z]+)"', q)==list(stages),
             'Review query clauses for '+str(path))
    return {f.name:sha256(f.read_bytes()).hexdigest() for f in files}, sel


def select(rows, selectors, span):
    """Apply parsed Sigma stages and enforce the additional grouping requirements."""
    groups = defaultdict(set)
    for r in rows:
        key = tuple(r[k] for k in GROUP)
        if not (all(key) and r['RecordId'] and r['EventMs'] > 0):
            continue
        for pos, item in enumerate(selectors):
            if all(r[k] == v for k,v in item['detection']['selection'].items()):
                groups[key].add((pos,r['EventMs'],r['RecordId']))
    matches = set()
    for key, group in groups.items():
        roles, times, records = zip(*sorted(group))
        if (list(roles) == list(range(len(selectors))) and len(set(records)) == len(roles)
                and sorted(times) == list(times) and times[-1]-times[0] < span):
            matches.add(key)
    return matches


def sql_model(rows, stream, stages, span):
    """An independent relational reference, not a Kusto or Elasticsearch emulator."""
    db = sqlite3.connect(':memory:')
    try:
        db.execute('create table events(Scope,Device,LinkId,RecordId,Stream,Stage,EventMs integer)')
        db.executemany('insert into events values (?,?,?,?,?,?,?)',
                       (tuple(r[k] for k in COLS) for r in rows))
        tests = ['min(case when Stage=? then EventMs end)' for _ in stages]
        sql = """select Scope,Device,LinkId from (
            select distinct * from events where Stream=? and Stage in (""" + ','.join('?'*len(stages)) + """)
            and Scope!='' and Device!='' and LinkId!='' and RecordId!='' and EventMs>0)
            group by Scope,Device,LinkId having count(*)=? and count(distinct Stage)=?
            and count(distinct RecordId)=? and max(EventMs)-min(EventMs)<?"""
        args = [stream,*stages,len(stages),len(stages),len(stages),span]
        for i in range(len(stages)-1):
            sql += ' and '+tests[i]+' <= '+tests[i+1]
            args.extend(stages[i:i+2])
        return set(db.execute(sql, args))
    finally:
        db.close()


def main():
    parser = ArgumentParser()
    parser.add_argument('--facts', nargs=2, type=Path, help='Private AD and application arrays')
    args = parser.parse_args()
    fixture = json.loads((HERE/'fixtures.json').read_text())
    need(fixture == build(), 'Regenerate fixture')
    observed = [r for f in args.facts for r in json.loads(f.read_text())] if args.facts else []
    for r in observed:
        need(set(r) == set(COLS) and type(r['EventMs']) is int and r['EventMs'] > 0
             and all(type(r[k]) is str and r[k] and r[k].strip()==r[k] for k in COLS[:-1])
             and any(r['Stream']==s and r['Stage'] in steps for s, steps, _ in RULES.values()),
             'Invalid normalized input')
    ids = set()
    for path in REPO.rglob('sigma.yml'):
        if 'reviews/05/' not in path.relative_to(REPO).as_posix():
            ids.update(uuid.UUID(x) for x in re.findall(r'(?m)^id: ([0-9a-f-]{36})',path.read_text()))
    out = {'synthetic_rows':len(fixture['rows']), 'rules':{}}
    for n, (stream, stages, span) in RULES.items():
        digests, selectors = verify_sources(n,stream,stages,span,ids)
        expected = set(map(tuple,fixture['expected'][n]))
        rows = fixture['rows']
        need(select(rows,selectors,span) == sql_model(rows,stream,stages,span) == expected, n)
        need(select(list(reversed(rows))+rows,selectors,span) == expected, 'redelivery')
        result = dict(sha256=digests, synthetic_matches=len(expected), sigma_documents=len(selectors)+1)
        if args.facts:
            group = [r for r in observed if r['Stream']==stream]
            found = select(group,selectors,span)
            need(found == sql_model(group,stream,stages,span), 'Replay disagreement')
            counts = len(group), len(found)
            need(counts == {'017':(6,2),'018':(5,1),'019':(3,1)}[n], 'Replay mismatch')
            result.update(replay_rows=len(group), replay_groups=len(found),
                          completed_utc_ms=sorted(max(r['EventMs'] for r in group
                              if tuple(r[k] for k in GROUP)==key) for key in found))
        out['rules'][n] = result
    print(json.dumps(out, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
