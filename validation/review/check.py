"""Offline behavior checks for normalized evidence. No SIEM, network or credentials."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sqlite3

from catalog import CATALOG, HERE, RULES, span
from common import FIELDS
from run import contract, correlate, report


def require(ok, label):
    if not ok:
        raise ValueError(label)


def projections(number):
    """Check the parameters in both authored queries against the Sigma stage contract."""
    rid = 'AOF-COR-' + number
    pinned = json.loads((HERE/'engine/results.json').read_bytes())['rules'][rid]['sha256']
    stream, steps, width = contract(number)
    for name in ('sentinel.kql','elastic.esql','sigma.yml'):
        raw = (RULES/rid/name).read_bytes()
        require(hashlib.sha256(raw).hexdigest() == pinned[name], f'Stale engine report {rid}/{name}')
        if name == 'sigma.yml':
            continue
        text = ' '.join(line for line in raw.decode().splitlines() if not line.startswith('//'))
        text = ' '.join(text.split())
        where = re.search(r'Stream == "([a-z]+)" (?:and|AND) Stage (?:in|IN) [(]([^)]*)[)]',text)
        require(where and where[1] == stream and json.loads('['+where[2]+']') == steps, rid+' filter')
        chosen = re.findall(r'(\w+) = (?:minif\(EventMs, |MIN\(EventMs\) WHERE )Stage == "([a-z]+)"',text)
        require([stage for _,stage in chosen]==steps,rid+' projections')
        cols = [col for col,_ in chosen]
        require('Scope, Device, LinkId, Stage, EventMs, RecordId' in text, rid+' dedup')
        require(('by Scope, Device, LinkId' in text or 'BY Scope, Device, LinkId' in text),rid+' grouping')
        require(f'StageRows == {len(cols)}' in text and f'(SourceRecords) == {len(cols)}' in text, rid+' completeness')
        order = [a+' < '+b for a,b in zip(cols,cols[1:])] + [f'{cols[-1]} - {cols[0]} < {span(width)}']
        require(' and '.join(order) in text.replace(' AND ',' and '), rid+' strict window')
        require(f'({cols[-1]})' in text.split('TimeGenerated = ')[-1], rid+' final time')


def relational(rows, spec):
    """An independent relational model of the authored query shape using in-memory SQLite."""
    stream, stages, interval = spec
    db = sqlite3.connect(':memory:')
    try:
        db.execute('CREATE TABLE inputs(Scope,Stream,LinkId,Device,Stage,EventMs,RecordId)')
        db.executemany('INSERT INTO inputs VALUES(?,?,?,?,?,?,?)',
                       ([r.get(field) for field in FIELDS] for r in rows))
        fields = ','.join(f'min(EventMs) filter(where Stage=?) AS t{i}' for i in range(len(stages)))
        order = ' AND '.join(f't{i}<t{i+1}' for i in range(len(stages)-1))
        n = len(stages)
        sql = f"""
        WITH distinct_rows AS (
          SELECT DISTINCT * FROM inputs WHERE Stream=? AND Stage IN ({','.join('?'*n)})
          AND Scope<>'' AND LinkId<>'' AND Device<>'' AND RecordId<>'' AND EventMs>0
        ), grouped AS (
          SELECT Scope,Device,LinkId,{fields} FROM distinct_rows
          GROUP BY Scope,Device,LinkId HAVING count(*)={n} AND count(distinct RecordId)={n}
        ) SELECT * FROM grouped WHERE {order} AND t{n-1}-t0 < ?
        """
        return {r[:3]:r[3:] for r in db.execute(sql, [stream,*stages,*stages,span(interval)])}
    finally:
        db.close()


def compare(rows, spec):
    found = {key:times for key,(times,_) in correlate(rows,spec).items()}
    require(relational(rows,spec)==found,'Stage interpreter and relational model disagree')
    return found


def controls(number):
    stream, stages, interval = spec = contract(number)
    base = 1_800_000_000_000
    rows = [dict(Scope='lab', Device='one', Stream=stream, Stage=s, EventMs=base+i,
                 RecordId=f'event{i}', LinkId='key') for i,s in enumerate(stages)]
    def edit(i, **values):
        batch = rows.copy()
        batch[i] = dict(rows[i], **values)
        return batch
    results = {}
    def check(label, batch, expected):
        got = compare(batch, spec)
        require(len(got)==expected, f'{number} {label}')
        results[label] = len(got)

    check('ordered',rows,1)
    check('reverse delivery',rows[::-1],1)
    check('exact duplicate delivery',rows+rows,1)
    check('conflicting duplicate stage',rows+[dict(rows[-1],RecordId='different')],0)
    check('reused source',edit(-1,RecordId=rows[0]['RecordId']),0)
    check('out of order',edit(1,EventMs=base-1),0)
    check('inside span',edit(-1,EventMs=base+span(interval)-1),1)
    check('exact limit excluded',edit(-1,EventMs=base+span(interval)),0)
    check('too late',edit(-1,EventMs=base+span(interval)+1),0)
    check('missing event clock',edit(-1,EventMs=None),0)
    check('two independent groups',rows+[dict(r,LinkId='two') for r in rows],2)
    for i,stage in enumerate(stages):
        check('missing '+stage,rows[:i]+rows[i+1:],0)
        if i:
            check('tie '+stage,edit(i,EventMs=base+i-1),0)
    for field in ('Scope','Stream','Device','LinkId','RecordId','Stage'):
        check('empty '+field,edit(-1,**{field:''}),0)
        if field!='RecordId':
            check('wrong '+field,edit(-1,**{field:'other'}),0)
    # An approved activity with an identical evidence trail must still be visible.
    check('approved operation', [dict(r,LinkId='authorized') for r in rows],1)
    # The preceding state and a replay after a late arrival must update one key.
    check('before late arrival',rows[1:],0)
    check('late arrival and repeated read',rows[1:]+rows+[rows[0]],1)
    return dict(passed=len(results),matched_authorized=results['approved operation'])


def test():
    import cloud, directory, portal
    checks = {}
    for number in CATALOG:
        projections(number)
        checks[number] = controls(number)
    return dict(contracts=checks, adapters={m.__name__:m.synthetic() for m in (cloud,directory,portal)})


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--events', type=Path, help='Normalized exercise JSONL for an independent count check')
    args = cli.parse_args()
    checks = test()
    require(checks == json.loads((HERE/'checks.json').read_bytes()),'Synthetic report drift')
    print('PASS 15 query hashes, 5 stage contracts, synthetic sequences and source controls')
    if args.events:
        with args.events.open(encoding='utf-8') as f:
            inputs = list(map(json.loads,f))
        stored = json.loads((HERE/'results.json').read_bytes())
        require(report(inputs, {})['correlations'] == stored['correlations'],'Replay mismatch')
        for rid in CATALOG:
            hits = compare(inputs,contract(rid))
            print('PASS',rid,len(hits),'same keys and timestamps in both offline models')
