"""Compare Review 04 SQLite models and a strict Sigma adapter on synthetic or local normalized facts."""
from argparse import ArgumentParser
from collections import defaultdict
from contextlib import closing
from hashlib import sha256
from pathlib import Path
import json
import runpy
import sys
import sqlite3

import yaml

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]


KEY = ('Scope', 'Device', 'LinkId')
FIELDS = (*KEY, 'Stream', 'Stage', 'RecordId', 'EventMs')
PLANS = {
    '013': ('webfile', ('transfer', 'write', 'execute'), 300_000, 'temporal'),
    '014': ('file', ('close', 'process'), 300_000, 'temporal'),
    '015': ('linux', ('shell', 'python', 'accept'), 60_000, 'temporal'),
    '016': ('revision', ('initial', 'latest', 'snapshot'), 86_400_000, 'temporal'),
}


def require(value, message):
    if not value:
        raise ValueError(message)


def valid(r):
    # Reject non-scalar keys before any per-language field mapping.
    return (all(isinstance(r.get(k), str) and r[k].strip() for k in FIELDS[:-1])
            and type(r.get('EventMs')) is int and 0 < r['EventMs'] < 253402300800000)


def mapped(rows, plan):
    stream, stages, width, _ = plan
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
        if all(a <= b for a, b in zip(times, times[1:])):
            result[key] = (max(times), times, tuple(sorted(ids)))
    return result


def evaluate(rows, num):
    """Return unique (Scope, Device, LinkId) keys for a Review 04 rule."""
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
    width = int(value[:-1]) * {'d': 86_400_000, 'h': 3_600_000, 'm': 60_000, 's': 1000}[value[-1]]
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
    before = ' AND '.join(a + ' <= ' + b for a,b in zip(fields, fields[1:]))
    if kql:
        before = before.replace(" AND ", " and ")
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
        SELECT {keys}, MAX(EventMs) AS MaxClock, MIN(EventMs) AS MinClock, {project},
               COUNT(*) AS StageRows, COUNT(DISTINCT RecordId) AS Ids,
               json_group_array(DISTINCT RecordId) AS SourceRecords
        FROM collapsed GROUP BY {keys}
    )
    SELECT {keys}, MaxClock, {', '.join(fields)}, SourceRecords FROM grouped
    WHERE StageRows=? AND Ids=? AND {checks} AND {before} AND MaxClock - MinClock < ?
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
        yield clock if type(clock) is int and -(2**63) <= clock < 253402300800000 else None
    db.executemany('INSERT INTO evidence VALUES (?,?,?,?,?,?,?)', (tuple(project(r)) for r in rows))
    result = {}
    for row in db.execute(*instructions):
        key = row[:3]
        require(key not in result, 'Duplicate output key')
        result[key] = row[3], row[4:-1], tuple(sorted(json.loads(row[-1])))
    return result


def temporal(rows, plan):
    """Diagnostic comparator under the same valid-row and strict-width policy.

    Only asks whether any rolling subwindow contains all YAML stages. Repeated
    evidence, order and conflicts are intentionally unchecked.
    """
    stream, stages, width, _ = plan
    groups = defaultdict(list)
    for r in rows:
        if valid(r) and r['Stream'] == stream and r['Stage'] in stages:
            groups[tuple(r[k] for k in KEY)].append((r['EventMs'], r['Stage']))
    keys = set()
    for key, events in groups.items():
        latest = {}
        for ms, stage in sorted(events):
            latest[stage] = ms
            if len(latest) == len(stages) and ms - min(latest.values()) < width:
                keys.add(key)
                break
    return keys


def document(pairs):
    out = dict(pairs)
    require(len(out) == len(pairs), 'Duplicate JSON field')
    return out


def load_facts(paths):
    allowed = {stream: stages for stream, stages, _, _ in PLANS.values()}
    unique, count = {}, 0
    for path in paths:
        data = json.loads(path.read_bytes(), object_pairs_hook=document)
        require(type(data) is list, 'Expected one JSON array per file')
        for r in data:
            require(type(r) is dict and set(r) == set(FIELDS) and valid(r), 'Invalid normalized fact')
            require(r['Stream'] in allowed and r['Stage'] in allowed[r['Stream']], 'Unknown stream or stage')
            count += 1
            unique[tuple(r[k] for k in FIELDS)] = r
    require(not paths or count > 0, 'No normalized facts supplied')
    return list(unique.values()), count


def canonical(out, plan, native):
    names = [s.capitalize()+'Ms' for s in plan[1]]
    return [dict(zip(KEY, key, strict=True), TimeGenerated=native['iso'](last),
                 SourceRecords=list(ids), **dict(zip(names, times, strict=True)))
            for key, (last, times, ids) in out.items()]


def run(root, num, events, labelled, names, native, facts):
    rid = 'AOF-COR-'+num
    folder = root/'reviews'/'04'/rid
    files = ['sentinel.kql', 'elastic.esql', 'sigma.yml']
    plan = sigma_plan(folder/'sigma.yml')
    require(plan == PLANS[num], 'Sigma contract drift')
    models = {file: read_query(folder/file, num) for file in files[:2]}
    expected = labelled[rid]
    strict = {r['LinkId'] for r in expected}
    stream, stages, width, _ = plan
    require(len(strict) == len(expected), 'Duplicate plan expectation')

    with closing(sqlite3.connect(':memory:')) as db:
        db.execute('PRAGMA temp_store=MEMORY')
        db.execute('CREATE TABLE evidence('+','.join(FIELDS)+')')

        def compare(rows, label, reference=None):
            via_yaml = mapped(rows, plan)
            require(len(via_yaml) <= 10_000, 'Partition the replay by complete keys to fit the ES|QL page')
            if reference is not None:
                native['verify'](canonical(via_yaml, plan, native), reference)
            for filename, model in models.items():
                actual = query(db, model, rows)
                require(actual == via_yaml, f'{rid} {filename} {label} result discrepancy')
                if reference is not None:
                    native['verify'](canonical(actual, plan, native), reference)
            return via_yaml

        # Replay the shared plan as one mixed batch. Every distinct expected key
        # includes a scope, device, link, output clock, stage times and sources.
        output = compare(events, 'shared plan', expected)
        broad = temporal(events, plan)
        keys = set(output)
        require(keys <= broad, 'Temporal comparator lost a strict match')
        extras = {'conflict', 'reversed', 'reused_record'}
        if len(stages) == 3:
            extras.add('last_reversed')
        require(broad - keys == {('unit', 'test-node', rid+'-'+n) for n in extras}, 'Temporal counterexamples')
        require(len(names[rid]) == len(set(names[rid])), 'Duplicate case name')
        require(strict <= {rid+'-'+n for n in names[rid]}, 'Unknown planned key')

        def select(name):
            return [r for r in events if r['LinkId'] == rid+'-'+name]

        base = select('approved')
        approved = [r for r in expected if r['LinkId'] == rid+'-approved']
        require(len(approved) == 1 and len(base) == len(stages), 'Authorized control')
        first = next(r for r in base if r['Stage'] == stages[0])
        partial = [r for r in base if r != first]
        seen, changes = set(), []
        for batch in (partial, base, base[::-1], base*2):
            current = set(compare(batch, 'revisit'))
            changes.append(len(current - seen))
            seen.update(current)
        require(changes == [0, 1, 0, 0] and seen == {tuple(approved[0][f] for f in KEY)}, 'Revisit count')
        compare(base*2, 'replays', approved)
        # Replacing a shared fact by a malformed field must never rescue a candidate.
        invalid = 0
        for field in FIELDS:
            for bad in (None, ['bad'], '', ' ', False):
                require(not compare(partial+[first | {field: bad}], 'invalid scalar'), 'Bad field matched')
                invalid += 1
            short = {k:v for k,v in first.items() if k != field}
            require(not compare(partial+[short], 'absent field'), 'Missing field matched')
            invalid += 1
        for value in (0, -1, 2**64, 0.1, '1'):
            require(not compare(partial+[first | {'EventMs':value}], 'invalid clock'), 'Bad clock matched')
            invalid += 1

        aligned = select('across_bucket')
        bins = defaultdict(list)
        for row in aligned:
            bins[row['EventMs']//width].append(row)
        require(len(bins) == 2 and len(compare(aligned, 'rolling')) == 1, 'Invalid crossing control')
        for chunk in bins.values():
            require(not compare(chunk, 'fixed bins'), 'Fixed-bin benchmark drift')

        summary = dict(sha256={p:sha256((folder/p).read_bytes()).hexdigest() for p in files},
                       cases=len(names[rid]), strict_groups=len(output), temporal_groups=len(broad),
                       temporal_only=sorted(extras), discrepancies=0, authorized_positive_controls=1,
                       malformed_input_controls=invalid, new_keys_per_revisit=changes,
                       boundary_control={'rolling_groups':1, 'fixed_groups':0})
        if facts is not None:
            rows = [r for r in facts if r['Stream'] == stream]
            if not rows:
                summary['fact_replay'] = {'status':'stream absent'}
            else:
                matched = compare(facts, 'fact replay')
                broad = temporal(facts, plan)
                require(set(matched) <= broad, 'A complete group was lost')
                require(compare(facts[::-1]+facts, 'repeat') == matched, 'Unstable fact replay')
                keys = {tuple(r[k] for k in KEY) for r in rows}
                summary['fact_replay'] = dict(unique_facts=len(rows), candidate_keys=len(keys),
                    stages={s:sum(r['Stage'] == s for r in rows) for s in stages},
                    strict_groups=len(matched), temporal_groups=len(broad),
                    excluded_keys=len(keys-set(matched)), discrepancies=0)
        return summary


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('--repo', type=Path, default=ROOT)
    parser.add_argument('--facts', type=Path, nargs='+', action='extend',
                        help='One or more local JSON arrays of normalized Review 04 facts')
    args = parser.parse_args()
    root = args.repo.resolve()
    native_dir = root/'validation/ch07/native'
    native = runpy.run_path(str(native_dir/'run.py'))
    events, labelled, names = native['correlation_cases']()
    saved = json.loads((native_dir/'plan.json').read_bytes())
    require(set(labelled) == {'AOF-COR-'+num for num in PLANS}, 'Unexpected synthetic rule set')
    for rid in labelled:
        require(saved['cases'][rid] == names[rid] and
                all(saved['expected'][rid][engine] == labelled[rid] for engine in ('kql', 'esql')),
                'Synthetic expectation drift')
    facts, count = load_facts(args.facts or [])
    result = {num:run(root, num, events, labelled, names, native, facts if args.facts else None) for num in PLANS}
    report = dict(method='Offline SQLite models of checked KQL and ES|QL with a YAML-driven Sigma adapter. '
                         'The temporal comparator illustrates the extra controls. No native engine or alert delivery.',
                  cases=sum(v['cases'] for v in result.values()), synthetic_rows=len(events),
                  malformed_input_controls=sum(v['malformed_input_controls'] for v in result.values()), rules=result)
    if args.facts:
        report['input'] = dict(files=len(args.facts), rows=count, unique_facts=len(facts),
                               exact_replays=count-len(facts))
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
