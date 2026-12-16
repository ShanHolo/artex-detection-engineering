"""Prepare the review fixtures offline or compare results on a disposable lab endpoint."""
import argparse
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from pathlib import Path
import sys
from unittest.mock import patch

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from catalog import CATALOG, RULES, span
from common import EPOCH, FIELDS, fact

BASE = datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc)
TABLE, STREAM = 'ArtexEvidence_CL', 'artex-evidence'
CASES = ('within', 'authorized', 'boundary', 'tie', 'reversed', 'missing', 'conflict',
         'reused_record', 'split_scope', 'split_device', 'split_link', 'empty_record')


def check(ok, message):
    if not ok:
        raise ValueError(message)


def fixtures():
    batch, expected = [], {}
    for number, (stream, stages, interval, _, _) in CATALOG.items():
        rid = 'AOF-COR-' + number
        expected[rid] = []
        for case in CASES:
            key = number + '-' + case
            rows = [fact(stream, key, 'TestVM', stage, BASE + timedelta(milliseconds=i),
                         f'{key}-{i}') | {'Scope': 'synthetic'} for i, stage in enumerate(stages)]
            first, last = rows[0], rows[-1]
            if case in ('within', 'boundary'):
                last['EventMs'] = first['EventMs'] + span(interval) - (1 if case == 'within' else 0)
            if case == 'tie':
                last['EventMs'] = rows[-2]['EventMs']
            elif case == 'reversed':
                last['EventMs'] = first['EventMs'] - 1
            elif case == 'missing':
                rows.pop()
            elif case == 'conflict':
                rows.append(last | {'RecordId': key + '-extra'})
            elif case == 'reused_record':
                last['RecordId'] = first['RecordId']
            elif case.startswith('split_'):
                field = {'split_scope': 'Scope', 'split_device': 'Device', 'split_link': 'LinkId'}[case]
                last[field] = 'unrelated'
            elif case == 'empty_record':
                last['RecordId'] = ''
            if case in ('within', 'authorized'):
                expected[rid].append({
                    'Scope': 'synthetic', 'Device': 'testvm', 'LinkId': first['LinkId'],
                    **{r['Stage'].capitalize() + 'Ms': r['EventMs'] for r in rows},
                    'TimeGenerated': last['EventMs'], 'SourceRecords': sorted(r['RecordId'] for r in rows)})
                if case == 'within':
                    rows.append(first.copy())
            batch.extend(reversed(rows))
    return batch, expected


def inputs(rows):
    columns = ', '.join(f"{k}:{'long' if k == 'EventMs' else 'string'}" for k in FIELDS)
    body = ',\n'.join(', '.join(json.dumps(r[k]) for k in FIELDS) for r in rows)
    kql = f'let {TABLE} = datatable({columns})[\n{body}\n];\n'
    mapping = {'dynamic': 'strict', 'properties': {
        k: {'type': 'long' if k == 'EventMs' else 'keyword'} for k in FIELDS}}
    bulk = ''.join(json.dumps({'create': {'_id': str(i)}}) + '\n' + json.dumps(r) + '\n'
                   for i, r in enumerate(rows)).encode()
    return kql, (mapping, bulk)


def verify(rows, expected):
    actual = []
    for row in rows:
        rec = dict(row)
        timestamp = datetime.fromisoformat(rec['TimeGenerated'])
        check(timestamp.utcoffset() is not None, 'Missing UTC offset')
        rec['TimeGenerated'] = (timestamp - EPOCH) / timedelta(milliseconds=1)
        records = rec['SourceRecords']
        if isinstance(records, str):
            records = json.loads(records)
        check(isinstance(records, list), 'Missing evidence set')
        rec['SourceRecords'] = sorted(records)
        actual.append(rec)
    check(sorted(actual, key=lambda x: x['LinkId']) == sorted(expected, key=lambda x: x['LinkId']),
          'Unexpected group, stage time, source record or row count')


def self_test(expected):
    rows = [r | {'TimeGenerated': (EPOCH + timedelta(milliseconds=r['TimeGenerated'])).isoformat(),
                 'SourceRecords': r['SourceRecords'][::-1]} for r in reversed(expected)]
    verify(rows, expected)
    verify([r | {'SourceRecords': json.dumps(r['SourceRecords'])} for r in rows], expected)
    a, b = rows
    stage = next(k for k in b if k.endswith('Ms'))
    for bad in ([a], [a, a, b], [a, b | {'Device': 'wrong'}], [a, b | {'LinkId': a['LinkId']}],
                [a, b | {'Scope': 'wrong'}], [a, b | {stage: b[stage] + 1}],
                [a, b | {'SourceRecords': []}], [a, b | {'TimeGenerated': BASE.isoformat()}]):
        try:
            verify(bad, expected)
        except ValueError:
            continue
        raise RuntimeError('Comparator missed an altered result')


def prepare():
    rows, expected = fixtures()
    kql, elastic = inputs(rows)
    lines = elastic[1].splitlines()
    check(len(lines) == len(rows) * 2, 'Incomplete bulk data')
    for i, row in enumerate(rows):
        check(json.loads(lines[2*i]) == {'create': {'_id': str(i)}}, 'Unexpected bulk header')
        check(json.loads(lines[2*i+1]) == row, 'Changed synthetic document')
    report = json.loads((HERE.parent / 'engine/results.json').read_bytes())['rules']
    queries = {}
    for rid, labels in expected.items():
        self_test(labels)
        queries[rid] = {}
        for engine, name in [('kql', 'sentinel.kql'), ('esql', 'elastic.esql')]:
            data = (RULES / rid / name).read_bytes()
            check(sha256(data).hexdigest() == report[rid]['sha256'][name], 'Review changed query ' + rid)
            queries[rid][engine] = data.decode()
        check(queries[rid]['esql'].count('FROM artex-evidence-*') == 1, 'Unexpected ES|QL source')
        check('\n' + TABLE + '\n' in queries[rid]['kql'], 'Unexpected KQL source')
    plan = {'status': 'Expected results only. No engines contacted.', 'cases_per_rule': CASES,
            'input_rows': len(rows), 'kql_table': TABLE, 'elastic_mapping': elastic[0],
            'expected': expected}
    return plan, kql, elastic, queries


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--dry-run', action='store_true')
    mode.add_argument('--engine', choices=('kql', 'esql'))
    parser.add_argument('--confirm-disposable', action='store_true')
    args = parser.parse_args()
    with patch('socket.socket', side_effect=AssertionError('Offline preparation')):
        plan, kql, elastic, queries = prepare()
    text = json.dumps(plan, indent=2) + '\n'
    if args.dry_run:
        print(text, end='')
        return
    if not args.confirm_disposable:
        parser.error('A fresh disposable lab requires --confirm-disposable')
    check(text == (HERE / 'plan.json').read_text(), 'Review the updated fixture plan')
    sys.path.insert(0, str(HERE.parents[1] / 'engine/native'))
    from local_lab import Elastic, Kusto
    is_kql = args.engine == 'kql'
    lab = Kusto() if is_kql else Elastic()
    key, payload = (TABLE, kql) if is_kql else (STREAM, elastic)
    lab.prepare({key: payload}, {key: plan['input_rows']})
    for rid, variants in queries.items():
        query = variants[args.engine]
        if is_kql:
            query = kql + query
        else:
            alias, = lab.owned
            query = query.replace('FROM artex-evidence-*', 'FROM ' + alias)
        verify(lab.query(query), plan['expected'][rid])
        print(args.engine, rid, 'passed')


if __name__ == '__main__':
    main()
