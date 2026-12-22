"""Review 05. Prepare synthetic inputs offline, or test in a disposable loopback lab."""
import argparse
from collections import Counter
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
import sys
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TABLE = 'ArtexEvidence_CL'
STREAM = 'artex-evidence'
KEY = ('Scope', 'Device', 'LinkId')
FIELDS = (*KEY, 'RecordId', 'Stream', 'Stage', 'EventMs')
RULES = {
    '017': ('dcrepl', ('command', 'process', 'replication')),
    '018': ('cert', ('issued', 'ticket')),
    '019': ('appkey', ('added', 'used')),
}
SOURCE = {'kql': 'sentinel.kql', 'esql': 'elastic.esql'}
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(content):
    return sha256(content).hexdigest()


def pack(rows):
    """Build a typed datatable and an equivalent strict index, including duplicates."""
    check(0 < len(rows) < 10000, 'Invalid fixture count')
    schema = ', '.join(f'{k}:{"long" if k == "EventMs" else "string"}' for k in FIELDS)
    mapping = {'dynamic': 'strict', 'properties': {
        k: {'type': 'long' if k == 'EventMs' else 'keyword'} for k in FIELDS}}
    values, lines = [], []
    for i, row in enumerate(rows):
        check(row.keys() <= set(FIELDS), 'Extra fixture field')
        literals = []
        for field in FIELDS:
            value = row.get(field)
            if field == 'EventMs':
                check(value is None or type(value) is int and -(2**63) <= value < 2**63,
                      'Expected signed milliseconds')
                literals.append('long(null)' if value is None else str(value))
            else:
                check(value is None or isinstance(value, str), 'Expected a string field')
                # Kusto strings have no null. Both variants reject blank join fields.
                literals.append(json.dumps(value or ''))
        values.append(', '.join(literals))
        lines.extend([json.dumps({'create': {'_id': str(i)}}), json.dumps(row, sort_keys=True)])
    prefix = f'let {TABLE} = datatable({schema})[\n' + ',\n'.join(values) + '\n];\n'
    return prefix, mapping, ('\n'.join(lines) + '\n').encode()


def expand(fixture, rid):
    """Derive the evidence and timestamps for independently labelled positive keys."""
    stream, stages = RULES[rid]
    results = []
    keys = [tuple(k) for k in fixture['expected'][rid]]
    check(keys and len(keys) == len(set(keys)), 'Expected unique positive keys')
    for key in sorted(keys):
        check(len(key) == 3 and all(key), 'Incomplete key')
        group = dict(zip(KEY, key, strict=True))
        evidence = []
        for stage in stages:
            items = {(r.get('RecordId'), r.get('EventMs')) for r in fixture['rows']
                     if r.get('Stream') == stream and r.get('Stage') == stage
                     and tuple(r.get(k) for k in KEY) == key}
            check(len(items) == 1, f'Ambiguous label {key}, {stage}')
            record, ms = items.pop()
            check(record and ms and ms > 0, 'Invalid labelled evidence')
            group[stage.capitalize() + 'Ms'] = ms
            evidence.append(record)
        check(len(set(evidence)) == len(evidence), 'Reused source record')
        group['SourceRecords'] = sorted(evidence)
        stamp = EPOCH + timedelta(milliseconds=group[stages[-1].capitalize() + 'Ms'])
        group['TimeGenerated'] = stamp.isoformat(timespec='milliseconds').replace('+00:00', 'Z')
        results.append(group)
    return results


def compare(rows, expected):
    def canonical(row):
        check(row.keys() == expected[0].keys(), 'Wrong fields')
        stamp = row['TimeGenerated']
        check(isinstance(stamp, str), 'Missing timestamp')
        stamp = datetime.fromisoformat(stamp.replace('Z', '+00:00'))
        check(stamp.utcoffset() == timedelta(0), 'Expected UTC')
        refs = row['SourceRecords']
        if isinstance(refs, str):
            refs = json.loads(refs)
        check(isinstance(refs, list) and all(type(v) is str for v in refs), 'Invalid IDs')
        check(all(type(row[k]) is str for k in KEY), 'Invalid key type')
        fields = sorted(k for k in row if k.endswith('Ms'))
        check(all(type(row[k]) is int for k in fields), 'Invalid stage time type')
        return tuple(row[k] for k in (*KEY, *fields)), stamp, tuple(sorted(refs))

    check(Counter(map(canonical, rows)) == Counter(map(canonical, expected)),
          'Wrong identities, stage times, evidence, UTC timestamp or multiplicities')


def exercise(expected):
    compare([dict(r, SourceRecords=json.dumps(r['SourceRecords'][::-1]))
             for r in expected[::-1]], expected)
    first, *rest = expected
    trials = [rest, [first] + expected, [dict(first, Extra='unexpected')] + rest]
    for field in first:
        trials.append([first | {field: None}] + rest)
    for trial in trials:
        try:
            compare(trial, expected)
        except ValueError:
            continue
        raise RuntimeError('Invalid result passed comparison')
    return len(trials)


def prepare(repo):
    raw = (repo / 'validation/review05/fixtures.json').read_bytes()
    fixture = json.loads(raw)
    prefix, mapping, bulk = pack(fixture['rows'])
    plan = {
        'status': 'Offline synthetic plan. No engine contacted.',
        'fixture_sha256': digest(raw), 'rows': len(fixture['rows']),
        'adapter_sha256': digest((repo / 'validation/engine/native/local_lab.py').read_bytes()),
        'runner_sha256': digest(Path(__file__).read_bytes()),
        'probe_sha256': digest((repo/'validation/review05/native/probe.py').read_bytes()),
        'conversion_sha256': digest((repo/'validation/review05/engine/sigma-results.json').read_bytes()),
        'datatable_sha256': digest(prefix.encode()), 'bulk_sha256': digest(bulk),
        'mapping': mapping, 'expected': {}, 'query_sha256': {}, 'rejected_mutations': 0,
    }
    texts = {}
    check(set(fixture['expected']) == RULES.keys(), 'Rule labels changed')
    for rid in RULES:
        rule = 'AOF-COR-' + rid
        expected = expand(fixture, rid)
        plan['expected'][rule] = expected
        plan['rejected_mutations'] += exercise(expected)
        texts[rule] = {}
        plan['query_sha256'][rule] = {}
        for engine, name in SOURCE.items():
            raw = (repo / 'reviews/05' / rule / name).read_bytes()
            sql = raw.decode()
            target = TABLE if engine == 'kql' else 'FROM ' + STREAM + '-*'
            check(sql.splitlines().count(target) == 1, 'Unexpected source')
            texts[rule][engine] = sql
            plan['query_sha256'][rule][name] = digest(raw)
    return plan, texts, prefix, mapping, bulk


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument('--dry-run', action='store_true')
    modes.add_argument('--engine', choices=SOURCE)
    parser.add_argument('--probe', action='store_true', help='Also compare stock Sigma translations in this lab')
    parser.add_argument('--confirm-disposable', action='store_true')
    parser.add_argument('--repo', type=Path, default=ROOT, help='Alternative root for dry runs only')
    args = parser.parse_args()
    if args.engine and (not args.confirm_disposable or args.repo.resolve() != ROOT):
        parser.error('Use this checkout and --confirm-disposable only in a dedicated fresh lab')
    with patch('socket.socket', side_effect=AssertionError('Offline preparation')):
        plan, texts, prefix, mapping, bulk = prepare(args.repo.resolve())
    rendered = json.dumps(plan, sort_keys=True, indent=2) + '\n'
    if args.dry_run:
        print(rendered, end='')
        return
    check((HERE / 'plan.json').read_text() == rendered, 'Review and regenerate the changed plan')
    sys.path.insert(0, str(ROOT / 'validation/engine/native'))
    from local_lab import Elastic, Kusto
    if args.engine == 'kql':
        client = Kusto()
        client.prepare({TABLE: prefix}, {TABLE: plan['rows']})
    else:
        client = Elastic()
        client.prepare({STREAM: (mapping, bulk)}, {STREAM: plan['rows']})
        alias, = client.owned
        check(re.fullmatch(r'logs-artex-evidence-artex[0-9a-f]{32}', alias), 'Unexpected alias')
    output = {}
    for rule, variants in texts.items():
        sql = variants[args.engine]
        if args.engine == 'kql':
            sql = prefix + sql
        else:
            sql = sql.replace('FROM ' + STREAM + '-*', 'FROM ' + alias)
        result = client.query(sql)
        compare(result, plan['expected'][rule])
        output[rule] = {'observed': result, 'statement_sha256': digest(sql.encode())}
    report = dict(engine=args.engine, plan_sha256=digest(rendered.encode()), results=output)
    if args.probe:
        from probe import probes
        stock = json.loads((HERE.parent / 'engine/sigma-results.json').read_text())
        fixtures = json.loads((HERE.parent / 'fixtures.json').read_text())
        report['conversion'] = probes(args.engine, client, prefix, alias if args.engine=='esql' else None,
                                      fixtures, stock)
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
