"""Verify captured native outputs against the saved plan. This is an offline check."""
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re
from unittest.mock import patch

from run import prepare, check, digest, compare, HERE, ROOT, KEY, RULES


def read(name):
    return json.loads((HERE/name).read_text())


def verify(run):
    plan, texts, prefix, _, _ = prepare(ROOT)
    check(read('plan.json') == plan, 'Stale lab plan')
    check(run['date'] == '2026-12-22' and run['rows'] == plan['rows'], 'Scope')
    check(set(run['engines']) == {'kql','esql'}, 'Two engines required')
    source = run['source_sha256']
    files = ['validation/engine/native/local_lab.py','validation/review05/native/run.py',
             'validation/review05/native/plan.json','validation/review05/fixtures.json',
             'validation/review05/native/probe.py','validation/review05/engine/sigma-results.json']
    files.extend(f'reviews/05/{rid}/{name}' for rid in texts
                 for name in ('sentinel.kql','elastic.esql','sigma.yml'))
    check(source == {name:digest((ROOT/name).read_bytes()) for name in files}, 'Guest inputs changed')
    plan_hash = source['validation/review05/native/plan.json']
    sigma = read('../engine/sigma-results.json')['rules']
    rendered = read('../engine/rendered.json')
    fixtures = read('../fixtures.json')
    for rid in texts:
        for name in ('sigma.yml','sentinel.kql','elastic.esql'):
            check(rendered[rid][name] == source[f'reviews/05/{rid}/{name}'], 'Renderer changed')
        check(sigma[rid]['sha256'] == rendered[rid]['sigma.yml'], 'Conversion dated')
    for engine, data in run['engines'].items():
        check(data['plan_sha256'] == plan_hash and data['engine'] == engine, 'Engine plan')
        check(set(data['results']) == set(texts) == set(data['conversion']), 'Rule set')
        elastic = engine == 'esql'
        if elastic:
            alias = data['alias']
            check(re.fullmatch('logs-artex-evidence-artex[0-9a-f]{32}',alias),'Alias')
            check(data['version']['number']=='9.6.0' and
                  data['version']['build_hash']=='652adcbb4f0ec11fa3948fb0a1a1192149dcc5cf','Elastic build')
        else:
            check(data['version']['number']=='1.0.9844.12291' and
                  data['version']['build']=='2026.12.14.0641-2650-0b58667-master', 'Emulator build')
            check(data['version']['distribution'].endswith(
                '@sha256:475236d8f20122d17cc78abd6f95425c74cd5594d7c968f5c1f57d1536df9a17'), 'Emulator')
        for rid, pair in texts.items():
            items = data['results'][rid]
            sql = pair[engine]
            sql = (sql.replace('FROM artex-evidence-*','FROM '+alias)
                   if elastic else prefix+sql)
            check(digest(sql.encode()) == items['statement_sha256'], 'Statement mismatch')
            compare(items['observed'],plan['expected'][rid])
            details = data['conversion'][rid]
            converted = sigma[rid]
            check(set(details['selectors']) == set(converted['selectors']), 'Selector list')
            stream, stages = RULES[rid[-3:]]
            for selector, info in details['selectors'].items():
                body, = converted['selectors'][selector]['esql' if elastic else 'kusto']['queries']
                if elastic:
                    body = body.replace('from * metadata','from '+alias+' metadata',1)
                    body += ' | keep Scope, Device, LinkId, Stage, RecordId, EventMs | limit 10000'
                else:
                    body = prefix+'ArtexEvidence_CL | where '+body+' | project Scope, Device, LinkId, Stage, RecordId, EventMs'
                check(digest(body.encode()) == info['statement_sha256'], 'Predicate mismatch')
                check(info['rows'] == sum(r['Stream']==stream and r['Stage']==selector.split('_')[-1]
                                          for r in fixtures['rows']), 'Selector hit count')
            if elastic:
                stock = details['stock']
                statement, = converted['correlation']['esql']['queries']
                statement = statement.replace('from * metadata','from '+alias+' metadata',1)
                statement = statement.replace('| eval timebucket=',
                    '| eval @timestamp=TO_DATETIME(EventMs) | eval timebucket=',1)
                check(stock['statement_sha256'] == digest(statement.encode()),'Stock query mismatch')
                # Check the complete fixed-bucket output, including its UTC clock.
                buckets = defaultdict(set)
                span = 120000 if rid.endswith('017') else 3600000
                epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
                for row in fixtures['rows']:
                    if row['Stream'] != stream or row['Stage'] not in stages:
                        continue
                    start = row['EventMs'] // span * span
                    stamp = (epoch + timedelta(milliseconds=start)).isoformat(
                        timespec='milliseconds').replace('+00:00','Z')
                    buckets[tuple(row[k] for k in KEY)+(stamp,)].add(row['Stage'])
                expected = Counter({k+(len(v),):1 for k,v in buckets.items() if v==set(stages)})
                fields = (*KEY,'timebucket','event_type_count')
                actual = Counter(tuple(row[k] for k in fields) for row in stock['observed'])
                check(actual==expected, 'Stock bucket times or group contents')
                predicted = converted['modeled_esql']
                keys = [tuple(row[k] for k in KEY) for row in stock['observed']]
                required = set(map(tuple,fixtures['expected'][rid[-3:]]))
                check(len(set(keys))==len(keys)==predicted['modeled_groups'], 'Stock multiplicity')
                check(all(r['event_type_count']==len(stages) for r in stock['observed']), 'Stage count')
                check(sorted(map(list,set(keys)-required)) == predicted['extra'] == stock['extra'],
                      'Unexpected stock extras')
                check(sorted(map(list,required-set(keys))) == predicted['missed'] == stock['missed'],
                      'Unexpected stock losses')
            else:
                check('stock' not in details and converted['correlation']['kusto']['result']=='unsupported',
                      'Unexpected Kusto correlation')
            print('PASS',engine,rid,len(items['observed']),'groups,',len(details['selectors']),'selectors')


if __name__ == '__main__':
    with patch('socket.socket', side_effect=AssertionError('Offline only')):
        verify(read('observed.json'))
