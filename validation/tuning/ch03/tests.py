"""Model the tuned 03 queries on synthetic rows or verified local exports. Python 3.11+."""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
import gzip
import importlib.util
import json
from pathlib import Path
import re
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[3]
CH = ROOT / '03-active-directory-detection'
spec = importlib.util.spec_from_file_location('base_ad', CH / 'replay.py')
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
START, END = map(datetime.fromisoformat, (base.START, base.END))
XML = re.compile(r'<Data\s+Name=["\x27]SerialNumber["\x27]\s*>([^<]+)</Data>')
SUCCESS = '0x8020000000000000'


def check(ok, label):
    if not ok:
        raise ValueError(f'Check failed: {label}')


def norm(value):
    return str(value).strip().lower() if value is not None else ''


def project(row, elastic):
    """Reuse the unchanged base predicates and retain optional 4738 context."""
    code, data, _ = base.unpack(row, elastic)
    rule = base.classify(row, elastic)
    if not rule and code != '4738':
        return None
    r = row.get('_source', row)
    if elastic:
        host, audit = r['winlog'].get('computer_name'), r['winlog'].get('record_id')
        event = r['event']
        outcome = base.lower(event.get('outcome'))
        ts, serial = r['@timestamp'], data.get('SerialNumber')
    else:
        host, audit = r.get('Computer'), r.get('EventRecordId')
        outcome = {SUCCESS: 'success', base.FAILURE: 'failure'}.get(base.lower(r.get('Keywords')))
        ts = r['TimeGenerated']
        m = XML.search(r.get('EventData') or '') if rule == 1 else None
        serial = m.group(1) if m else None
    actor = norm(data.get('SubjectUserName'))
    sid = norm(data.get('SubjectUserSid'))
    dc = norm(host)
    correlation = (dc, sid, norm(data.get('TargetSid')))
    key = None
    if rule == 1:
        key = (dc, str(data.get('RequestId') or '').strip(), norm(data.get('Requester')), norm(serial))
    if rule == 3:
        key = (dc, norm(data.get('SubjectDomainName')), actor, sid)
    return dict(rule=rule, context=correlation, when=datetime.fromisoformat(ts),
                computer=dc, record=str(audit or '').strip(), actor=actor, key=key,
                outcome=outcome if outcome in ('success', 'failure') else 'unknown',
                source_index=r.get('_index') if elastic else None,
                source_id=r.get('_id') if elastic else None)


def model(records):
    """Keep record IDs in memory. Emit aggregate counts only."""
    buckets = {1: defaultdict(list), 3: defaultdict(list)}
    contexts, resets = defaultdict(list), []
    for pos, event in enumerate(records):
        rule, ctx = event['rule'], event['context']
        if rule == 0:
            if all(ctx):
                contexts[ctx].append(event['when'])
        elif rule == 2:
            resets.append(event)
        else:
            group = event['key']
            isolated = None if all(group) and event['record'] else pos
            buckets[rule][group, isolated].append(event)
    tags, outcomes = Counter(), Counter()
    for r in resets:
        outcomes[r['outcome']] += 1
        ctx = r['context']
        if not all(ctx):
            tags['insufficient_keys'] += 1
            continue
        hits = sum(timedelta(0) <= t - r['when'] <= timedelta(seconds=1) for t in contexts[ctx])
        tags['one_candidate' if hits == 1 else 'ambiguous' if hits else 'no_candidate'] += 1
    summary = {}
    for rule in (1, 3):
        groups = buckets[rule]
        ids = [{r['record'] for r in group if r['record']} for group in groups.values()]
        total = sum(len(group) for group in groups.values())
        summary[rule] = dict(base_rows=total, output_rows=len(groups),
                             isolated_rows=sum(isolated is not None for _, isolated in groups),
                             retained_record_id_memberships=sum(map(len, ids)))
        if rule == 3:
            kinds = Counter('unknown' if not k[2] else 'dollar_suffix'
                            if k[2].endswith('$') else 'other' for k, _ in groups)
            summary[3]['groups_by_name_pattern'] = dict(sorted(kinds.items()))
            summary[3]['dollar_suffix_rows'] = sum(len(g) for (k, _), g in groups.items()
                                                    if k[2].endswith('$'))
    summary[2] = dict(base_rows=len(resets), output_rows=len(resets), outcomes=dict(sorted(outcomes.items())),
                      optional_4738_context=dict(sorted(tags.items())))
    return {f'AOF-AD-{i:03d}': summary[i] for i in [1, 2, 3]}


def scan(path, elastic):
    # The prefilter only accelerates these checksum-pinned exports.
    tag = re.compile(rb'"code":"(4887|4724|4738|4662)"' if elastic else
                     rb'"EventID":(4887|4724|4738|4662)[,}]')
    periods = {'before': [], 'exercise': [], 'after': []}
    with gzip.open(path) as raw:
        for line in raw:
            if not tag.search(line):
                continue
            e = project(json.loads(line), elastic)
            if e is None:
                continue
            period = 'before' if e['when'] < START else 'exercise' if e['when'] < END else 'after'
            periods[period].append(e)
    return periods


def dataset(root):
    stored = json.loads((CH / 'replay-results.json').read_text(encoding='utf-8'))
    result = {'verified_sha256_files': 2}
    selected = []
    for elastic, path in enumerate(base.sources(root)):
        label = 'Elastic' if elastic else 'Azure'
        periods = scan(path, bool(elastic))
        result[label] = {}
        for period, events in periods.items():
            report = model(events)
            counts = [v['base_rows'] for v in report.values()]
            check(counts == stored[label]['matches'][period], label + ' ' + period + ' base counts')
            result[label][period] = report
        selected.append(Counter((e['rule'],e['computer'],e['record'],e['key'])
                                for e in periods['exercise'] if e['rule']))
    check(selected[0] == selected[1], 'event IDs and grouping values agree across exports')
    result['same_exercise_event_keys_with_multiplicity'] = True
    check(result['Azure']['exercise'] == result['Elastic']['exercise'], 'exercise aggregates')
    return result


def synthetic():
    """Generate independent Azure/Elastic envelopes for each labeled control."""
    def row(eid, rid, dt=0, **patch):
        attrs = dict(dc='dc.test', record=rid, actor='operator', sid='actor-A', domain='LAB',
                     target='adm.test', target_sid='target-A', requester='LAB\\svc_renew',
                     request='123', serial='test-A', outcome='failure', right=base.RIGHT,
                     mask='0x100', server='DS', eid=eid, offset=dt)
        return {**attrs, **patch}

    def wire(x, el):
        ts = (START + timedelta(milliseconds=x['offset'])).isoformat()
        d = dict(Requester=x['requester'], RequestId=x['request'], TargetUserName=x['target'],
                 TargetSid=x['target_sid'], SubjectUserName=x['actor'], SubjectUserSid=x['sid'],
                 SubjectDomainName=x['domain'], ObjectServer=x['server'], Properties=x['right'],
                 AccessMask=x['mask'])
        if el:
            d['SerialNumber'] = x['serial']
            if d['AccessMask'] and not isinstance(d['AccessMask'], list):
                d['AccessMask'] = [d['AccessMask']]
            return {'_index': 'logs-system.security-test', '_id': 'doc-' + str(x['record']),
                    '@timestamp': ts, 'winlog': {'computer_name': x['dc'], 'record_id': x['record'],
                     'event_data': d}, 'event': {'code': str(x['eid']), 'outcome': x['outcome']}}
        d['EventData'] = ('<EventData><Data Name="SerialNumber">' + x['serial']
                          + '</Data></EventData>') if x['serial'] else '<EventData/>'
        d['Keywords'] = {'failure': base.FAILURE, 'success': SUCCESS}.get(x['outcome'])
        return dict(TimeGenerated=ts, Computer=x['dc'], EventRecordId=x['record'], EventID=x['eid'], **d)

    cases = []
    def add(name, rule, rows, before, after, **other):
        cases.append((name, rule, rows, dict(base_rows=before, output_rows=after, **other)))

    issue = lambda rid, **p: row(4887, rid, **p)
    reset = lambda rid, **p: row(4724, rid, **p)
    fail = lambda rid, **p: row(4662, rid, **p)
    add('authorized renewal remains visible', 1, [issue(1), issue(2)], 2, 1,
        retained_record_id_memberships=2)
    add('receipt alone', 1, [row(4886, 1)], 0, 0)
    add('unmatched requester', 1, [issue(1, requester='LAB\\person')], 0, 0)
    add('case normalization', 1, [issue(1), issue(2, requester='lab\\SVC_RENEW',
        dc='DC.TEST', serial='TEST-A')], 2, 1)
    for k in ('serial', 'dc', 'record', 'request'):
        add('missing certificate ' + k, 1, [issue(i, **{k:None}) for i in [1,2]], 2, 2,
            isolated_rows=2)
    for k, v in [('serial','test-B'), ('request','124'), ('requester','LAB\\svc_other'), ('dc','dc2.test')]:
        add('conflicting ' + k, 1, [issue(1),issue(2, **{k:v})], 2, 2)
    add('repeated audit ID', 1, [issue(1),issue(1)], 2, 1, retained_record_id_memberships=1)
    add('approved reset remains visible', 2, [reset(1, outcome='success')], 1, 1,
        outcomes={'success':1}, optional_4738_context={'no_candidate':1})
    add('ordinary target', 2, [reset(1, target='admin')], 0, 0)
    add('unknown status, no SID', 2, [reset(1, sid='', outcome=None),row(4738,2,sid='')], 1, 1,
        outcomes={'unknown':1}, optional_4738_context={'insufficient_keys':1})
    add('actor mismatch', 2, [reset(1),row(4738,2,sid='other')], 1, 1,
        optional_4738_context={'no_candidate':1})
    for dt in (-1, 0, 1000, 1001):
        add('context at ' + str(dt) + ' ms', 2, [reset(1,target='ADM.test'),row(4738,2,dt)], 1, 1,
            optional_4738_context={'one_candidate' if 0<=dt<=1000 else 'no_candidate':1})
    add('ambiguous context', 2, [reset(1),row(4738,2),row(4738,3)], 1, 1,
        optional_4738_context={'ambiguous':1})
    add('multiple attempts preserved', 2, [reset(1),reset(2)], 2, 2)
    add('approved successful check', 3, [fail(1,outcome='success')], 0, 0)
    add('permission test remains visible', 3, [fail(1),fail(2)], 2, 1,
        retained_record_id_memberships=2)
    add('dollar suffix retained', 3, [fail(1,actor='service$'),fail(2)], 2, 2,
        groups_by_name_pattern={'dollar_suffix':1,'other':1})
    for k, v in [('domain','other'),('sid','other'),('dc','other.test')]:
        add('different actor ' + k, 3, [fail(1),fail(2,**{k:v})], 2, 2)
    add('missing actor isolated', 3, [fail(1,actor=''),fail(2,actor='')], 2, 2,isolated_rows=2)
    for k, v in [('outcome',None),('mask','0x1'),('server','other'),('right','other')]:
        add('nonmatching ' + k, 3, [fail(1, **{k:v})], 0, 0)

    counts = Counter()
    for name, rule, rows, expected in cases:
        for el in (False, True):
            projected = [e for x in rows if (e:=project(wire(x, el), el)) is not None]
            if el and rule == 2:
                check(all(e['source_index'] and e['source_id'] for e in projected if e['rule'] == 2),
                      name + ' Elastic metadata identifiers')
            report = model(projected)
            got = report[f'AOF-AD-{rule:03d}']
            check(all(got[k] == v for k,v in expected.items()), name + (' Elastic' if el else ' Azure'))
        counts[f'AOF-AD-{rule:03d}'] += 1
    return dict(passed_cases=len(cases), evaluations=2*len(cases), by_rule=dict(counts),
                input_schemas=['Azure SecurityEvent','Elastic system.security'],
                checks=[case[0] for case in cases])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dataset', type=Path)
    args = parser.parse_args()
    output = {'synthetic':synthetic()}
    if args.dataset:
        output['dataset'] = dataset(args.dataset)
    print(json.dumps(output,indent=2))
