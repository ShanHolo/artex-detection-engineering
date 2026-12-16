"""Replay the five ARTEX review correlations on verified exports or local JSON Lines."""
import argparse
from collections import defaultdict
from datetime import datetime, timezone
import json
from pathlib import Path
import yaml

from catalog import CATALOG, RULES, HERE, span
from common import FIELDS


def contract(number):
    """Read the exact Sigma subset used here. Fail closed on an unsupported expression."""
    path = RULES / ('AOF-COR-' + number) / 'sigma.yml'
    docs = list(yaml.safe_load_all(path.read_bytes()))
    corr = docs.pop()['correlation']
    by_name = {d['name']:d for d in docs}
    if (corr['type'] != 'temporal_ordered' or corr['group-by'] != ['Scope','Device','LinkId']
            or len(by_name) != len(docs) or len(corr['rules']) != len(docs)
            or set(by_name) != set(corr['rules'])):
        raise ValueError(f'Unsupported correlation in {path}')
    steps = []
    streams = set()
    for name in corr['rules']:
        d = by_name[name]['detection']
        if (set(d) != {'selection','condition'} or d['condition'] != 'selection'
                or set(d['selection']) != {'Stream','Stage'}):
            raise ValueError(f'Unsupported selection in {name}')
        streams.add(d['selection']['Stream'])
        steps.append(d['selection']['Stage'])
    if len(streams) != 1 or len(set(steps)) != len(steps):
        raise ValueError(f'Expected unique stages from one stream in {path}')
    spec = streams.pop(), steps, corr['timespan']
    if spec != CATALOG[number][:3]:
        raise ValueError(f'Unexpected stage order, stream or window for {path}')
    return spec


def correlate(rows, spec):
    """Interpret the Sigma selections with the strict timing and uniqueness policy."""
    stream, stages, interval = spec
    by_case = defaultdict(set)
    for row in rows:
        if row.get('Stream') != stream or row.get('Stage') not in stages:
            continue
        if not all(isinstance(row.get(k), str) and row[k] for k in FIELDS if k != 'EventMs'):
            continue
        if type(row.get('EventMs')) is not int or row['EventMs'] <= 0:
            continue
        group = row['Scope'], row['Device'], row['LinkId']
        by_case[group].add((row['Stage'], row['EventMs'], row['RecordId']))
    matches = {}
    for group, items in by_case.items():
        by_step = {step:(t,record) for step,t,record in items}
        if len(items) != len(stages) or set(by_step) != set(stages):
            continue
        times, records = zip(*(by_step[s] for s in stages))
        if (len(set(records)) != len(stages) or any(t >= u for t,u in zip(times,times[1:]))
                or times[-1] - times[0] >= span(interval)):
            continue
        matches[group] = (times, records)
    return matches


def utc(t):
    return datetime.fromtimestamp(t/1000, timezone.utc).isoformat(timespec='milliseconds').replace('+00:00','Z')


def findings(rows):
    for number in CATALOG:
        for (scope,host,key),(times,records) in sorted(correlate(rows,contract(number)).items()):
            yield dict(Rule='AOF-COR-'+number, Scope=scope, Device=host, LinkId=key,
                       TimeGenerated=utc(times[-1]), SpanMs=times[-1]-times[0],
                       StageTimesUTC=list(map(utc,times)), SourceRecords=records)


def load(root):
    import cloud, directory, portal
    events, stats = [], {}
    for adapter in (cloud, portal, directory):
        values, stats[adapter.__name__] = adapter.load(root)
        events.extend(values)
    return events, stats


def report(rows, stats):
    summary = {}
    for number,(stream,*_) in CATALOG.items():
        local = [r for r in rows if r['Stream']==stream]
        got = correlate(local, contract(number))
        spans = [times[-1]-times[0] for times,_ in got.values()]
        summary[number] = dict(candidate_keys=len({(r['Scope'],r['Device'],r['LinkId']) for r in local}),
                               matches=len(got), devices=len({h for _,h,_ in got}),
                               min_span_ms=min(spans, default=None), max_span_ms=max(spans, default=None))
    return dict(scope='One lab exercise. Associations can overlap across detections.',
                sources=stats, correlations=summary)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    source = cli.add_mutually_exclusive_group(required=True)
    source.add_argument('--dataset', type=Path)
    source.add_argument('--events', type=Path, help='Previously normalized JSONL')
    cli.add_argument('--export', type=Path, help='Write a NEW local evidence file. Keep private.')
    cli.add_argument('--findings', action='store_true', help='Print local evidence instead of aggregate results.')
    cli.add_argument('--verify', action='store_true', help='Compare a full replay with the saved aggregates.')
    args = cli.parse_args()
    if args.events:
        if args.verify or args.export:
            cli.error('Use --dataset for --verify or --export')
        with args.events.open(encoding='utf-8') as f:
            rows, stats = list(map(json.loads,f)), {}
    else:
        rows, stats = load(args.dataset.resolve())
    data = report(rows, stats)
    if args.verify and data != json.loads((HERE/'results.json').read_bytes()):
        raise ValueError('Replay differs from reviewed aggregates')
    if args.export:
        with args.export.open('x',encoding='utf-8') as out:
            for row in rows:
                print(json.dumps(row), file=out)
    if args.findings:
        for result in findings(rows):
            print(json.dumps(result))
    else:
        print(json.dumps(data,indent=2,sort_keys=True))


if __name__ == '__main__':
    main()
