"""Reproduce the Chapter 03 aggregate checks on AIR-DS-2026-001 v1.0.0.
Python 3.11+. Input is read-only. No event records are written to disk.
"""
from pathlib import Path
from datetime import datetime
import argparse
import collections
import gzip
import hashlib
import json
import re

START = '2026-12-06T18:46:01Z'
END = '2026-12-07T00:05:04Z'
RIGHT = '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2'
FAILURE = '0x8010000000000000'
FIELDS = {4887: ('Requester', 'RequestId'), 4886: ('Requester', 'RequestId'),
          4724: ('TargetUserName', 'SubjectUserName', 'TargetSid'),
          4738: ('TargetUserName', 'SubjectUserName', 'TargetSid'),
          4662: ('SubjectUserName', 'ObjectServer')}


def lower(x):
    return x.lower() if isinstance(x, str) else ''


def unpack(row, elastic):
    if elastic:
        r = row.get('_source', row)
        w = r.get('winlog') or {}
        e = r.get('event') or {}
        return str(e.get('code')), w.get('event_data') or {}, lower(e.get('outcome')) == 'failure'
    return str(row.get('EventID')), row, lower(row.get('Keywords')) == FAILURE


def right_check(d, elastic):
    mask = d.get('AccessMask')
    if elastic and isinstance(mask, list) and len(mask) == 1:
        mask = mask[0]
    return (lower(mask) == '0x100' and lower(d.get('ObjectServer')) == 'ds'
            and RIGHT in lower(d.get('Properties')))


def classify(row, elastic=False):
    """Return a rule number, or zero. Inputs follow the two exported schemas."""
    code, d, failure = unpack(row, elastic)
    if code == '4887' and '\\svc_' in lower(d.get('Requester')):
        return 1
    if code == '4724' and lower(d.get('TargetUserName')).startswith('adm.'):
        return 2
    if code == '4662' and failure and right_check(d, elastic):
        return 3
    return 0


def sources(root):
    az = root / 'Azure Logs'
    el = root / 'ELK Logs/ELASTIC-LIVE-20261207'
    log = 'law-mizan-soc/SecurityEvent.jsonl.gz'
    stream = 'logs-system.security-mizan'
    sums = {}
    for line in (az / 'SHA256SUMS').read_text(encoding='utf-8').splitlines():
        if line.strip():
            digest, name = line.split(None, 1)
            sums[name.removeprefix('*').removeprefix('./')] = digest
    streams = json.loads((el / 'manifest.json').read_text(encoding='utf-8'))['streams']
    files = [(az / log, sums[log]), (el / 'events' / (stream + '.ndjson.gz'), streams[stream]['sha256'])]
    for path, digest in files:
        with path.open('rb') as f:
            if hashlib.file_digest(f, 'sha256').hexdigest() != digest.lower():
                raise ValueError(f'Checksum failed for {path.name}')
    return [p for p, _ in files]


def utc(s):
    return datetime.fromisoformat(s)


def scan(path, elastic):
    # A byte prefilter avoids parsing every unrelated record in these pinned files.
    # Parse matching records and check the actual top-level fields again.
    tag = re.compile(rb'"code"\s*:\s*"?(?:488[67]|4724|4738|4662)\b' if elastic else
                     rb'"EventID"\s*:\s*"?(?:488[67]|4724|4738|4662)\b')
    bounds = [utc(START), utc(END)]
    periods = ('before', 'exercise', 'after')
    totals = {p: [0, 0, 0] for p in periods}
    parents = {p: 0 for p in periods}
    matching_right = {p: 0 for p in periods}
    rows, selected = 0, []
    serials = collections.defaultdict(list)
    with gzip.open(path) as raw:
        for rows, line in enumerate(raw, 1):
            if not tag.search(line):
                continue
            obj = json.loads(line)
            r = obj.get('_source', obj)
            code, d, failure = unpack(r, elastic)
            if code not in {'4886','4887','4724','4738','4662'}:
                continue
            eid = int(code)
            ts = r['@timestamp'] if elastic else r['TimeGenerated']
            clock = utc(ts)
            period = periods[int(clock >= bounds[0]) + int(clock >= bounds[1])]
            rule = classify(r, elastic)
            if rule:
                totals[period][rule - 1] += 1
            if eid == 4724:
                parents[period] += 1
            if eid == 4662 and right_check(d, elastic):
                matching_right[period] += 1
            if period != 'exercise' or not rule and eid not in (4886, 4738):
                continue
            host = r['winlog']['computer_name'] if elastic else r['Computer']
            rec = r['winlog']['record_id'] if elastic else r['EventRecordId']
            if elastic and rule == 1:
                serials[(lower(host), d['RequestId'])].append(d.get('SerialNumber'))
            ing = r['event']['ingested'] if elastic else None
            selected.append(dict(line=rows, code=eid, rule=rule, host=host, record=str(rec),
                                 time=ts, ingested=ing, **{k:d.get(k) for k in FIELDS[eid]}))
    summary = dict(rows=rows, matches=totals, all_4724=parents,
                   right_checks_before_outcome_filter=matching_right)
    if elastic:
        summary['exercise_issuance_checks'] = dict(
            request_groups_with_two_matching_serials=sum(
                len(v) == 2 and all(v) and v[0] == v[1] for v in serials.values()
            ),
            distinct_authority_and_serial_pairs=len({
                (authority, serial) for (authority, _), values in serials.items()
                for serial in values if serial
            }),
        )
    return summary, selected


def event_key(x):
    return (x['host'].lower(), x['code'], x['record'], utc(x['time']).isoformat(timespec='milliseconds'),
            *(str(x[k]).lower() for k in FIELDS[x['code']]))


def summarize(az, el):
    azure, elastic = sorted(az, key=event_key), sorted(el, key=event_key)
    if list(map(event_key, azure)) != list(map(event_key, elastic)):
        raise ValueError('Selected event sets differ')
    joined = sorted(zip(azure, elastic),key=lambda p:p[1]['time'])
    examples = []
    latency = {i: [] for i in [1,2,3]}
    for a,e in joined:
        lag = round((utc(e['ingested']) - utc(e['time'])).total_seconds() * 1000)
        if e['rule']:
            latency[e['rule']].append(lag)
        examples.append(dict(event_id=e['code'], azure_line=a['line'], elastic_line=e['line'],
                             event_time_utc=e['time'], event_ingested_utc=e['ingested'], delay_ms=lag))
    keys = lambda x:(lower(x['host']), x['RequestId'])
    requests = collections.Counter(keys(x) for x in el if x['code']==4886)
    issues = collections.Counter(keys(x) for x in el if x['rule']==1)
    linked = sum(requests[k]==1 and issues[k]==2 for k in issues)
    subjects = collections.Counter(lower(x['SubjectUserName']) for x in el if x['rule']==3)
    resets = [(x,y) for x in az if x['rule']==2 for y in az if y['code']==4738
              and x['host']==y['host'] and x['TargetSid'] and x['TargetSid']==y['TargetSid']
              and x['SubjectUserName']==y['SubjectUserName']
              and 0 <= (utc(y['time'])-utc(x['time'])).total_seconds() <= 1]
    return dict(matched_event_rows_including_context=len(joined),
                latency_ms={str(i):dict(min=min(v),max=max(v),over_five_minutes=sum(j>300000 for j in v))
                            for i,v in latency.items() if v},
                certificate_request_groups=len(issues), groups_with_one_4886_and_two_4887=linked,
                distinct_issuance_record_ids=len({(x['host'],x['record']) for x in el if x['rule']==1}),
                reset_to_account_change_ms=[round((utc(y['time'])-utc(x['time'])).total_seconds()*1000,3) for x,y in resets],
                distinct_failed_right_check_subjects=len(subjects),
                failure_rows_with_dollar_suffix=sum(n for k,n in subjects.items() if k.endswith('$')),
                selected_rows=examples)


def replay(root):
    azure, elastic = sources(root)
    a, az = scan(azure, False)
    e, el = scan(elastic, True)
    return dict(sha256_verified=2, start_inclusive_utc=START, end_exclusive_utc=END,
                rule_order=['AOF-AD-001','AOF-AD-002','AOF-AD-003'],
                Azure=a, Elastic=e, exercise=summarize(az,el))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dataset', type=Path)
    print(json.dumps(replay(parser.parse_args().dataset), indent=2))
