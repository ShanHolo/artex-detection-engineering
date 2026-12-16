"""Replay AOF-END-005 against AIR-DS-2026-001 v1.0.0. Python 3.11+, standard library."""
import argparse
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import gzip
import hashlib
import json
from pathlib import Path

START = datetime.fromisoformat('2026-12-06T18:46:01Z')
END = datetime.fromisoformat('2026-12-07T00:05:04Z')
IMAGE = '/usr/bin/dash'
DEFENDER = 'Azure Logs/defender-xdr/hunting'
ELASTIC = 'ELK Logs/ELASTIC-LIVE-20261207'
STREAM = 'logs-auditd.log-mizan'
PINNED = {
    'defender': '13d026f47ba798829ba380548649d34e9e896f438e3e57ac5d9213cffd0df8c8',
    'auditd': '2ff55bf09e248cfba16b51984bd06fbe8aae23b8798f523228088d68f9064951',
}


def inputs(root):
    hunting = root / DEFENDER
    elastic = root / ELASTIC
    d = json.loads((hunting / 'manifest.json').read_bytes())['tables']['DeviceProcessEvents']
    e = json.loads((elastic / 'manifest.json').read_bytes())['streams'][STREAM]
    for name, file, meta, expected in (
        ('defender', hunting / 'DeviceProcessEvents.jsonl.gz', d, d['rows']),
        ('auditd', elastic / 'events' / (STREAM + '.ndjson.gz'), e, e['docs']),
    ):
        with file.open('rb') as f:
            if hashlib.file_digest(f, 'sha256').hexdigest() != meta['sha256'] or meta['sha256'] != PINNED[name]:
                raise ValueError(f'Unexpected SHA-256 for {file.name}')
        yield name, file, expected


def defender_match(r):
    return (r.get('ActionType') == 'ProcessCreated' and r.get('AccountName') == 'postgres'
            and r.get('FileName') == 'dash' and r.get('FolderPath') in (IMAGE, '/usr/bin', '/usr/bin/'))


def audit_candidate(s):
    log = s.get('auditd', {}).get('log', {})
    return (log.get('record_type') == 'SYSCALL' and log.get('SYSCALL') == 'execve'
            and s.get('user', {}).get('effective', {}).get('name') == 'postgres'
            and s.get('process', {}).get('executable') == IMAGE)


def clock(text):
    t = datetime.fromisoformat(text)
    if t.utcoffset() != timedelta(0):
        raise ValueError('Expected UTC')
    return t


def phase(t):
    return 'before' if t < START else 'during' if t < END else 'after'


@dataclass(frozen=True)
class Event:
    time: datetime
    host: str
    pid: int
    line: int
    ingested: datetime | None = None


def read(name, file, expected):
    counts = dict(before=0, during=0, after=0)
    excluded = counts.copy()
    identities = set()
    rows = []
    n = 0
    with gzip.open(file, 'rb') as f:
        for n, line in enumerate(f, 1):
            # In these hash-pinned UTF-8 exports all relevant account names appear literally.
            if b'postgres' not in line and b'\\u' not in line:
                continue
            r = json.loads(line)
            if name == 'defender':
                if not defender_match(r):
                    continue
                t = clock(r['Timestamp'])
                if t != clock(r['TimeGenerated']):
                    raise ValueError('Defender clock mismatch')
                row = Event(t, r['DeviceName'], r['ProcessId'], n)
                key = (row.host, r['Timestamp'], r['ReportId'])
            else:
                s = r['_source']
                if not audit_candidate(s):
                    continue
                t = clock(s['@timestamp'])
                success = s['auditd']['log'].get('success')
                if type(success) is not bool:
                    raise ValueError('Unexpected auditd success type')
                if not success:
                    excluded[phase(t)] += 1
                    continue
                row = Event(t, s['host']['name'], s['process']['pid'], n, clock(s['event']['ingested']))
                key = (r['_index'], r['_id'])
            counts[phase(t)] += 1
            if phase(t) == 'during':
                identities.add(key)
                rows.append(row)
    if n != expected:
        raise ValueError(f'Unexpected line count for {file.name}')
    report = dict(sha256=PINNED[name], source_lines=n, matches=counts, distinct_source_keys_during=len(identities))
    if name == 'auditd':
        report['failed_execve_excluded'] = excluded
    return rows, report


def iso(t):
    return t.isoformat().replace('+00:00', 'Z')


def example(row):
    fields = dict(line=row.line, event_utc=iso(row.time), host=row.host, pid=row.pid)
    if row.ingested is not None:
        fields['ingested_utc'] = iso(row.ingested)
    return fields


def histogram(rows):
    by_minute = Counter(row.time.replace(second=0, microsecond=0) for row in rows)
    first = START.replace(second=0, microsecond=0)
    n = (END - first + timedelta(minutes=1) - timedelta(microseconds=1)) // timedelta(minutes=1)
    frequencies = Counter(by_minute[first + timedelta(minutes=k)] for k in range(n))
    if sum(size * count for size, count in frequencies.items()) != len(rows):
        raise ValueError('Histogram total differs')
    peak = max(by_minute.values())
    return {
        'utc_minutes_intersecting_window': n,
        'active_minutes': len(by_minute),
        'minutes_by_match_count': {
            '0': frequencies[0],
            '1-9': sum(v for k, v in frequencies.items() if 1 <= k <= 9),
            '10-49': sum(v for k, v in frequencies.items() if 10 <= k <= 49),
            '50-99': sum(v for k, v in frequencies.items() if 50 <= k <= 99),
            '100+': sum(v for k, v in frequencies.items() if k >= 100),
        },
        'peak_rows': peak,
        'peak_minute_starts': sorted(iso(t) for t, count in by_minute.items() if count == peak),
    }


def compare(defender, auditd, tolerance_ms):
    """Count only mutually unique pairs within an inclusive event-time tolerance."""
    by_pid = defaultdict(list)
    for row in auditd:
        by_pid[row.host, row.pid].append(row)
    tolerance = timedelta(milliseconds=tolerance_ms)
    left, right = defaultdict(list), Counter()
    for row in defender:
        for other in by_pid[row.host, row.pid]:
            if abs(row.time - other.time) <= tolerance:
                left[row].append(other)
                right[other] += 1
    pairs = [(row, hits[0]) for row, hits in left.items() if len(hits) == 1 and right[hits[0]] == 1]
    result = dict(tolerance_ms=tolerance_ms, mutually_unique_pairs=len(pairs),
                  defender_no_candidate=len(defender) - len(left), auditd_no_candidate=len(auditd) - len(right),
                  defender_ambiguous=len(left) - len(pairs), auditd_ambiguous=len(right) - len(pairs))
    if pairs and tolerance_ms == 1000:
        a, b = min(pairs, key=lambda pair: (pair[0].time, pair[0].line))
        result['first_candidate'] = dict(defender=example(a), auditd=example(b))
    return result


def replay(root):
    reports, events = {}, {}
    for name, file, expected in inputs(root):
        rows, report = read(name, file, expected)
        report.update(path=file.relative_to(root).as_posix(), hosts=dict(Counter(r.host for r in rows)),
                      distinct_host_pid=len({(r.host, r.pid) for r in rows}), per_minute=histogram(rows),
                      first=example(min(rows, key=lambda r: r.time)), last=example(max(rows, key=lambda r: r.time)))
        reports[name] = report
        events[name] = rows
    return dict(rule='AOF-END-005', start_inclusive=iso(START), end_exclusive=iso(END),
                reports=reports, comparison=[compare(events['defender'], events['auditd'], ms) for ms in (0, 1000, 5000)])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dataset', type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(replay(args.dataset), sort_keys=True, indent=2))
