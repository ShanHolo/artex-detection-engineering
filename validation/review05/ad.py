"""Offline case reconstruction for COR-017 and COR-018, AIR-DS-2026-001 v1.0.0."""
import argparse
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
import gzip
import hashlib
import json
from pathlib import Path
import re
from xml.etree import ElementTree as ET

UTC = timezone.utc
START = datetime.fromisoformat('2026-12-06T18:46:01Z')
END = datetime.fromisoformat('2026-12-07T00:05:04Z')
BASE = 'Azure Logs/law-mizan-soc/'
SYSMON = 'ELK Logs/ELASTIC-LIVE-20261207/events/logs-windows.sysmon_operational-mizan.ndjson.gz'
SOURCES = {
    BASE + 'AzureActivity.jsonl.gz': '35aefc9346c9a6e88b1842a5b0374f4023ca815420302c929e4094d31f8c8d38',
    BASE + 'SecurityEvent.jsonl.gz': 'a6998f09d484b62d4b796bb333f817df1e21b746bb96047afd5f75ff14e66f90',
    SYSMON: 'f4390fb7f6193a42c6275d1910372d2ea89f48b89d89f82e2f483ddacb74d868',
}
OK, FAIL = '0x8020000000000000', '0x8010000000000000'
CHANGES = '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2'
ALL = '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'
FILTERED = '89e95b76-444d-4c62-991a-0facbeda640c'
ACTION = 'microsoft.compute/virtualmachines/runcommand/action'


def rows(root, rel, tokens=()):
    path = root / rel
    with path.open('rb') as f:
        if hashlib.file_digest(f, 'sha256').hexdigest() != SOURCES[rel]:
            raise ValueError(f'Unexpected SHA-256 for {rel}')
    # Exact prefilters for the compressed exports pinned above.
    with gzip.open(path) as src:
        for line, raw in enumerate(src, 1):
            if not tokens or any(t in raw for t in tokens):
                yield line, json.loads(raw)


def norm(s):
    return str(s or '').strip().casefold()


def iso(t):
    return t.isoformat(timespec='milliseconds').replace('+00:00', 'Z')


def add(facts, stream, host, group, stages):
    # The query layer applies the final stage order, cardinality and maximum span.
    digest = hashlib.sha256(json.dumps(group, separators=(',', ':')).encode()).hexdigest()
    for stage, time, record in stages:
        ms = (time - datetime(1970, 1, 1, tzinfo=UTC)) // timedelta(milliseconds=1)
        facts.append(dict(Scope='lab', Device=host, LinkId=digest, Stream=stream,
                          Stage=stage, EventMs=ms, RecordId=record))


def windows(root):
    grouped, hosts = defaultdict(dict), defaultdict(set)
    for n, r in rows(root, BASE + 'AzureActivity.jsonl.gz'):
        if norm(r['OperationNameValue']) != ACTION:
            continue
        key = norm(r['_ResourceId']), norm(r['CorrelationId'])
        stage = norm(r['ActivityStatusValue'])
        if not all(key) or stage in grouped[key]:
            raise ValueError('Missing or ambiguous operation identifier')
        grouped[key][stage] = (datetime.fromisoformat(r['TimeGenerated']), n)
    result = []
    for key, events in grouped.items():
        if 'start' not in events or not START <= events['start'][0] < END:
            continue
        host = key[0].rsplit('/', 1)[-1]
        hosts[host].add(key[0])
        last, = events.keys() & {'success', 'failure'}
        if not events['start'][0] <= events.get('accept', events['start'])[0] <= events[last][0]:
            raise ValueError('Invalid lifecycle')
        result.append((host, events['start'][0], events[last][0], events, key))
    if any(len(v) != 1 for v in hosts.values()):
        raise ValueError('VM name collision')
    return result


def shells(root):
    devices, found = defaultdict(set), {}
    for n, doc in rows(root, SYSMON, (b'RunCommandExtension.exe', b'runcommandextension.exe')):
        r = doc['_source']
        e = r['event']
        p = r.get('process', {})
        if (e.get('code') != '1' or e.get('provider') != 'Microsoft-Windows-Sysmon'
                or norm(p.get('name')) != 'cmd.exe'
                or norm(p.get('parent', {}).get('name')) != 'runcommandextension.exe'
                or norm(r.get('user', {}).get('name')) != 'system'):
            continue
        t = datetime.fromisoformat(r['@timestamp'])
        if START <= t < END:
            host = norm(r['host']['name']).split('.')[0]
            devices[host].add(r['host']['id'])
            key = host, p['entity_id']
            if not all(key) or key in found:
                raise ValueError('Ambiguous process')
            found[key] = (host, t, n)
    if any(len(v) != 1 for v in devices.values()):
        raise ValueError('Host collision')
    return list(found.values())


def security(root):
    issuers, issues, tickets = defaultdict(set), defaultdict(list), []
    rights, negatives, seen = [], [], set()
    tokens = tuple(f'"EventID":{code},'.encode() for code in (4662, 4872, 4887, 4768))
    for n, r in rows(root, BASE + 'SecurityEvent.jsonl.gz', tokens):
        t = datetime.fromisoformat(r['TimeGenerated'])
        eid = r['EventID']
        if not (START <= t < END or eid == 4872 and START - timedelta(days=1) <= t < START):
            continue
        host, record = norm(r['Computer']), norm(r['EventRecordId'])
        if not host or not record or (host, record) in seen:
            raise ValueError('Unexpected Security event identity')
        seen.add((host, record))
        status = norm(r.get('Keywords'))
        short = host.split('.')[0]
        if eid == 4662:
            if norm(r['ObjectServer']) != 'ds' or norm(r['AccessMask']) != '0x100':
                continue
            props = norm(r['Properties'])
            if CHANGES in props and status == FAIL:
                negatives.append(iso(t))
            if (status == OK and norm(r['SubjectUserName']) == short + '$'
                    and any(x in props for x in (CHANGES, ALL, FILTERED))):
                rights.append((t, host, record, norm(r['SubjectLogonId']), ALL in props))
            continue
        data = {x.get('Name'): norm(x.text) for x in ET.fromstring(r['EventData'])}
        if eid == 4872 and status == OK:
            name = data.get('KeyContainer', '')
            if name and f'ldap:///cn={name},cn={short},cn=cdp,' in data.get('PublishURLs', ''):
                issuers[host].add((name, n))
        if eid == 4887 and status == OK and '\\svc_' in data.get('Requester', ''):
            key = host, data['RequestId'], data['Requester'], data['SerialNumber']
            if all(key):
                issues[key].append((t, record))
        if eid == 4768 and data.get('CertSerialNumber') and data.get('CertIssuerName'):
            ok = status == OK and data.get('Status') == '0x0' and data.get('PreAuthType') == '16'
            tickets.append((t, host, record, data['CertIssuerName'], data['CertSerialNumber'],
                            ok, status == FAIL, data['Status'], data['PreAuthType']))
    return issuers, issues, tickets, rights, sorted(negatives)


def replication(ops, procs, rights, negatives, facts):
    def containing(host, t):
        return [w for w in ops if host == w[0] and w[1] <= t <= w[2]]

    groups = []
    for host, start, end, rows_by_status, key in sorted(ops, key=lambda x: x[1]):
        if set(rows_by_status) != {'start', 'accept', 'success'}:
            continue
        candidates = [p for p in procs if p[0] == host and start <= p[1] <= end]
        if len(candidates) != 1:
            continue
        _, shell, n = candidates[0]
        if shell < rows_by_status['accept'][0] or len(containing(host, shell)) != 1:
            continue
        checks = sorted(r for r in rights if r[1].split('.')[0] == host and shell <= r[0] <= end)
        anchors = [r for r in checks if r[4]]
        if (not anchors or len({r[1] for r in checks}) != 1
                or any(len(containing(host, r[0])) != 1 for r in checks)):
            continue
        t, dc, record, _, _ = anchors[0]
        add(facts, 'dcrepl', host, key, [
            ('command', start, 'AzureActivity:' + str(rows_by_status['start'][1])),
            ('process', shell, f'Sysmon:{n}'), ('replication', t, f'Security:{dc}:{record}')])
        groups.append(dict(start=iso(start), guest=iso(shell), first_all=iso(t), end=iso(end),
                           success_rows=len(checks), get_changes_all_rows=len(anchors),
                           sessions=len({r[3] for r in checks}), sysmon_line=n,
                           azure_lines={k: v[1] for k, v in rows_by_status.items()},
                           security_record_ids=[int(r[2]) for r in checks]))
    return dict(failed_get_changes=negatives, vm_operation_candidates=groups,
                own_account_right_rows=len(rights), own_account_all_rows=sum(r[4] for r in rights))


def certificates(issuers, issues, tickets, facts):
    output = []
    unique = Counter(k[:2] for k in issues)
    owners = defaultdict(set)
    for host, refs in issuers.items():
        for issuer, _ in refs:
            owners[issuer].add(host)
    by_serial = Counter((k[0], k[3]) for k in issues)
    for key, evidence in sorted(issues.items(), key=lambda p: min(p[1])):
        host, request, _, serial = key
        ca_names = {k for k, _ in issuers[host]}
        if len(ca_names) != 1 or unique[key[:2]] != 1 or by_serial[host, serial] != 1:
            raise ValueError('Unresolved CA or serial')
        name, = ca_names
        if owners[name] != {host}:
            raise ValueError('Ambiguous issuer')
        issued, record = min(evidence)
        uses = sorted(row for row in tickets if row[3:5] == (name, serial) and row[0] >= issued)
        successes = [r for r in uses if r[5]]
        stages = [('issued', issued, f'Security:{host}:{record}')]
        if successes:
            t, dc, ticket, *_ = successes[0]
            stages.append(('ticket', t, f'Security:{dc}:{ticket}'))
        add(facts, 'cert', host.split('.')[0], key, stages)
        output.append(dict(request=int(request), issued=iso(issued), issue_records=sorted(int(r[1]) for r in evidence),
                           issuer_4872_lines=sorted(n for _, n in issuers[host]),
                           linked_4768=[dict(time=iso(r[0]), record=int(r[2]), success_type16=r[5],
                                             audit_failure=r[6], status=r[7], pre_auth=r[8]) for r in uses]))
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dataset', type=Path, required=True)
    parser.add_argument('--facts', type=Path, help='Private candidate rows for the query stage')
    args = parser.parse_args()
    facts = []
    issuers, issues, tickets, rights, negatives = security(args.dataset)
    out = {'source_sha256': SOURCES, 'start': iso(START), 'end_exclusive': iso(END),
           'cert': certificates(issuers, issues, tickets, facts),
           'dcrepl': replication(windows(args.dataset), shells(args.dataset), rights, negatives, facts)}
    if args.facts:
        with args.facts.open('x', encoding='utf-8') as f:
            args.facts.chmod(0o600)
            json.dump(facts, f, indent=2)
            f.write('\n')
    print(json.dumps(out, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
