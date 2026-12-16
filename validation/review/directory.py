"""Directory and certificate evidence for COR-005/006. One trusted inventory snapshot."""
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path
import gzip
import hashlib
import json
import re
import runpy
import sys

ROOT = Path(__file__).resolve().parents[2]
AD = ROOT / 'validation/tuning/ch03'
sys.path.insert(0, str(AD))
try:
    audit = runpy.run_path(str(AD / 'tests.py'))
finally:
    sys.path.pop(0)
base, context = audit['base'], audit['context']
start, end = audit['START'], audit['END']
endpoint = runpy.run_path(str(ROOT / '04-endpoint-detection/replay.py'))
norm = context.norm


def windows(path, elastic):
    """Reuse the chapter 03 predicates. Preserve audit IDs for all four event types."""
    evidence = defaultdict(list)
    denied, issued = [], defaultdict(list)
    tag = re.compile(rb'"code":"(4886|4887|4624|4662)"' if elastic else
                     rb'"EventID":(4886|4887|4624|4662)[,}]')
    with gzip.open(path) as raw:
        for line in raw:
            if not tag.search(line):
                continue
            row = json.loads(line)
            code, data, _ = base.unpack(row, elastic)
            obj = row.get('_source', row)
            when = datetime.fromisoformat(obj['@timestamp' if elastic else 'TimeGenerated'])
            if not start <= when < end:
                continue
            if code in ('4886', '4624'):
                host = obj['winlog'].get('computer_name') if elastic else obj.get('Computer')
                record = obj['winlog'].get('record_id') if elastic else obj.get('EventRecordId')
                item = context.context_row(code, obj, data, norm(host), when, elastic)
                if item:
                    kind, key, values = item
                    evidence[kind, key].append((*values, norm(record)))
            elif code in ('4662', '4887'):
                event = audit['project'](row, elastic)
                if event and event['rule'] == 3:
                    denied.append(event)
                elif event and event['rule'] == 1:
                    issued[event['key']].append(event)
    return denied, issued, evidence


def defender(root):
    """Use END-003 and two Defender exports verified against their own SHA-256 manifest."""
    source = root / 'Azure Logs/defender-xdr/hunting'
    manifest = json.loads((source / 'manifest.json').read_bytes())['tables']

    def rows(name):
        path = source / (name + '.jsonl.gz')
        with path.open('rb') as raw:
            if hashlib.file_digest(raw, 'sha256').hexdigest() != manifest[name]['sha256']:
                raise ValueError(f'Checksum failed for {name}')
        with gzip.open(path) as raw:
            count = 0
            for count, line in enumerate(raw, 1):
                yield count, json.loads(line)
            if count != manifest[name]['rows']:
                raise ValueError(f'Unexpected row count for {name}')

    return inventory(rows('DeviceNetworkInfo'), endpoint['lines'](root, 'DeviceProcessEvents'),
                     rows('DeviceNetworkEvents'))


def inventory(devices, processes, network):
    # The simulation reuses an address before the exercise. Require one in-window owner.
    owners, starts, contacts = defaultdict(set), defaultdict(list), defaultdict(list)
    for _, row in devices:
        if start <= endpoint['utc'](row['Timestamp']) < end:
            owner = norm(row.get('DeviceId')), norm(row.get('DeviceName'))
            for ip in json.loads(row.get('IPAddresses') or '[]'):
                addr = norm(ip.get('IPAddress'))
                if addr and all(owner):
                    owners[addr].add(owner)
    for line, row in processes:
        key = norm(row.get('DeviceId')), norm(row.get('ProcessUniqueId'))
        if row.get('ActionType') != 'ProcessCreated' or not all(key):
            continue
        created = endpoint['utc'](row['ProcessCreationTime'])
        if start <= created < end:
            codes = endpoint['classify'](False, '', row.get('FileName') or '', row.get('FolderPath') or '')
            starts[key].append((created, norm(row.get('DeviceName')), line, '003' in codes))
    for line, row in network:
        if row.get('ActionType') != 'ConnectionSuccess':
            continue
        key = norm(row.get('DeviceId')), norm(row.get('InitiatingProcessUniqueId'))
        when = endpoint['utc'](row['Timestamp'])
        if not start <= when < end or len(starts.get(key, ())) != 1:
            continue
        created, host, proc_line, upload = starts[key][0]
        if not upload or not host or host != norm(row.get('DeviceName')) or created > when:
            continue
        if not row.get('InitiatingProcessCreationTime') or endpoint['utc'](row['InitiatingProcessCreationTime']) != created:
            continue
        local, remote = norm(row.get('LocalIP')), norm(row.get('RemoteIP'))
        if owners.get(local) != {(key[0], host)} or len(owners.get(remote, ())) != 1:
            continue
        _, target = next(iter(owners[remote]))
        if target != host:
            contacts[target].append((when, line, key, local, host, created, proc_line))
    return contacts, sum(int(item[-1]) for rows in starts.values() for item in rows)


def candidates(denied, issued, evidence, contacts):
    """Emit one candidate per audit anchor. Final order and span checks belong to each query."""
    from common import fact
    pending, counts = [], Counter()
    counts['failed_checks'] = len(denied)
    counts['issuance_records'] = sum(map(len, issued.values()))
    counts['request_groups'] = len(issued)

    def offer(stream, case, target, previous, final, address=None):
        # Repeated connections by one process are one observation. Competing processes are ambiguous.
        candidates = defaultdict(list)
        for contact in contacts.get(target, ()):
            if address is not None and address != contact[3]:
                continue
            if previous[0] - timedelta(seconds=60) <= contact[0] <= previous[0]:
                candidates[contact[2]].append(contact)
        if len(candidates) != 1:
            counts[stream + ('_ambiguous_process' if candidates else '_no_contact')] += 1
            return
        rows = next(iter(candidates.values()))
        at, net, process_key, _, device, created, proc = min(rows)
        counts[stream + '_additional_contacts'] += len(rows) - 1
        pending.append((stream, case, device, process_key, [
            ('process', created, f'DeviceProcessEvents:{proc}'),
            ('connect', at, f'DeviceNetworkEvents:{net}'),
            ('logon' if stream == 'directory' else 'receipt', previous[0], f'{target}:Security:{previous[-1]}'),
            ('denied' if stream == 'directory' else 'issued', final['when'], f'{target}:Security:{final["record"]}')
        ]))

    for row in denied:
        key = row['key']
        matches = evidence.get(('session', (key[0], key[-1], row['session'])), ())
        if (not all(key) or not row['record'] or row['session'] in context.ZERO or len(matches) != 1
                or not matches[0][-1] or matches[0][1] in ('', '-')):
            counts['directory_unresolved_logon'] += 1
            continue
        counts['directory_unique_logon'] += 1
        offer('directory', (key[0], row['record']), key[0], matches[0], row, matches[0][1])
    serials = Counter(key[:3] for key in issued)
    for key, rows in issued.items():
        matches = evidence.get(('receipt', key[:3]), ())
        if (not all(key) or not all(r['record'] for r in rows) or serials[key[:3]] != 1
                or len(matches) != 1 or not matches[0][-1]):
            counts['certificate_unresolved_receipt'] += 1
            continue
        counts['certificate_unique_receipt'] += 1
        first = min(rows, key=lambda e: (e['when'], e['record']))
        offer('certificate', key, key[0], matches[0], first)

    uses = Counter((s, p) for s, _, _, p, _ in pending)
    anchors = Counter((s, case) for s, case, *_ in pending)
    events = []
    for stream, case, device, proc, rows in pending:
        if uses[stream, proc] != 1 or anchors[stream, case] != 1:
            counts[stream + '_ambiguous_anchor'] += 1
            continue
        counts[stream + '_candidates'] += 1
        for stage, timestamp, record in rows:
            events.append(fact(stream, json.dumps(case), device, stage, timestamp, record))
    for stream in ('directory', 'certificate'):
        counts.setdefault(stream + '_ambiguous_process', 0)
        counts.setdefault(stream + '_ambiguous_anchor', 0)
    return sorted(events, key=lambda e: (e['LinkId'], e['EventMs'], e['RecordId'])), dict(sorted(counts.items()))


def load(root):
    contacts, starts = defender(root)
    outputs = [candidates(*windows(path, bool(i)), contacts)
               for i, path in enumerate(base.sources(root))]
    if outputs[0] != outputs[1]:
        raise ValueError('Windows source parity failed for directory evidence')
    events, stats = outputs[0]
    stats.update(windows_exports_agree=True, verified_files=5, upload_process_starts=starts)
    return events, stats


def synthetic():
    """Exercise identity and cardinality decisions separately from the rule windows."""
    def t(s):
        return start + timedelta(seconds=s)

    def device(name, ip):
        return dict(DeviceName=name, DeviceId=name, IPAddresses=json.dumps([{'IPAddress': ip}]),
                    Timestamp=t(0).isoformat())

    source, target = '192.0.2.1', '192.0.2.2'
    owner = device('web', source)
    server = device('dc', target)
    proc = dict(DeviceName='web', DeviceId='web', ProcessUniqueId='123',
                ProcessCreationTime=t(1).isoformat(), ActionType='ProcessCreated',
                FolderPath=r'C:\site\uploads', FileName='sample.exe')
    net = dict(DeviceName='web', DeviceId='web', InitiatingProcessUniqueId='123',
               InitiatingProcessCreationTime=t(1).isoformat(), ActionType='ConnectionSuccess',
               Timestamp=t(2).isoformat(), LocalIP=source, RemoteIP=target)
    denied = dict(key=('dc', 'test', 'actor', 'sid'), session='0x12', record='44', when=t(4))
    group = ('dc', '9', 'test\\svc_a', 'serial')
    cert = {group: [dict(record='46', when=t(5)), dict(record='45', when=t(4))]}
    login = ('session', ('dc', 'sid', '0x12'))
    request = ('receipt', group[:3])
    row = (t(3), source, '43')
    cases = []

    def probe(label, *, devices=(owner, server), starts=(proc,), conns=(net,),
              checks=(denied,), sessions=(row,), issuance=cert, receipts=((t(3), '42'),),
              expected=()):
        links, _ = inventory(enumerate(devices, 1), enumerate(starts, 1), enumerate(conns, 1))
        events, _ = candidates(checks, issuance, {login: sessions, request: receipts}, links)
        if Counter(e['Stream'] for e in events) != Counter({stream: 4 for stream in expected}):
            raise ValueError(f'Unexpected candidate in {label}')
        if any(e['Stage'] == 'issued' and not e['RecordId'].endswith(':45') for e in events):
            raise ValueError('Earliest issuance record missing')
        cases.append(label)

    both = ('directory', 'certificate')
    probe('distinct anchors', expected=both)
    probe('same process, two contacts', conns=(net, dict(net, Timestamp=t(2.5).isoformat())), expected=both)
    probe('duplicate process identity', starts=(proc, proc))
    probe('unexpected path', starts=(dict(proc, FolderPath=r'C:\site\temp'),))
    probe('duplicate remote IP owner', devices=(owner, server, device('other', target)))
    probe('duplicate local IP owner', devices=(owner, server, device('other', source)))
    probe('old address owner excluded', devices=(owner, server, dict(device('other', target),
          Timestamp=t(-100).isoformat())), expected=both)
    for field, value in [('ActionType', 'ConnectionFailed'), ('InitiatingProcessUniqueId', '124'),
                         ('InitiatingProcessCreationTime', t(0).isoformat()), ('DeviceId', 'other'),
                         ('DeviceName', 'other'), ('Timestamp', t(0).isoformat()),
                         ('RemoteIP', ''), ('LocalIP', '')]:
        probe('invalid ' + field, conns=({**net, field: value},))
    probe('two possible processes', starts=(proc, dict(proc, ProcessUniqueId='456')),
          conns=(net, dict(net, InitiatingProcessUniqueId='456')))
    cert_only = ('certificate',)
    probe('multiple network logons', sessions=(row, row), expected=cert_only)
    probe('other session', checks=(dict(denied, session='0x13'),), expected=cert_only)
    probe('other SID', checks=(dict(denied, key=(*denied['key'][:-1], 'x')),), expected=cert_only)
    probe('source IP mismatch', sessions=((t(3), '192.0.2.3', '43'),), expected=cert_only)
    probe('one process, two failed checks', checks=(denied, dict(denied, record='47')), expected=cert_only)
    probe('multiple receipts', receipts=((t(3), '42'), (t(3), '49')), expected=('directory',))
    probe('no receipt', receipts=(), expected=('directory',))
    probe('conflicting serials', issuance={**cert, (*group[:3], 'other'): cert[group]}, expected=('directory',))
    return dict(passed=len(cases), positive_controls=3, exclusion_controls=len(cases) - 3)
