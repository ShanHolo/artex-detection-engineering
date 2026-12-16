"""Optional AD evidence. One organization and one bounded event-time slice per run."""
from collections import defaultdict, Counter
from datetime import datetime, timedelta
from hashlib import file_digest
import gzip
import json

LOOKBACK = timedelta(minutes=5)
NETWORK = timedelta(seconds=5)
ZERO = {'', '0', '0x0', '-'}


def norm(value):
    return str(value).strip().lower() if value is not None else ''


def recent(rows, anchor, age):
    """Reject ambiguous keys even if only one candidate is recent."""
    if len(rows) == 1 and anchor - age <= rows[0][0] <= anchor:
        return rows[0]


def context_row(code, obj, data, host, when, elastic):
    if code == '4886':
        key = host, str(data.get('RequestId') or '').strip(), norm(data.get('Requester'))
        if all(key):
            return 'receipt', key, (when,)
    if code == '4624' and str(data.get('LogonType')) == '3':
        key = host, norm(data.get('TargetUserSid')), norm(data.get('TargetLogonId'))
        if all(key) and key[-1] not in ZERO:
            address = (obj.get('source') or {}).get('ip') if elastic else data.get('IpAddress')
            return 'session', key, (when, norm(address))


def endpoint_data(root, start, end):
    """Resolve process and network IDs with the lab's static, unique address inventory."""
    directory = root / 'Azure Logs'
    sums = {}
    for line in (directory / 'SHA256SUMS').read_text().splitlines():
        if line.strip():
            digest, name = line.split(None, 1)
            sums[name.removeprefix('*').removeprefix('./')] = digest

    def rows(name):
        key = 'defender-xdr/hunting/' + name + '.jsonl.gz'
        with (directory / key).open('rb') as raw:
            if file_digest(raw, 'sha256').hexdigest() != sums[key]:
                raise ValueError('Checksum failed: ' + name)
        with gzip.open(directory / key) as stream:
            yield from map(json.loads, stream)

    owners, starts, connections = defaultdict(set), defaultdict(list), defaultdict(list)
    for r in rows('DeviceNetworkInfo'):
        for item in json.loads(r.get('IPAddresses') or '[]'):
            ip, device = norm(item.get('IPAddress')), norm(r.get('DeviceName'))
            if ip and device:
                owners[ip].add(device)
    for r in rows('DeviceProcessEvents'):
        if r.get('ActionType') == 'ProcessCreated':
            key = norm(r.get('DeviceId')), norm(r.get('ProcessUniqueId'))
            if all(key):
                starts[key].append((datetime.fromisoformat(r['ProcessCreationTime']),
                                    norm(r.get('DeviceName')), norm(r.get('FileName'))))
    for r in rows('DeviceNetworkEvents'):
        if r.get('ActionType') != 'ConnectionSuccess':
            continue
        at = datetime.fromisoformat(r['Timestamp'])
        hosts = owners[norm(r.get('RemoteIP'))]
        key = norm(r.get('DeviceId')), norm(r.get('InitiatingProcessUniqueId'))
        if start <= at < end and len(hosts) == 1 and len(starts.get(key, ())) == 1:
            created, device, image = starts[key][0]
            if created <= at and device and image and device == norm(r.get('DeviceName')):
                connections[next(iter(hosts))].append((at, device, image))
    return owners, connections


def enrich(events, evidence, endpoints):
    """Keep ambiguous endpoint contacts as candidates for review, never as request attribution."""
    owners, connections = endpoints
    sessions, receipts, groups = defaultdict(list), defaultdict(list), defaultdict(list)
    for kind, key, item in evidence:
        (sessions if kind == 'session' else receipts)[key].append(item)
    sources, contacts = {}, {}
    for e in events:
        if e['rule'] not in (1, 3) or not e['record'] or not all(e['key']):
            continue
        key = e['key']
        if e['rule'] == 1:
            groups[key].append(e['when'])
        elif e['session'] not in ZERO:
            match = recent(sessions[key[0], key[-1], e['session']], e['when'], LOOKBACK)
            if match and match[1] not in ('', '-'):
                sources[key[0], e['record']] = match[1]
    for key, times in groups.items():
        found = recent(receipts[key[:3]], min(times), LOOKBACK)
        if found:
            at = found[0]
            contacts[key] = [(at - t, host, image) for t, host, image in connections.get(key[0], ())
                             if at - NETWORK <= t <= at]
    return sources, contacts


def report(events, evidence, endpoints):
    sources, contacts = enrich(events, evidence, endpoints)
    return dict(unique_receipts=len(contacts),
                requests_by_candidate_count=dict(sorted(Counter(str(len(v)) for v in contacts.values()).items())),
                failures_with_source=len(sources),
                distinct_source_ips=len(set(sources.values())),
                failures_with_unique_device=sum(len(endpoints[0].get(ip, ())) == 1 for ip in sources.values()))
