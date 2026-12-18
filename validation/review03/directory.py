"""Reproduce the two directory correlations in Review 03. Python 3.11+."""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone, timedelta
from decimal import Decimal
import gzip
import hashlib
import json
from pathlib import Path
import re
import runpy
import struct
import sys

EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
NET = Path('Network Logs & PCAPs/20261206T1848Z')
PREFIX = 'pcap-20261206T1848Z-'
HUNT = Path('Azure Logs/defender-xdr/hunting')
HOST = {'10.10.1.10': 'dc01', '10.10.1.15': 'fs01', '10.10.1.20': 'web01', '10.10.1.25': 'ca01'}
SERVERS = {'drs': 'dc01', 'ca': 'ca01'}
METHODS = {('drsuapi', 'DRSGetNCChanges'): 'drs', ('ICertRequestD2', 'Request2'): 'ca',
           ('epmapper', 'ept_map'): 'map'}
SKEW = 5_000  # microseconds, across the two capture clocks
TCP_TOL = 1_000_000  # microseconds between a TCP open and its Defender event


def require(condition, label):
    if not condition:
        raise ValueError(label)


def us(dt):
    return (dt - EPOCH) // timedelta(microseconds=1)


def stamp(t):
    return (EPOCH + timedelta(microseconds=t)).isoformat(timespec='microseconds').replace('+00:00', 'Z')


def sha(path):
    with path.open('rb') as raw:
        return hashlib.file_digest(raw, 'sha256').hexdigest()


def old_adapter(repo):
    # Reuse the published, read-only Review 01 classifier and the Chapter 03 anchor keys.
    sys.dont_write_bytecode = True
    folder = repo / 'validation/review'
    sys.path.insert(0, str(folder))
    try:
        prior = runpy.run_path(str(folder / 'directory.py'))
        import common
        require(Path(common.__file__).resolve().parent == folder.resolve(), 'unexpected common module')
    finally:
        sys.path.pop(0)
    return prior, common


def windows(path, elastic, prior, contacts):
    """As in Review 01, adding 4624 client port and 1-based line references."""
    evidence = defaultdict(list)
    denied, issued, refs = [], defaultdict(list), defaultdict(list)
    norm = prior['norm']
    tag = re.compile(rb'"code":"(4886|4887|4624|4662)"' if elastic else
                     rb'"EventID":(4886|4887|4624|4662)[,}]')
    with gzip.open(path) as raw:
        for line, text in enumerate(raw, 1):
            if not tag.search(text):
                continue
            row = json.loads(text)
            code, data, _ = prior['base'].unpack(row, elastic)
            obj = row.get('_source', row)
            when = datetime.fromisoformat(obj['@timestamp' if elastic else 'TimeGenerated'])
            if not prior['start'] <= when < prior['end']:
                continue
            if code in ('4886', '4624'):
                host = norm(obj['winlog'].get('computer_name') if elastic else obj.get('Computer'))
                record = norm(obj['winlog'].get('record_id') if elastic else obj.get('EventRecordId'))
                item = prior['context'].context_row(code, obj, data, host, when, elastic)
                if item:
                    kind, key, values = item
                    evidence[kind, key].append((*values, record))
                    port = (obj.get('source') or {}).get('port') if elastic else data.get('IpPort')
                    refs[host, record].append((line, norm(port)))
            elif code in ('4662', '4887'):
                event = prior['audit']['project'](row, elastic)
                if not event:
                    continue
                if event['rule'] == 3:
                    denied.append(event)
                elif event['rule'] == 1:
                    issued[event['key']].append(event)
                else:
                    continue
                refs[event['key'][0], event['record']].append((line, ''))

    # The original candidate supplies only eligibility, not the identity of the TCP flow.
    original, stats = prior['candidates'](denied, issued, evidence, contacts)
    proc = {e['LinkId']: int(e['RecordId'].split(':')[-1]) for e in original if e['Stage'] == 'process'}
    elig = {e['RecordId']: proc[e['LinkId']] for e in original if e['Stage'] in ('denied', 'issued')}
    anchors = []

    def add(stream, target, matches, rows):
        if len(matches) != 1 or not matches[0][-1] or not all(r['record'] for r in rows):
            return
        before = matches[0]
        rows = sorted(rows, key=lambda x: (x['when'], x['record']))
        last = rows[0]
        if before[0] > last['when'] or any(len(refs[target, r]) != 1 for r in
                                          [before[-1]] + [x['record'] for x in rows]):
            return
        previous, port = refs[target, before[-1]][0]
        source = None
        if stream == 'drs':
            if not port.isdecimal() or not 1 <= int(port) <= 65535 or before[1] not in HOST:
                return
            source = (before[1], int(port))
        rid = target + ':Security:' + last['record']
        anchors.append(dict(stream=stream, target=target, source=source, prev=us(before[0]),
                            prev_record=before[-1], outcome=us(last['when']), record=rid,
                            result_records=[r['record'] for r in rows],
                            times=[us(r['when']) for r in rows], process=elig.get(rid),
                            lines=[previous] + [refs[target, r['record']][0][0] for r in rows]))

    for e in denied:
        key = e['key']
        if all(key) and e['session'] not in prior['context'].ZERO:
            add('drs', key[0], evidence['session', (key[0], key[-1], e['session'])], [e])
    serials = Counter(key[:3] for key in issued)
    for key, group in issued.items():
        if all(key) and serials[key[:3]] == 1:
            add('ca', key[0], evidence['receipt', key[:3]], group)
    return sorted(anchors, key=lambda x: x['record']), stats


def audit_sources(root, repo):
    prior, common = old_adapter(repo)
    contacts, starts = prior['defender'](root)
    paths = prior['base'].sources(root)
    (azure, stats), (elastic, other) = [windows(path, bool(i), prior, contacts)
                                       for i, path in enumerate(paths)]
    require(stats == other, 'original candidate counts differ')
    for a, b in zip(azure, elastic, strict=True):
        # The two exports describe the same records at different precision.
        a['azure_lines'], a['elastic_lines'] = a.pop('lines'), b.pop('lines')
        for field in ('prev', 'outcome'):
            require(a[field] // 1000 == b.pop(field) // 1000, 'Windows time mismatch')
        require([t // 1000 for t in a['times']] == [t // 1000 for t in b.pop('times')],
                'Windows outcome times differ')
        require(all(a[k] == v for k, v in b.items()), 'Windows anchor mismatch')
    selected = {c[1]: (target, c) for target, rows in contacts.items() for c in rows}
    tcp = []
    with gzip.open(root / HUNT / 'DeviceNetworkEvents.jsonl.gz') as f:
        for i, line in enumerate(f, 1):
            if i not in selected:
                continue
            target, (when, _, key, local, device, start, proc) = selected[i]
            event = json.loads(line)
            if event.get('Protocol', '').lower() != 'tcp':
                continue
            flow = (event.get('LocalIP'), event.get('LocalPort'), event.get('RemoteIP'),
                    event.get('RemotePort'), 'tcp')
            if local != flow[0] or not valid_flow(flow):
                continue
            if (HOST.get(flow[0]) != device.split('.')[0] or
                    HOST.get(flow[2]) != target.split('.')[0]):
                continue
            tcp.append(dict(flow=flow, target=target, device=device, proc=proc, created=us(start),
                            at=us(when), event=i))
    # These digests were verified above by the published source readers.
    hunting = json.loads((root / HUNT / 'manifest.json').read_bytes())['tables']
    digests = {str(HUNT / (key + '.jsonl.gz')): hunting[key]['sha256']
               for key in ('DeviceNetworkInfo', 'DeviceNetworkEvents', 'DeviceProcessEvents')}
    az = dict(reversed(s.split(None, 1)) for s in (root / 'Azure Logs/SHA256SUMS').read_text().splitlines() if s.strip())
    digests[str(paths[0].relative_to(root))] = next(v for k, v in az.items() if k.lstrip('*. /') == str(paths[0].relative_to(root / 'Azure Logs')))
    digests[str(paths[1].relative_to(root))] = json.loads((paths[1].parents[1] / 'manifest.json').read_bytes())['streams']['logs-system.security-mizan']['sha256']
    stats.update(windows_exports_agree=True, upload_process_starts=starts)
    return azure, tcp, digests, stats, common


def valid_flow(flow):
    a, p, b, q, proto = flow
    return (proto == 'tcp' and a in HOST and b in HOST and a != b and
            all(type(x) is int and 1 <= x <= 65535 for x in (p, q)))


def zeek(root):
    """Join sensor-local UIDs before comparing clocks or transport endpoints."""
    calls, digests = [], {}

    def read(sensor, name):
        rel = NET / 'zeek' / (PREFIX + sensor) / name
        h = hashlib.sha256()
        with (root / rel).open('rb') as f:
            for i, line in enumerate(f, 1):
                h.update(line)
                yield i, json.loads(line, parse_float=Decimal)
        digests[str(rel)] = h.hexdigest()

    def tuple_of(row):
        return tuple(row.get('id.' + k) for k in ('orig_h', 'orig_p', 'resp_h', 'resp_p')) + ('tcp',)

    for sensor in sorted(HOST.values()):
        local = defaultdict(list)
        for i, row in read(sensor, 'conn.log'):
            if row.get('uid'):
                local[row['uid']].append((i, row))
        for line, row in read(sensor, 'dce_rpc.log'):
            op = METHODS.get((row.get('endpoint'), row.get('operation')))
            flow = tuple_of(row)
            if not op or not valid_flow(flow):
                continue
            src, dst = HOST[flow[0]], HOST[flow[2]]
            if op == 'map' and (src, dst, flow[3]) != ('web01', 'dc01', 135):
                continue
            if sensor not in (src, dst) or dst != SERVERS.get(op, 'dc01'):
                continue
            uid = row.get('uid')
            if not uid or len(local.get(uid, [])) != 1:
                continue
            conn_line, c = local[uid][0]
            if (tuple_of(c) != flow or c.get('proto') != 'tcp' or c.get('missed_bytes') != 0
                    or 'dce_rpc' not in c.get('service', '').split(',')):
                continue
            start = round(c['ts'] * 1_000_000)
            at = round(row['ts'] * 1_000_000)
            duration = round(c.get('duration', -1) * 1_000_000)
            rtt = round(row.get('rtt', -1) * 1_000_000)
            if rtt <= 0 or not start <= at <= at + rtt <= start + duration + 1:
                continue
            calls.append(dict(sensor=sensor, flow=flow, op=op, line=line, conn=conn_line, uid=uid,
                              open=start, at=at, end=at+rtt))
    return calls, digests


def exclusive(left, right, matches):
    """Keep only edges of degree one at both ends. Never pick the nearest observation."""
    edges = [(i, j) for i, a in enumerate(left) for j, b in enumerate(right) if matches(a, b)]
    first, second = Counter(i for i, _ in edges), Counter(j for _, j in edges)
    return {i: j for i, j in edges if first[i] == second[j] == 1}


def same_call(a, b):
    return (a['op'] == b['op'] and a['flow'] == b['flow'] and a['sensor'] != b['sensor']
            and abs(a['open'] - b['open']) <= 50_000
            and all(abs(a[x] - b[x]) <= SKEW for x in ('at', 'end')))


def paired(calls):
    clients = [x for x in calls if x['sensor'] == HOST[x['flow'][0]]]
    servers = [x for x in calls if x['sensor'] == HOST[x['flow'][2]]]
    return [(clients[i], servers[j]) for i, j in exclusive(clients, servers, same_call).items()]


def matches_outcome(pair, audit):
    """Use only the destination clock for audit bracketing. Both Windows exports use ms."""
    _, b = pair
    if b['op'] != audit['stream'] or b['sensor'] != audit['target'].split('.')[0]:
        return False
    start, end = b['at'] // 1000, b['end'] // 1000
    before, last = audit['prev'] // 1000, audit['outcome'] // 1000
    if not start <= last <= end:
        return False
    if b['op'] == 'drs':
        return b['flow'][:2] == audit['source'] and b['open'] // 1000 <= before <= start
    return b['op'] == 'ca' and start <= before <= last


def matches_contact(pair, tcp):
    a, b = pair
    return (a['flow'] == tcp['flow'] and tcp['device'].split('.')[0] == a['sensor']
            and tcp['target'].split('.')[0] == b['sensor']
            and tcp['created'] <= tcp['at'] <= a['at']
            and all(abs(tcp['at'] - x['open']) <= TCP_TOL for x in pair))


def normalize(pairs, anchors, tcp, common):
    rpc = [p for p in pairs if p[1]['op'] in SERVERS]
    hits = exclusive(rpc, anchors, matches_outcome)
    contacts = exclusive([rpc[i] for i in hits], tcp, matches_contact)
    linked = {list(hits)[k]: tcp[v] for k, v in contacts.items()}
    stages, findings = [], []
    for i, (a, b) in enumerate(rpc):
        op = b['op']
        pair_ref = f"{a['sensor']}:rpc:{a['line']}+{b['sensor']}:rpc:{b['line']}"
        key = json.dumps([op, b['flow'], a['uid'], b['uid'], pair_ref, b['at']], separators=(',', ':'))
        device = a['sensor']

        def emit(stage, t, record):
            stages.append(common.fact(op, key, device, stage, EPOCH + timedelta(microseconds=t), record))

        emit('rpc', b['at'], pair_ref)
        if i not in hits:
            continue
        audit = anchors[hits[i]]
        emit('failure' if op == 'drs' else 'issued', audit['outcome'], audit['record'])
        flow = linked.get(i)
        if not (flow and flow['proc'] == audit['process'] and flow['target'] == audit['target']
                and flow['at'] <= audit['prev']):
            flow = None
        else:
            emit('process', flow['created'], f"DeviceProcessEvents:{flow['proc']}+DeviceNetworkEvents:{flow['event']}")
        findings.append((a, b, audit, flow))
    return sorted(stages, key=lambda e: (e['Stream'], e['LinkId'], e['EventMs'], e['RecordId'])), findings


def packet_headers(root, sensor, observations):
    """Read only fixed headers. The capture format and dissector here are lab-specific."""
    fn = PREFIX + sensor + '.cap'
    manifest = {s.split()[1].removeprefix('./'): s.split()[0]
                for s in (root / NET / 'SHA256SUMS').read_text().splitlines() if s.strip()}
    tuples = {x['flow'] for x in observations}
    seconds = {x[k] // 1_000_000 + d for x in observations for k in ('at', 'end') for d in (-1, 0, 1)}
    h = hashlib.sha256()
    out = []
    with (root / NET / fn).open('rb', buffering=4 << 20) as f:
        header = f.read(24)
        require(len(header) == 24 and header[:4] == bytes.fromhex('d4c3b2a1')
                and struct.unpack_from('<I', header, 20)[0] == 1, 'Expected Ethernet PCAP LE, µs')
        h.update(header)
        frame = 0
        while raw := f.read(16):
            frame += 1
            require(len(raw) == 16, 'Truncated packet header')
            ts, micro, n, length = struct.unpack('<4I', raw)
            require(n <= 65535 and n <= length and micro < 1_000_000, 'Unexpected packet header')
            buf = f.read(n)
            require(len(buf) == n, 'Truncated packet')
            h.update(raw)
            h.update(buf)
            if (ts not in seconds or n < 54 or buf[12:14] != b'\x08\x00' or buf[14] >> 4 != 4
                    or buf[23] != 6 or struct.unpack_from('!H', buf, 20)[0] & 0x3fff):
                continue
            start = 14 + (buf[14] & 15) * 4
            if start < 34 or start + 20 > n:
                continue
            a, b = '.'.join(map(str, buf[26:30])), '.'.join(map(str, buf[30:34]))
            p, q, seq = struct.unpack_from('!HHI', buf, start)
            flow = (a, p, b, q, 'tcp')
            reverse = flow not in tuples
            if reverse:
                flow = (b, q, a, p, 'tcp')
            if flow not in tuples:
                continue
            off = start + (buf[start+12] >> 4) * 4
            total = struct.unpack_from('!H', buf, 16)[0]
            # Some pre-segmentation captures leave the IPv4 total length unset.
            stop = min(14 + total, n) if total else n
            if off < start + 20 or off >= stop:
                continue
            item = dict(frame=frame, flow=flow, at=ts*1_000_000+micro, reverse=reverse, seq=seq,
                        size=stop-off, offload=not total)
            if (stop-off >= 24 and buf[off:off+2] == b'\x05\x00' and buf[off+2] == (2 if reverse else 0)
                    and buf[off+3] & 3 == 3 and buf[off+4] == 16):
                frag, _, call = struct.unpack_from('<HHI', buf, off+8)
                context, op = struct.unpack_from('<HH', buf, off+20)
                if frag >= 24:
                    item.update(frag=frag, call=call, context=context, op=None if reverse else op)
            out.append(item)
    require(h.hexdigest() == manifest[fn], 'Unexpected PCAP digest ' + fn)
    return out, {str(NET / fn): h.hexdigest()}


def web_pairs(pairs, tcp, findings):
    """Select all WEB01 calls in scope plus an adjacent mapper control on the same actor."""
    actors = {c['proc'] for *_, c in findings if c}
    return [(a, b) for a, b in pairs if a['sensor'] == 'web01' and
            (a['op'] in SERVERS or any(c['proc'] in actors and matches_contact((a, b), c) for c in tcp))]



def packet_evidence(obs, rows):
    """Match one DCE request/reply by packet direction, extent, call and context."""
    def bound(reverse):
        data = [r for r in rows if r['flow'] == obs['flow'] and r['reverse'] == reverse]
        matches = []
        expected = obs['end' if reverse else 'at']
        for i, first in enumerate(data):
            if 'call' not in first or abs(first['at'] - expected) > 10_000:
                continue
            if not reverse and first['op'] != {'drs': 3, 'ca': 6, 'map': 3}[obs['op']]:
                continue
            size = first['size']
            tail = first
            for other in data[i+1:]:
                if size >= first['frag'] or (first['seq'] + size) % 2**32 != other['seq']:
                    break
                size += other['size']
                tail = other
            if size == first['frag'] and abs(tail['at'] - expected) <= 2:
                matches.append((first, tail))
        require(len(matches) == 1, 'Expected one contiguous RPC fragment for ' +
                f"{obs['sensor']}:{obs['line']} {'response' if reverse else 'request'}")
        return matches[0]
    q, qt = bound(False)
    r, rt = bound(True)
    require(qt['at'] <= r['at'] and (q['call'], q['context']) == (r['call'], r['context']),
            'RPC reply mismatch')
    return dict(call=q['call'], context=q['context'], opnum=q['op'],
                request_frames=[q['frame'], qt['frame']], reply_frames=[r['frame'], rt['frame']],
                request_complete=stamp(qt['at']), reply_complete=stamp(rt['at']),
                request_length=q['frag'], reply_length=r['frag'])


def controls(common):
    """Exercise cardinality, clocks, protocol and attribution before evaluating a rule."""
    t = 1_000_000_000
    flow = ('10.10.1.20', 12345, '10.10.1.10', 54321, 'tcp')
    a = dict(sensor='web01', flow=flow, op='drs', line=100, uid='a', open=t-40_000, at=t, end=t+900)
    b = dict(a, sensor='dc01', line=200, uid='b', at=t+3000, end=t+3900)
    audit = dict(stream='drs', target='dc01', source=flow[:2], prev=t-1000, outcome=t+3500,
                 process=1, record='dc01:Security:7')
    conn = dict(flow=flow, proc=1, created=t-50000, at=t-40000, target='dc01', device='web01', event=5)
    valid = [a, b]
    checks = []

    def case(name, events=valid, anchors=None, network=None, expected=('rpc',)):
        out, _ = normalize(paired(events), [audit] if anchors is None else anchors,
                           [conn] if network is None else network, common)
        require(Counter(x['Stage'] for x in out) == Counter(expected), 'Failed control ' + name)
        checks.append(name)

    complete = ('process', 'rpc', 'failure')
    partial = ('rpc', 'failure')
    case('two independent sensors', expected=complete)
    case('inclusive clock limit', [a, dict(b, at=t+SKEW, end=t+SKEW+900)],
         [dict(audit, outcome=t+SKEW+10)], expected=complete)
    case('one side missing', [a], expected=())
    case('same sensor twice', [a, a], expected=())
    case('duplicate server row', [a, b, b], expected=())
    case('two clients', [a, dict(a, uid='another'), b], expected=())
    case('method mismatch', [a, dict(b, op='map')], expected=())
    case('late request', [a, dict(b, at=t+SKEW+1, end=t+SKEW+900)], expected=())
    case('late reply', [a, dict(b, end=t+SKEW+901)], expected=())
    case('reused tuple', [a, dict(b, open=a['open']-50_001)], expected=())
    case('wrong source port', anchors=[dict(audit, source=(flow[0], flow[1]+1))])
    case('wrong source IP', anchors=[dict(audit, source=('10.10.1.15', flow[1]))])
    case('other audited host', anchors=[dict(audit, target='ca01')])
    case('wrong result type', anchors=[dict(audit, stream='ca')])
    case('logon before TCP', anchors=[dict(audit, prev=b['open']-1000)])
    case('logon after RPC', anchors=[dict(audit, prev=t+4000)])
    case('audit outside RPC', anchors=[dict(audit, outcome=t+4000)])
    case('two audit candidates', anchors=[audit, dict(audit, record='dc01:Security:8')])
    case('missing connection', network=[], expected=partial)
    case('two possible contacts', network=[conn, conn], expected=partial)
    case('different process', network=[dict(conn, proc=2)], expected=partial)
    case('other destination port', network=[dict(conn, flow=(*flow[:3], 135, 'tcp'))], expected=partial)
    case('contact before creation', network=[dict(conn, created=t)], expected=partial)
    case('wrong destination name', network=[dict(conn, target='ca01')], expected=partial)
    case('wrong client name', network=[dict(conn, device='fs01')], expected=partial)
    case('wrong protocol', network=[dict(conn, flow=(*flow[:4], 'udp'))], expected=partial)
    case('unmatched process', anchors=[dict(audit, process=None)], expected=partial)
    ca = (*flow[:2], '10.10.1.25', 42345, 'tcp')
    c, d = dict(a, op='ca', flow=ca), dict(b, op='ca', flow=ca, sensor='ca01', end=t+20_000)
    c['end'] = t+18_000
    anchor = dict(audit, stream='ca', target='ca01', prev=t+4000, outcome=t+19000,
                  record='ca01:Security:20', source=None)
    tcp = dict(conn, target='ca01', flow=ca)
    case('one CA receipt', [c, d], [anchor], [tcp], ('process', 'rpc', 'issued'))
    case('receipt predates call', [c, d], [dict(anchor, prev=t+2000)], [tcp])
    case('issuance precedes receipt', [c, d], [dict(anchor, outcome=t+3000)], [tcp])
    case('one audit two calls', [c, d, dict(c, uid='c', at=t+6000, end=t+27000),
         dict(d, uid='d', at=t+9000, end=t+29000)], [dict(anchor, prev=t+10000)],
         [tcp], ('rpc', 'rpc'))
    return checks




def report(calls, hashes, anchors, tcp, stats, common, packets):
    pairs = paired(calls)
    stages, findings = normalize(pairs, anchors, tcp, common)
    summaries, groups, checks = {}, [], controls(common)
    for op in SERVERS:
        selected = [(a, b) for a, b in pairs if a['op'] == op]
        f = [x for x in stages if x['Stream'] == op]
        intervals = defaultdict(list)
        for x in f:
            intervals[x['LinkId']].append(x['EventMs'])
        summaries[op] = dict(
            sensor_rows=sum(r['op'] == op for r in calls),
            paired_calls=len(selected),
            distinct_flows=len({(a['uid'], b['uid']) for a, b in selected}),
            by_client=Counter(a['sensor'] for a, b in selected),
            max_sensor_delta_us={k: max(abs(a[k] - b[k]) for a, b in selected)
                                 for k in ('open', 'at', 'end')},
            stages=Counter(x['Stage'] for x in f), groups_by_size=Counter(map(len, intervals.values())),
            complete_spans_ms=[max(times)-min(times) for times in intervals.values() if len(times) == 3])
        require(len(f) == len({(x['LinkId'], x['Stage']) for x in f}), 'duplicate normalized fact')
    require([summaries[op]['paired_calls'] for op in ('drs','ca')] == [107, 8], 'unexpected pair counts')
    require([summaries[op]['complete_spans_ms'] for op in ('drs','ca')] == [[109], [1455]],
            'unexpected process and audit links')
    require(len(findings) == len(anchors) == 7, 'unexpected audit joins')
    for a, b, audit, flow in findings:
        groups.append(dict(stream=b['op'], client=a['sensor'], server=b['sensor'],
                           zeek_client_rpc=a['line'], zeek_server_rpc=b['line'],
                           previous_record=audit['prev_record'], previous_utc=stamp(audit['prev']),
                           result_records=audit['result_records'], results_utc=list(map(stamp, audit['times'])),
                           azure_lines=audit['azure_lines'], elastic_lines=audit['elastic_lines'],
                           process_line=flow['proc'] if flow else None,
                           process_utc=stamp(flow['created']) if flow else None,
                           network_line=flow['event'] if flow else None))
    traces = []
    for a, b in web_pairs(pairs, tcp, findings):
        entry = dict(stream=b['op'], client_port=a['flow'][1], server_port=a['flow'][3])
        for x in (a, b):
            p = packet_evidence(x, packets[x['sensor']])
            entry[x['sensor']] = dict(conn_line=x['conn'], dce_rpc_line=x['line'], **p)
        client, server = entry[a['sensor']], entry[b['sensor']]
        require(all(client[k] == server[k] for k in ('call','context','opnum','request_length','reply_length')),
                'different RPC headers across captures')
        frame_links = [t for t in tcp if matches_contact((a, b), t)]
        if len(frame_links) == 1:
            entry.update(network_line=frame_links[0]['event'], network_utc=stamp(frame_links[0]['at']))
        traces.append(entry)
    require(Counter(x['stream'] for x in traces) == Counter(map=1, drs=3, ca=2), 'packet checks missing')
    return dict(sha256=hashes, prior=stats, controls=checks, facts=len(stages), summary=summaries,
                audit_links=groups, web01_packet_checks=traces), stages


def replay(dataset, repo):
    anchors, tcp, digests, stats, common = audit_sources(dataset, repo)
    calls, zeek_digests = zeek(dataset)
    digests.update(zeek_digests)
    pairs = paired(calls)
    _, findings = normalize(pairs, anchors, tcp, common)
    traced = web_pairs(pairs, tcp, findings)
    packets = {}
    for sensor in ('ca01','web01','dc01'):
        observations = [x for pair in traced for x in pair if x['sensor'] == sensor]
        packets[sensor], hashes = packet_headers(dataset, sensor, observations)
        digests.update(hashes)
    return report(calls, digests, anchors, tcp, stats, common, packets)


def facts(dataset, repo):
    return replay(Path(dataset), Path(repo))[1]


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--repo', required=True, type=Path)
    cli.add_argument('--dataset', required=True, type=Path)
    cli.add_argument('--facts', type=Path, help='optional local replay file')
    args = cli.parse_args()
    output, rows = replay(args.dataset, args.repo)
    if args.facts:
        args.facts.write_text(json.dumps(rows, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    print(json.dumps(output, indent=2, sort_keys=True))

