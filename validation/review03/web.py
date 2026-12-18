"""Recheck the portal evidence for Review 03. Python 3.11+, local data only."""
import argparse
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
import gzip
import hashlib
import importlib
import json
from pathlib import Path
import re
import socket
import struct
import sys

EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
NET = 'Network Logs & PCAPs/20261206T1848Z'
NAME = 'pcap-20261206T1848Z-web01'
LAW = 'Azure Logs/law-mizan-soc'
CAP = f'{NET}/{NAME}.cap'
HTTP = f'{NET}/zeek/{NAME}/http.log'
CONN = f'{NET}/zeek/{NAME}/conn.log'
IIS = f'{LAW}/MizanIIS_CL.jsonl.gz'
W3C = f'{LAW}/W3CIISLog.jsonl.gz'
DATA = {
    CAP: 'acb42fee2dd7808574978c59191f84f8cec06015ee9ffcf436e062139d0cac58',
    HTTP: 'c72ee4947ce707fd786b5796df85348f3786d299fb3db4bd3326a942c146b228',
    CONN: '063491f7c0dd5b31eb550b40ddef1d42633d5c153346518b83482099550ea611',
    W3C: 'b8b2ab15425f682a0c380d32e9541218c82648be578c8fd76fa336fe1f2e4601',
    IIS: 'f75aa78a2d295fb9e3be7d8d7430eaf6f18111dc861e731623d29803dbc7d165',
}
CODE = {
    'validation/review/common.py': 'bef432c33f82e3be967880d7c1a3dbb1ec1e2192543baad41425cf1b17f92423',
    'validation/review/portal.py': '4bd88d3414bf4d9978d2ffc9dd6678392ac536fe9d134728ae916e3bb95f0192',
    '04-endpoint-detection/replay.py': '1eb2770c4637858046686b7f65e0d1006b2545466e05343aad308ec7e939cb6c',
    '01-web-application-detection/detections/AOF-WEB-003/tuned/context.py':
        '78c88a3d90b715d620143bc6408042e5db71579c949686aefd38ad2ff309ae8b',
}
SERVER = '10.10.1.20'
TRACE = re.compile(rb'(?im)^x-appgw-trace-id:[ \t]*([a-f0-9]{32})[ \t]*\r?$')


def check(ok, label):
    if not ok:
        raise ValueError(label)


def verify(root, pins):
    for name, digest in pins.items():
        with (root / name).open('rb') as f:
            check(hashlib.file_digest(f, 'sha256').hexdigest() == digest, 'Unexpected ' + name)


def iso(us):
    return (EPOCH + timedelta(microseconds=us)).isoformat().replace('+00:00', 'Z')


def stamp(r):
    return (datetime.fromisoformat(r['TimeGenerated']) - EPOCH) // timedelta(microseconds=1)


def handler(path):
    return bool(re.fullmatch(r'/uploads/.+\.as[ph]x', path, re.I | re.ASCII))


def packet(data, us):
    """One unfragmented Ethernet/IPv4/TCP frame. No body decoding or export."""
    if len(data) < 54 or data[12:14] != b'\x08\x00' or data[23] != 6:
        return
    if int.from_bytes(data[20:22], 'big') & 0x3fff:
        return
    tcp = 14 + (data[14] & 15) * 4
    if len(data) < tcp + 20 or data[tcp + 2:tcp + 4] != b'\x00P':
        return
    start = tcp + (data[tcp + 12] >> 4) * 4
    if not data.startswith(b'POST ', start) or socket.inet_ntoa(data[30:34]) != SERVER:
        return
    end = data.find(b'\r\n\r\n', start)
    if end == -1:
        return
    fields = data[start:data.find(b'\r\n', start)].split(b' ')
    if len(fields) != 3:
        return
    path, _, query = fields[1].partition(b'?')
    stem = path.decode('ascii', 'replace')
    if not handler(stem):
        return
    traces = TRACE.findall(data, start, end)
    check(len(traces) <= 1, 'Multiple trace headers')
    peer = socket.inet_ntoa(data[26:30])
    port = int.from_bytes(data[tcp:tcp + 2], 'big')
    return (us, peer, port, SERVER, 80, stem), traces[0].decode().lower() if traces else '', query


def frames(path):
    out = {}
    lo, hi, count = 2**63, 0, 0
    with path.open('rb') as f:
        header = f.read(24)
        check(header[:4] == b'\xd4\xc3\xb2\xa1' and int.from_bytes(header[20:], 'little') == 1, 'PCAP type')
        while record := f.read(16):
            sec, usec, n, _ = struct.unpack('<4I', record)
            t = sec * 1_000_000 + usec
            lo, hi, count = min(lo, t), max(hi, t), count + 1
            hit = packet(f.read(n), t)
            if hit:
                key, trace, query = hit
                check(key not in out, 'Frame collision')
                out[key] = count, trace, query
    return out, lo, hi, count


def records(path):
    with (gzip.open(path) if path.suffix == '.gz' else path.open('rb')) as f:
        yield from enumerate(map(json.loads, f), 1)


def wire(r):
    return (round(r['ts'] * 1_000_000), r['id.orig_h'], r['id.orig_p'],
            r['id.resp_h'], r['id.resp_p'], r['uri'].partition('?')[0])


def iiskey(r):
    """Within the two pinned site filters, require exact fields including time."""
    def get(a, b):
        return str(r.get(a, r.get(b)))
    query = get('UriQuery', 'csUriQuery')
    return (stamp(r), get('ServerIp', 'sIP'), get('ServerPort', 'sPort'), get('ClientIp', 'cIP'),
            get('UriStem', 'csUriStem'), '' if query == '-' else query, get('BytesRecv', 'csBytes'),
            get('BytesSent', 'scBytes'), get('TimeTakenMs', 'TimeTaken'))


def unique(entries):
    groups = defaultdict(list)
    for k, v in entries:
        groups[k].append(v)
    return {k: v[0] for k, v in groups.items() if k and len(v) == 1}


def controls():
    key = (12, 'peer', 80, SERVER, 80, '/uploads/a.ashx')
    checks = [
        handler('/uploads/a.ASHX'), handler('/uploads/b/c.aspx'), not handler('/uploads/a.soap'),
        not handler('/a.ashx'), not handler('/uploads/a.ashx.jpg'), not handler('/uploads/a.ashx?q'),
        unique([('', 1)]) == {}, unique([('t', 1), ('t', 1)]) == {},
        unique([('a', 1), ('b', 1)]) == {'a': 1, 'b': 1},
        not packet(b'abc', 0), wire(dict(ts=0.000012, uri='/uploads/a.ashx?q',
            **{'id.orig_h': 'peer', 'id.orig_p': 80, 'id.resp_h': SERVER, 'id.resp_p': 80})) == key,
    ]
    check(all(checks), 'Synthetic controls')
    return len(checks)


def run(root, repo):
    tests = controls()
    verify(repo, CODE)
    verify(root, DATA)
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(repo / 'validation/review'))
    portal = importlib.import_module('portal')
    prior = portal.synthetic()
    facts, totals = portal.load(root)  # Rechecks Chapter 04 and its five pinned dataset exports.
    check(len(facts) == 27 and totals['selected_distinct_posts'] == 7, 'COR-004 source drift')
    packets, lo, hi, total = frames(root / CAP)
    h = {n: r for n, r in records(root / HTTP) if r.get('method') == 'POST'
         and handler(r.get('uri', '').partition('?')[0]) and (r['id.resp_h'], r['id.resp_p']) == (SERVER, 80)}
    ok = {n: r for n, r in h.items() if r.get('status_code') == 200}
    check(len(h) == len(packets) == len({wire(r) for r in h.values()}) and
          all(wire(r) in packets for r in h.values()), 'Frame to Zeek mapping')
    check(len({(r['uid'], r['trans_depth']) for r in h.values()}) == len(h), 'Repeated UID and depth')
    conns = unique((r['uid'], (n, r)) for n, r in records(root / CONN))
    w, i = {}, {}
    for n, r in records(root / W3C):
        if n == 6147:
            check(r['csMethod'] == 'GET' and str(r['scStatus']) == '200' and stamp(r) < lo, 'WEB-001')
            backup = dict(w3c=n, utc=r['TimeGenerated'], sc_bytes=r['scBytes'], before_start_us=lo-stamp(r))
        if portal.request(r) and portal.windows['phase'](r['TimeGenerated']) == 'during':
            w[n] = r
    for n, r in records(root / IIS):
        if (r['Computer'].lower() == portal.HOST and r['SiteName'] == 'W3SVC2' and r['Method'] == 'POST'
                and str(r['Status']) == '200' and handler(r['UriStem'])
                and portal.windows['phase'](r['TimeGenerated']) == 'during'):
            i[n] = r
    check(len(i) == len(w) == totals['iis_posts'], 'IIS export counts')
    check(Counter(iiskey(r)[1:] for r in i.values()) == Counter(iiskey(r)[1:] for r in w.values()),
          'IIS field multiplicities without time')
    custom = unique((iiskey(r), n) for n, r in i.items())
    standard = unique((iiskey(r), n) for n, r in w.items())
    trace = unique((packets[wire(r)][1], n) for n, r in h.items())
    linked = {}
    tids = [r['TraceId'].lower() for r in i.values() if r['TraceId']]
    check(len(tids) == len(set(tids)), 'Repeated custom IIS trace')
    for n, r in i.items():
        if not r['TraceId']:
            continue
        z = trace[r['TraceId'].lower()]
        k = wire(ok[z])
        check((k[1], k[3], k[4], k[5]) ==
              (r['ClientIp'], r['ServerIp'], int(r['ServerPort']), r['UriStem']), 'Trace context')
        identity = iiskey(r)
        if identity in standard and identity in custom:
            linked[standard[identity]] = n, z
    late = [n for n, r in w.items() if stamp(r) > hi]
    check(late == [34307], 'Post-capture scope')
    # Exact peer, path and raw query multiplicities. Repeated keys cannot identify requests.
    direct = {n: (r['ClientIp'], r['UriStem'], r['UriQuery'].encode())
              for n, r in i.items() if not r['TraceId'] and lo <= stamp(r) <= hi}
    raw = {n: (wire(r)[1], wire(r)[5], packets[wire(r)][2])
           for n, r in h.items() if not packets[wire(r)][1]}
    check(Counter(raw.values()) == Counter(direct.values()), 'Non-traced aggregate mismatch')
    direct_unique = unique((v, n) for n, v in direct.items())
    no_status = []
    for z, r in h.items():
        if z in ok:
            continue
        check(r.get('status_code') is None, 'Unexpected HTTP status')
        c, conn = conns[r['uid']]
        frame, tid, _ = packets[wire(r)]
        item = dict(http=z, conn=c, frame=frame, state=conn['conn_state'], utc=iso(wire(r)[0]))
        if tid:
            check(tid not in tids, 'Incomplete status with successful trace')
        else:
            n = direct_unique[raw[z]]
            line = standard[iiskey(i[n])]
            check(custom[iiskey(i[n])] == n, 'Ambiguous direct row')
            item.update(custom=n, w3c=line, iis_utc=w[line]['TimeGenerated'])
        no_status.append(item)

    def evidence(line):
        n, z = linked[line]
        r = ok[z]
        k = wire(r)
        return dict(w3c=line, custom=n, iis_utc=w[line]['TimeGenerated'], iis_duration_ms=i[n]['TimeTakenMs'],
                    frame=packets[k][0], http=z, conn=conns[r['uid']][0], depth=r['trans_depth'], start_utc=iso(k[0]))

    groups = defaultdict(dict)
    for f in facts:
        groups[f['LinkId']][f['Stage']] = int(f['RecordId'].split(':')[1]), f['EventMs'] * 1000
    checks = []
    for group in groups.values():
        write, start = group['write']
        shell, end = group['shell']
        line, _ = group['post']
        z = linked[line][1]
        selected = wire(ok[z])
        check(start < selected[0] < end, 'Network order diverged')
        newer = sorted((wire(r)[0], j) for j, r in h.items()
                       if wire(r)[5] == selected[5] and selected[0] < wire(r)[0] < end)
        alternatives = []
        for t, j in newer:
            other = next(a for a, (_, b) in linked.items() if b == j)
            alternatives.append(dict(**evidence(other), before_shell_us=end-t))
        checks.append(dict(write=write, write_utc=iso(start), shell=shell, shell_utc=iso(end),
                           selected=evidence(line), before_shell_us=end-selected[0], later_starts=alternatives))
    check(sum(len(c['later_starts']) for c in checks) == 1, 'Competing request count')
    return dict(sha256=DATA, controls=dict(bridge=tests, portal=prior['passed']),
                capture=dict(frames=total, start=iso(lo), end=iso(hi)), backup=backup,
                post_after_capture=dict(w3c=late[0], utc=w[late[0]]['TimeGenerated']),
                iis=dict(w3c_200=len(w), custom_200=len(i), traced_to_zeek_200=len(tids),
                         traced_with_unique_w3c=len(linked), untraced_in_window=len(direct),
                         unique_untraced_keys=len(direct_unique)),
                zeek=dict(posts=len(h), http_200=len(ok), uids_200=len({r['uid'] for r in ok.values()}),
                          paths_200=len({wire(r)[5] for r in ok.values()}), missing_status=no_status),
                cor004=dict(shells=len(checks), distinct_posts=len({c['selected']['w3c'] for c in checks}),
                            evidence=checks))


if __name__ == '__main__':
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument('--dataset', type=Path, required=True)
    args.add_argument('--repo', type=Path, required=True)
    opts = args.parse_args()
    print(json.dumps(run(opts.dataset.resolve(), opts.repo.resolve()), indent=2))
