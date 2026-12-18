"""AOF-COR-012. Replay K8S-001 audit intervals against two Zeek views, offline.

Python 3.11+. Only hashes and summaries leave this process. Optionally emit
the normalized stage facts locally. Requires the published Review 02 adapter.
"""
from collections import Counter
from dataclasses import dataclass, replace
from pathlib import Path
import argparse
import csv
import hashlib
import json
import sys

SCOPE = 'air-ds-2026-001-v1/k3s'
CLIENT, API = '10.10.1.30', '10.10.3.10'
CAPTURE = '20261206T1848Z'
SKEW_US = 20_000
CH05 = '58bfb209d7f0c42ce225d3d63c1cdcd9c0b1d41abb9b493adf6035dbb85be045'
CAPINFOS = '47b66bd8d3b41c4975ca097f2df1127b03c8850e8cbea74824b764c55bcb5c27'
PINS = {
    'lnx01': ('f95aaf4c580b9c77e7c7413afe3e0ac4608de3ea14d0a326cb83c433b93fced5',
              '381f90477e241ce53b622cb5ed2de2a62bc573ab10cd557ddad04ef689f8cdbd'),
    'lnx01b': ('0a7ecd4fdd8ee283353ff57905815dd2cf76f86f91722a215d4fba21f5946e67',
               'c9762282484180c0e485afee64d958bc65249ce9f5c44aa331c806cf3ef4245d'),
    'k8s01': ('409e4dc92c0dec2883d5d1afe009ec70f909db54fe1bbf5c97bad0df75c3563b',
              '9f8aad581b0422261509c60d036b32a352df371567d5285e5320941b41eaf51e'),
}


def check(condition, message):
    if not condition:
        raise ValueError(message)


def verify(path, expected):
    with path.open('rb') as raw:
        check(hashlib.file_digest(raw, 'sha256').hexdigest() == expected, path.name + ' hash')
    return path


def digest(*parts):
    return hashlib.sha256(json.dumps(parts, separators=(',', ':')).encode()).hexdigest()


def span(values):
    return [min(values), max(values)]


@dataclass(frozen=True)
class Flow:
    capture: str
    line: int
    ssl_line: int
    key: tuple
    begin: int
    end: int
    sizes: tuple
    missed: int
    nodes: tuple
    scope: str = SCOPE


@dataclass(frozen=True)
class Request:
    line: int
    audit_id: str
    begin: int
    end: int
    ingested: int
    nodes: tuple
    scope: str = SCOPE


def socket_key(row):
    return (row.get('id.orig_h'), row.get('id.orig_p'), row.get('id.resp_h'),
            row.get('id.resp_p'), row.get('proto', 'tcp'))


def target(key):
    src, port, dst, service, protocol = key
    return (src == CLIENT and type(port) is int and 0 < port <= 65535
            and (dst, service, protocol) == (API, 6443, 'tcp'))


def inventory(t, host, inv):
    src = host.device(inv, CLIENT, t)
    dst = host.device(inv, API, t)
    if src and dst and (src[0], dst[0]) == ('lnx01', 'k8s01') and src[1] != dst[1]:
        return src[1], dst[1]
    return ()


def load_flows(base, host, inv):
    with verify(base / 'capinfos.tsv', CAPINFOS).open() as meta:
        windows = {r['file']: (r['first_utc'], r['last_utc'])
                   for r in csv.DictReader(meta, delimiter='\t')}
    flows, captures = {}, {}
    for capture, (conn_pin, ssl_pin) in PINS.items():
        name = f'pcap-{CAPTURE}-{capture}'
        folder = base / 'zeek' / name
        first, last = windows[name + '.cap']
        lo, hi = host.us(first + 'Z'), host.us(last + 'Z')
        tls = {}
        with verify(folder / 'ssl.log', ssl_pin).open('rb') as inp:
            for i, raw in enumerate(inp, 1):
                row = json.loads(raw)
                if not target(socket_key(row)):
                    continue
                uid = row['uid']
                check(uid and uid not in tls, 'nonunique TLS UID within capture')
                check(row.get('established') is True and row.get('version') == 'TLSv13',
                      'TLS profile changed')
                tls[uid] = (i, socket_key(row), round(row['ts'] * 1_000_000))
        rows, seen = [], set()
        with verify(folder / 'conn.log', conn_pin).open('rb') as inp:
            for i, raw in enumerate(inp, 1):
                row = json.loads(raw)
                key = socket_key(row)
                if not target(key):
                    continue
                uid = row['uid']
                check(uid and uid not in seen and row.get('proto') == 'tcp', 'invalid connection')
                seen.add(uid)
                t = round(row['ts'] * 1_000_000)
                end = t + round(row['duration'] * 1_000_000)
                check(lo <= t <= end <= hi, 'outside capture')
                if not host.START <= t < host.END:
                    continue
                ssl_line = 0
                if uid in tls:
                    ssl_line, peer, ts = tls[uid]
                    check(key == peer and t <= ts <= end, 'TLS identity or clock mismatch')
                nodes = inventory(t, host, inv)
                check(nodes and nodes == inventory(end, host, inv), 'ambiguous endpoint assignment')
                rows.append(Flow(capture, i, ssl_line, key, t, end,
                                 (row['orig_bytes'], row['resp_bytes']), row['missed_bytes'], nodes))
        check(tls.keys() <= seen, 'orphan TLS row')
        flows[capture] = sorted(rows, key=lambda x: x.begin)
        captures[capture] = dict(first_utc=first, last_utc=last, tcp=len(rows),
                                 tls=sum(bool(r.ssl_line) for r in rows))
    return flows['lnx01'] + flows['lnx01b'], flows['k8s01'], captures


def pair_flows(clients, servers):
    """Require mutual uniqueness before checking byte counts and TLS."""
    matches = [(c, s) for c in clients for s in servers
               if c.capture in ('lnx01', 'lnx01b') and s.capture == 'k8s01'
               and c.scope and c.scope == s.scope and c.nodes and c.nodes == s.nodes
               and target(c.key) and c.key == s.key and abs(s.begin - c.begin) <= SKEW_US]
    freq = Counter(f for pair in matches for f in pair)
    return [(c, s) for c, s in matches if freq[c] == freq[s] == 1
            and c.sizes == s.sizes and c.missed == s.missed == 0]


def inside(req, flows, pad=0):
    return [f for f in flows if f.ssl_line and f.scope == req.scope and req.scope and req.audit_id
            and f.nodes and f.nodes == req.nodes and min(f.sizes) > 0 and f.missed == 0
            and f.begin - pad <= req.begin <= req.end <= f.end + pad]


def qualify(req, clients, servers, pairs):
    c, s = inside(req, clients), inside(req, servers)
    if len(c) == len(s) == 1 and (c[0], s[0]) in pairs:
        return c[0], s[0]
    return None


def facts_for(req, pair):
    check(req.scope and req.nodes and req.audit_id and req.begin <= req.end, 'request identity')
    link = digest(req.scope, 'audit', req.audit_id)
    main = dict(Scope=req.scope, Device=digest(req.scope, 'origin', req.nodes[0]),
                LinkId=link, Stream='kube')
    facts = [dict(main, Stage='read', EventMs=req.end // 1000, RecordId=digest(link, 'read'))]
    if pair:
        c, s = pair
        facts.append(dict(main, Stage='tls', EventMs=s.begin // 1000,
                          RecordId=digest(link, 'tls', c.capture, c.line, s.capture, s.line)))
    return sorted(facts, key=lambda r: r['EventMs'])


def audit_requests(dataset, repo, host, inv):
    # Reuse the exact published K8S-001 selection on the exact same audit stream.
    reference = json.loads(verify(repo / 'validation/ch05/results.json', CH05).read_bytes())
    lines = set(reference['rules']['K8S-001']['lines'])
    requests, read = [], []
    stages = Counter()
    for i, doc in host.rows(dataset, host.K8):
        r = doc['k8s']['audit']
        t = host.us(r['stageTimestamp'])
        if not host.START <= t < host.END or CLIENT not in r.get('sourceIPs', []):
            continue
        check(r['sourceIPs'] == [CLIENT], 'multiple source IPs')
        start = host.us(r['requestReceivedTimestamp'])
        nodes = inventory(t, host, inv)
        check(nodes and nodes == inventory(start, host, inv) and start <= t, 'unresolved audit')
        check(r['auditID'], 'missing audit ID')
        req = Request(i, r['auditID'], start, t, host.us(doc['event']['ingested']), nodes)
        requests.append(req)
        stages[r['stage']] += 1
        if i in lines:
            check(r['stage'] == 'ResponseComplete' and r['responseStatus']['code'] == 200
                  and r['objectRef']['resource'] == 'secrets' and r['verb'] in ('get', 'list')
                  and r['user']['username'].startswith('system:serviceaccount:'), 'K8S-001 drift')
            read.append(req)
    check(len(read) == len(lines) == 56 and len({r.audit_id for r in requests}) == len(requests) == 164,
          'missing or duplicated audit rows')
    return sorted(requests, key=lambda r: r.begin), sorted(read, key=lambda r: r.begin), dict(stages)


def defender(dataset, host, inv, clients):
    attempts = []
    for line, row in host.rows(dataset, host.DNE):
        t = host.us(row['Timestamp'])
        if (not host.START <= t < host.END or row.get('DeviceName') != 'lnx01'
                or row.get('ActionType') != 'ConnectionRequest' or row.get('Protocol') != 'Tcp'
                or row.get('RemoteIP') != API or row.get('RemotePort') != 6443):
            continue
        nodes = inventory(t, host, inv)
        check(nodes and nodes[0] == row['DeviceId'], 'Defender endpoint mismatch')
        complete = bool(row.get('LocalIP') and row.get('LocalPort'))
        nearby = [f.begin - t for f in clients if 0 <= f.begin - t < 1_000_000]
        attempts.append(dict(network_line=line, socket_complete=complete, starts_next_second=len(nearby),
                             earliest_delta_us=min(nearby, default=None)))
    check(len(attempts) == 4 and not any(a['socket_complete'] for a in attempts), 'Defender coverage')
    return attempts


def controls():
    """Boundary and ambiguity controls, using fictional identifiers."""
    c = Flow('lnx01', 1, 5, (CLIENT, 50221, API, 6443, 'tcp'), 0, 60_000,
             (350, 600), 0, ('alpha', 'beta'), 'example')
    s = replace(c, capture='k8s01', begin=5000, end=58_000, line=7)
    a = Request(1, 'sample', 10_000, 30_000, 20_000_000, c.nodes, c.scope)
    passed = []

    def case(name, want=False, req=a, clients=(c,), servers=(s,)):
        pairs = pair_flows(clients, servers)
        check(bool(qualify(req, clients, servers, pairs)) == want, name)
        passed.append(name)

    case('unique', True)
    case('inclusive interval', True, replace(a, begin=s.begin, end=s.end))
    case('ingestion irrelevant', True, replace(a, ingested=-1))
    case('missing client', clients=[])
    case('missing server', servers=[])
    case('same sensor twice', servers=[c])
    case('wrong direction', servers=[replace(s, key=(API, 6443, CLIENT, 50221, 'tcp'))])
    case('unknown port', servers=[replace(s, key=(CLIENT, 0, API, 6443, 'tcp'))])
    case('other source port', servers=[replace(s, key=(CLIENT, 50222, API, 6443, 'tcp'))])
    case('other protocol', servers=[replace(s, key=(CLIENT, 50221, API, 6443, 'udp'))])
    case('different scope', servers=[replace(s, scope='other')])
    case('unresolved device', req=replace(a, nodes=()))
    case('device mismatch', servers=[replace(s, nodes=('alpha', 'gamma'))])
    case('missing audit ID', req=replace(a, audit_id=''))
    case('stale same tuple', clients=[replace(c, begin=s.begin-SKEW_US-1)])
    case('boundary skew', True, clients=[replace(c, begin=s.begin-SKEW_US)])
    case('byte mismatch', clients=[replace(c, sizes=(350, 601))])
    case('missed bytes', clients=[replace(c, missed=1)])
    case('no TLS', servers=[replace(s, ssl_line=0)])
    case('overlap reused port', clients=[c, replace(c, line=2)])
    case('second eligible server', servers=[s, replace(s, line=8)])
    case('concurrent different port', clients=[c, replace(c, line=2, key=(CLIENT, 50223, API, 6443, 'tcp'))])
    case('before server start', req=replace(a, begin=s.begin-1))
    case('after server end', req=replace(a, end=s.end+1))
    case('outside client only', clients=[replace(c, end=a.end-1)])
    case('inverted interval', req=replace(a, begin=a.end+1))
    first, second = facts_for(a, (c, s)), facts_for(replace(a, audit_id='second'), (c, s))
    check(first[0]['LinkId'] != second[0]['LinkId'] and len({f['RecordId'] for f in first+second}) == 4,
          'separate requests on same connection')
    passed.append('separate requests on same connection')
    check([f['Stage'] for f in facts_for(a, None)] == ['read'], 'retain unpaired')
    passed.append('retain unpaired')
    return passed


def report(dataset, repo):
    sys.path.insert(0, str(repo / 'validation/review02'))
    import host

    inv = host.inventory(dataset)
    clients, servers, windows = load_flows(dataset / 'Network Logs & PCAPs' / CAPTURE, host, inv)
    pairs = pair_flows(clients, servers)
    tls = [(c, s) for c, s in pairs if c.ssl_line and s.ssl_line]
    requests, reads, stages = audit_requests(dataset, repo, host, inv)
    matches = {r: qualify(r, clients, servers, tls) for r in requests}
    left = host.us(windows['lnx01']['last_utc'] + 'Z')
    right = host.us(windows['lnx01b']['first_utc'] + 'Z')
    stop = host.us(windows['k8s01']['last_utc'] + 'Z')
    unpaired_client = set(clients) - {c for c, s in pairs}
    unpaired_server = set(servers) - {s for c, s in pairs}
    check(all(f.begin > stop for f in unpaired_client)
          and all(left < f.begin <= f.end < right for f in unpaired_server), 'unexpected flow gap')

    def describe(sample):
        results = Counter()
        reuse = Counter()
        for r in sample:
            if matches[r]:
                results['paired'] += 1
                reuse[matches[r]] += 1
            elif left < r.begin <= r.end < right and len(inside(r, servers)) == 1 and not inside(r, clients):
                results['server_only'] += 1
            elif stop < r.begin and len(inside(r, clients)) == 1 and not inside(r, servers):
                results['client_only'] += 1
            else:
                raise ValueError('unexplained audit coverage')
        ambiguity = {}
        for pad in (0, 1000, 5000, 10000):
            count = 0
            for r in sample:
                left_flows, right_flows = set(inside(r, clients, pad)), set(inside(r, servers, pad))
                count += sum(c in left_flows and s in right_flows for c, s in tls) > 1
            ambiguity[str(pad)] = count
        return dict(total=len(sample), paired=results['paired'], client_only=results['client_only'],
                    server_only=results['server_only'], unique_connections=len(reuse),
                    requests_per_pair_histogram={str(k): v for k, v in sorted(Counter(reuse.values()).items())},
                    ambiguous_by_padding_us=ambiguity)

    all_audit, read_audit = describe(requests), describe(reads)
    read_audit['paired_lines'] = sorted(r.line for r in reads if matches[r])
    read_audit['single_view_lines'] = sorted(r.line for r in reads if not matches[r])
    facts = [fact for r in reads for fact in facts_for(r, matches[r])]
    check(len(facts) == len({f['RecordId'] for f in facts}) == 103, 'fact inventory')
    check((len(clients), len(servers), len(pairs), len(tls)) == (136, 125, 113, 111), 'connection drift')
    check((all_audit['paired'], read_audit['paired'], read_audit['unique_connections']) == (130, 47, 42),
          'audit drift')
    paired = [(r, matches[r][1]) for r in reads if matches[r]]
    return dict(scope=SCOPE, captures=windows, client_capture_gap_us=right-left,
                connections=dict(client=len(clients), server=len(servers), paired_tcp=len(pairs),
                                 paired_tls=len(tls), client_only=len(unpaired_client),
                                 server_only=len(unpaired_server), server_minus_client_start_us=span(
                                     [s.begin-c.begin for c, s in pairs])),
                audit_stage_counts=stages, all_audit=all_audit, K8S_001=read_audit,
                COR_012=dict(stages=dict(tls=len(paired), read=len(reads)), matched_links=len(paired),
                             read_minus_tls_us=span([r.end-s.begin for r, s in paired]),
                             read_minus_tls_ms=span([r.end//1000-s.begin//1000 for r, s in paired]),
                             ingested_minus_read_us=span([r.ingested-r.end for r, s in paired])),
                defender_attempts=defender(dataset, host, inv, clients), synthetic_checks=controls()), facts


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', type=Path, required=True)
    parser.add_argument('--dataset', type=Path, required=True)
    parser.add_argument('--facts', type=Path, help='Local JSON array of normalized stage facts')
    args = parser.parse_args()
    summary, output = report(args.dataset, args.repo)
    if args.facts:
        args.facts.write_text(json.dumps(output, indent=2) + '\n')
    print(json.dumps(summary, indent=2))
