"""FOR-003 / COR-015. Read selected ZIP members and Defender data, offline.

Python 3.11+. No extraction. Scripts, shell text and memory are never output.
"""
from pathlib import Path
from collections import Counter
from datetime import datetime, timezone, timedelta
from zipfile import ZipFile
from hashlib import sha256, file_digest
import argparse
import json
import re
import sys

SCOPE = 'air-ds-2026-001-v1'
DEVICE = 'lnx01'
T = 'lnx01/velociraptor/'
META = T + 'collections/metadata/'
PS = 'Linux.Sys.Pslist.json'
TREE = 'Generic.System.Pstree.json'
TCP4 = 'Linux.Network.Netstat%2FTCP4.json'
TCP6 = 'Linux.Network.Netstat%2FTCP6.json'
UPLOADS = T + 'collections/runtime_tmp/results/Generic.Collectors.File%2FUploads.json'
PINS = {
    T+'host-manifest.json': 'd3669416b449becb6e4917161bf4981cdde00b9db487ebb9caa2d960ba2f6fc6',
    META+'collection_context.json': '41ed5d788a0f6f52ced31861819306183e91db00f6b354335fda4f1872b22501',
    UPLOADS: '98f1a262bf035eed01f12019d1000a568e2f7a0ce099ec76e4c6c17819560153',
    META+'results/'+PS: '1e8f63e3bcd1c03ed4c79b05608e158951b4e72ab42b5b81170a6bc35b6689ee',
    META+'results/'+TREE: 'bdaabfe96ce584f23cf6e41e59378aaa2cca16039929f0a892034a343008c789',
    META+'results/'+TCP4: '4c2d7451ff10d3c54f27ddbae44f6cf6b29e7ca7f041a27ce6e8ba987e59634f',
    META+'results/'+TCP6: '2ea63253cac4dc7216e2ed37207708c5fa2686aa7ec8b4e4c0b7b0ed6a67edb0',
    'lnx01/collection-manifest.json': '2d1fb3fa0b932ff8db9c796ecc2fbb8359559816d8a023b8a26906ad17666b8c',
}
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def check(test, name):
    if not test:
        raise ValueError(name)


def us(instant):
    dt = datetime.fromisoformat(instant)
    check(dt.utcoffset() == timedelta(0), 'need UTC')
    return (dt - EPOCH) // timedelta(microseconds=1)


def utc(t):
    return (EPOCH + timedelta(microseconds=t)).isoformat().replace('+00:00', 'Z')


def digest(*values):
    return sha256(json.dumps(values, separators=(',', ':')).encode()).hexdigest()


def read(z, member, expected=True):
    info, = [v for v in z.infolist() if v.filename == member]
    check(info.file_size < 1_000_000, 'metadata limit')
    raw = z.read(info)
    check(not expected or sha256(raw).hexdigest() == PINS[member], 'metadata digest')
    return raw


def unique(items):
    items = list(items)
    return items[0] if len(items) == 1 else None


def owner(row, ps, tree, observed):
    q = row.get('ProcessInfo') or {}
    pid = q.get('Pid')
    inode = q.get('Inode')
    if not (type(pid) is int and pid > 0 and inode and inode == row.get('inode')
            and q.get('Type') == 'socket' and q.get('Filename') == f'socket:[{inode}]'):
        return None
    p = unique(r for r in ps if r['Pid'] == str(pid))
    t = unique(r for r in tree if r['Pid'] == str(pid))
    if not p or not t or p['CreateTime'] != t['StartTime'] or us(p['CreateTime']) > observed:
        return None
    if not all(p.get(k) and p.get(k) == t.get(k) for k in ('Name', 'Username', 'Exe', 'CommandLine')):
        return None
    raw = q.get('CommandLine') or ''
    if not raw.endswith('\0'):
        return None
    argv = raw[:-1].split('\0')
    if ' '.join(argv) != p['CommandLine']:
        return None
    return p, argv


def describe(family, line, row, ps, tree, observed):
    p, argv = owner(row, ps, tree, observed) or (None, [])
    wildcard = row['LocalAddr'] == {'tcp4': '0.0.0.0', 'tcp6': '::'}[family]
    python = bool(p and re.fullmatch(r'/usr/bin/python3(?:\.\d+)?', p['Exe'])
                  and re.fullmatch(r'(?:/usr/bin/)?python3(?:\.\d+)?', argv[0])
                  and (row['ProcessInfo'].get('Command') or '').strip() == p['Name'])
    script = python and len(argv) > 1 and bool(re.fullmatch(r'/(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-]+\.py', argv[1]))
    temporary = script and argv[1].startswith('/tmp/')
    state = 'other'
    if row['State'] == 'Listening' and row.get('RemotePort') == 0 and 1 <= row['LocalPort'] <= 65535:
        state = 'wildcard_listen' if wildcard else 'bound_listen'
    inode, pid = row['inode'], (row.get('ProcessInfo') or {}).get('Pid')
    rid = digest(SCOPE, DEVICE, observed, family, line, pid, inode)
    return dict(TimeGenerated=utc(observed), Scope=SCOPE, Device=DEVICE, RecordId=rid,
                Artifact='socket', Location='temporary' if temporary else 'other',
                ItemKind='script' if script else 'other',
                ContentClass='python' if python else ('other' if p else 'unknown'),
                State=state, Reference=f'{family}/pid={pid}/inode={inode}', SourceLine=line)


def selected(r):
    return (r['Artifact'], r['Location'], r['ItemKind'], r['ContentClass'], r['State']) == (
        'socket', 'temporary', 'script', 'python', 'wildcard_listen')


def snapshot(dataset):
    with ZipFile(dataset / 'Forensics Triage/Mizan-lnx01-triage-20261207.zip') as z:
        def records(name):
            return [json.loads(b) for b in read(z, META+'results/'+name).splitlines()]
        machine = json.loads(read(z, T+'host-manifest.json'))
        flow = json.loads(read(z, META+'collection_context.json'))
        check(machine['hostname'] == DEVICE and flow['client_id'] == machine['client_id'], 'collector identity')
        stats = unique(s for s in flow['query_stats'] if 'Linux.Network.Netstat/TCP4' in s.get('names_with_response', []))
        check(stats and 'Linux.Network.Netstat/TCP6' in stats.get('names_with_response', []), 'clock')
        observed = stats['last_active']
        ps, tree = records(PS), records(TREE)
        sockets = [(family, i, r) for family, table in [('tcp4', TCP4), ('tcp6', TCP6)]
                   for i, r in enumerate(records(table), 1) if r['State'] == 'Listening']
        obs = [describe(family, i, r, ps, tree, observed) for family, i, r in sockets]
        hit, = [i for i, row in enumerate(obs) if selected(row)]
        net = sockets[hit][2]
        p, argv = owner(net, ps, tree, observed)
        uploads = [json.loads(b) for b in read(z, UPLOADS).splitlines()]
        upload_line, upload = unique((i, r) for i, r in enumerate(uploads, 1) if r['SourceFile'] == argv[1])
        info = dict(collection_start=utc(stats['first_active']), collection_end=utc(observed),
                    tcp4=sum(f == 'tcp4' for f, _, _ in sockets), tcp6=sum(f == 'tcp6' for f, _, _ in sockets),
                    wildcard=sum(o['State'] == 'wildcard_listen' for o in obs),
                    python=sum(o['ContentClass'] == 'python' for o in obs), selected=sum(map(selected, obs)),
                    pslist=len(ps), pstree=len(tree), pslist_line=ps.index(p)+1,
                    pstree_line=next(i for i, r in enumerate(tree, 1) if r['Pid'] == p['Pid']),
                    interpreter_hash_matches=sum((r.get('Hash') or {}).get('SHA256') == p['Hash']['SHA256'] for r in ps),
                    pid=int(p['Pid']), socket_line=sockets[hit][1], port=net['LocalPort'], inode=net['inode'],
                    process_start=p['CreateTime'], upload_metadata_line=upload_line,
                    script_created=upload['Created'], script_modified=upload['Modified'], script_bytes=upload['FileSize'])
        return obs, info, (p, argv, net, observed, machine['client_id'], sockets)


def scan_sparse(inner, pid, needle, expected, size):
    name = 'uploads/process/' + str(pid)
    ranges = json.loads(read(inner, name+'.idx', False))['ranges']
    check(inner.namelist().count(name) == 1 and inner.getinfo(name).file_size == size <= 300_000_000, 'size')
    h, length, hits = sha256(), 0, 0
    with inner.open(name) as source:
        for span in ranges:
            n = span.get('file_length', 0)
            if not n:
                continue
            check(0 < n <= span['length'] and span.get('file_offset', 0) == length, 'sparse range')
            tail = b''
            while n:
                buf = source.read(min(1 << 20, n))
                check(buf, 'short range')
                length += len(buf)
                n -= len(buf)
                h.update(buf)
                block = tail + buf
                hits += block.count(needle)
                tail = block[1-len(needle):]
    check(length == size and h.hexdigest() == expected, 'process hash')
    return hits


def memory(dataset, target):
    p, argv, net, observed, client = target[:5]
    needle = ('\0'.join(argv)+'\0').encode()
    positive, others = [], []
    with ZipFile(dataset / 'Memory Dumps/lnx01-process-memory.zip') as outer:
        manifest = json.loads(read(outer, 'lnx01/collection-manifest.json'))
        check(manifest['host'] == DEVICE and manifest['preflight']['client_id'] == client, 'memory device')
        for q in manifest['process_flows']:
            path = q['archive_relative_path']
            check(outer.namelist().count(path) == 1 and outer.getinfo(path).file_size == q['archive_bytes'] < 100_000_000,
                  'archive bounds')
            check(q['client_id'] == client and q['host'] == DEVICE and q['flow_state'] == 'FINISHED', 'memory scope')
            with outer.open(path) as src:
                check(file_digest(src, 'sha256').hexdigest() == q['archive_sha256'], 'nested hash')
            with outer.open(path) as src, ZipFile(src) as inner:
                v = json.loads(read(inner, 'results/Generic.Client.VQL.json', False))
                check(v['Pid'] == q['pid'] and v['CrashDump']['sha256'] == q['process_upload_sha256'], 'dump ID')
                hits = scan_sparse(inner, q['pid'], needle, q['process_upload_sha256'], q['process_upload_stored_bytes'])
                if q['pid'] == int(p['Pid']):
                    check(v['CommandLine'] == p['CommandLine'] == q['command_line']
                          and v['ProcessName'] == p['Name'] and us(q['capture_started_utc']) > observed, 'memory metadata')
                    positive.append(dict(capture_utc=q['capture_started_utc'], stored_bytes=q['process_upload_stored_bytes'],
                                         argv_matches=hits))
                else:
                    others.append(hits)
    check(len(positive) == 1 and positive[0]['argv_matches'] == 1 and others == [0]*4, 'memory coverage')
    return dict(target=positive[0], control_dumps=len(others), control_matches=sum(others))


def key(event, initiator=False):
    """Linux reports zero unique IDs here. Require every source identity component."""
    prefix = 'InitiatingProcess' if initiator else ''
    account = event.get(prefix+'AccountName')
    image = event.get(prefix+'FolderPath')
    pid = event.get('InitiatingProcessId' if initiator else 'ProcessId')
    stamp = event.get('InitiatingProcessCreationTime' if initiator else 'ProcessCreationTime')
    values = (event.get('DeviceId'), event.get('DeviceName'), pid, image, account, stamp)
    if all(values) and type(pid) is int and pid > 0:
        return values[:-1] + (us(stamp),)
    return None


def chain(proc, network, target):
    p, argv, net, observed, _, sockets = target
    port = net['LocalPort']
    # Uniqueness across both IPv4 and IPv6, conservatively including bound sockets.
    if sum(r['LocalPort'] == port for _, _, r in sockets) != 1:
        return None
    if not (p['Username'] == 'postgres' and p['Hash']['SHA256'] and len(argv) == 3 and argv[2] == str(port)):
        return None
    py = unique(x for x in proc if x.get('ProcessId') == int(p['Pid']) and x.get('FolderPath') == p['Exe']
                and x.get('DeviceName') == DEVICE and x.get('ProcessCreationTime')
                and us(x['ProcessCreationTime']) // 1_000_000 == us(p['CreateTime']) // 1_000_000)
    if not py or not key(py) or py['AccountName'] != p['Username'] or py.get('ProcessCommandLine') != p['CommandLine']:
        return None
    if py.get('SHA256') != p['Hash']['SHA256'] or not key(py, True):
        return None
    wrapper = unique(x for x in proc if key(x) == key(py, True))
    if not wrapper or wrapper.get('FolderPath') != '/usr/bin/nohup' or not key(wrapper, True):
        return None
    shell = unique(x for x in proc if key(x) == key(wrapper, True))
    if not shell or shell.get('FolderPath') != '/usr/bin/dash' or shell.get('FileName') != 'dash':
        return None
    if not all(key(x)[:3] == key(py)[:3] and x.get('AccountName') == 'postgres'
               and x.get('ActionType') == 'ProcessCreated' and us(x['Timestamp']) == key(x)[-1]
               for x in [shell, wrapper, py]):
        return None
    accept = unique(x for x in network if x.get('ActionType') == 'InboundConnectionAccepted'
                    and x.get('Protocol') == 'Tcp' and x.get('LocalPort') == port
                    and x.get('LocalIP') == net['LocalAddr'] and key(x, True) == key(py)
                    and x.get('InitiatingProcessCommandLine') == p['CommandLine'])
    if not accept:
        return None
    a, b, c, d = [us(x['Timestamp']) for x in [shell, wrapper, py, accept]]
    if not (a <= b <= c <= d <= observed and d-a < 60_000_000):
        return None
    return shell, wrapper, py, accept


def defender(dataset, repo, target):
    sys.path.insert(0, str(repo / 'validation/review02'))
    import host

    pid = int(target[0]['Pid'])
    port = target[2]['LocalPort']
    def fetch(table):
        for i, x in host.rows(dataset, table):
            if (x.get('DeviceName') == DEVICE and host.START <= us(x['Timestamp']) < host.END
                    and (x.get('ProcessId') == pid or x.get('InitiatingProcessId') == pid
                         or x.get('LocalPort') == port)):
                yield dict(x, line=i)
    proc, network = list(fetch(host.DPE)), list(fetch(host.DNE))
    linked = chain(proc, network, target)
    check(linked, 'no verified lineage')
    s, w, p, a = linked
    # Only the confirmed historical activities are facts. The later snapshot
    # qualifies the candidate retrospectively. It is not a fourth event.
    link = digest(SCOPE, key(p), port, target[3])
    facts = []
    for stage, x in [('shell', s), ('python', p), ('accept', a)]:
        source = host.DNE if stage == 'accept' else host.DPE
        facts.append(dict(Scope=SCOPE, Device=DEVICE, LinkId=link, Stream='linux',
                          Stage=stage, EventMs=us(x['Timestamp']) // 1000,
                          RecordId=digest(SCOPE, source, host.PIN[source], x['line'])))
    details = dict(zip(['shell', 'wrapper', 'python', 'accept'],
                       [dict(line=r['line'], time=r['Timestamp']) for r in linked]))
    details.update(span_us=us(a['Timestamp'])-us(s['Timestamp']), loopback_peer=a['RemoteIP'] == '127.0.0.1',
                   interpreter_hash_agrees=True, unique_ids_usable=any(
                       str(x.get('ProcessUniqueId') or 0) != '0' for x in (s, w, p)))
    return details, facts, linked


def controls():
    """Entirely synthetic fixtures. A legitimate temporary server can qualify."""
    tests = []
    t = us('2026-01-01T10:00:00Z')
    pid = 123
    cmd = 'python3 /tmp/demo.py 8800'
    p = dict(Pid=str(pid), Name='python3', Username='postgres', Exe='/usr/bin/python3.12',
             CommandLine=cmd, CreateTime=utc(t), Hash={'SHA256': 'demo'})
    tree = dict(p, StartTime=utc(t))
    q = dict(Pid=pid, Type='socket', Filename='socket:[12]', Inode='12', Command='python3',
             CommandLine=cmd.replace(' ', '\0')+'\0')
    row = dict(ProcessInfo=q, LocalAddr='0.0.0.0', LocalPort=8800, RemotePort=0,
               inode='12', State='Listening')

    def test(name, expected=False, net=row, ps=(p,), trees=(tree,), family='tcp4'):
        check(selected(describe(family, 1, net, ps, trees, t+100_000_000)) == expected, name)
        tests.append(name)

    test('approved temporary service still qualifies', True)
    test('IPv6', True, dict(row, LocalAddr='::'), family='tcp6')
    test('loopback', net=dict(row, LocalAddr='127.0.0.1'))
    test('not listening', net=dict(row, State='Established'))
    test('zero local port', net=dict(row, LocalPort=0))
    test('different inode', net=dict(row, inode='13'))
    test('different socket filename', net=dict(row, ProcessInfo=dict(q, Filename='socket:[13]')))
    test('unresolved PID', ps=[])
    test('nonunique PID', ps=[p, p])
    test('ambiguous tree', trees=[tree, tree])
    test('inconsistent clock', trees=[dict(tree, StartTime=utc(t-1))])
    test('different image', trees=[dict(tree, Exe='/usr/bin/other')])
    test('different argv', net=dict(row, ProcessInfo=dict(q, CommandLine='other\0')))
    for name, candidate in [('other path', 'python3 /opt/demo.py 8800'),
                            ('prefix confusion', 'python3 /tmps/demo.py 8800'),
                            ('path traversal', 'python3 /tmp/../demo.py 8800'),
                            ('argument only', 'python3 -m example /tmp/demo.py'),
                            ('case changed', 'Python3 /tmp/demo.py 8800')]:
        test(name, net=dict(row, ProcessInfo=dict(q, CommandLine=candidate.replace(' ', '\0')+'\0')),
             ps=[dict(p, CommandLine=candidate)], trees=[dict(tree, CommandLine=candidate)])

    def event(image, delta, parent=None):
        data = dict(DeviceName=DEVICE, DeviceId='fixture', AccountName='postgres',
                    ProcessId=pid, ActionType='ProcessCreated', FileName=image, FolderPath='/usr/bin/'+image,
                    ProcessCreationTime=utc(t+delta), Timestamp=utc(t+delta))
        if parent:
            data.update(InitiatingProcessId=pid, InitiatingProcessFolderPath=parent['FolderPath'],
                        InitiatingProcessAccountName='postgres', InitiatingProcessCreationTime=parent['Timestamp'])
        return data
    shell = event('dash', 0)
    wrap = event('nohup', 90, shell)
    py = dict(event('python3.12', 150, wrap), SHA256='demo', ProcessCommandLine=cmd)
    accept = dict(event('example', 1_000_000, py), ActionType='InboundConnectionAccepted',
                  Protocol='Tcp', LocalIP='0.0.0.0', LocalPort=8800, InitiatingProcessCommandLine=cmd)
    sockets = [('tcp4', 1, row)]

    def edge(name, expected=False, proc=(shell, wrap, py), network=(accept,), views=sockets):
        target = (p, cmd.split(), row, t+100_000_000, 'sample', views)
        check(bool(chain(proc, network, target)) == expected, name)
        tests.append(name)

    edge('full chain', True)
    edge('order of input', True, proc=[py, shell, wrap])
    edge('one microsecond before limit', True, network=[dict(accept, Timestamp=utc(t+59_999_999))])
    edge('exclusive limit', network=[dict(accept, Timestamp=utc(t+60_000_000))])
    edge('same millisecond reversed', network=[dict(accept, Timestamp=utc(t+149))])
    edge('missing wrapper', proc=[shell, py])
    edge('ambiguous shell', proc=[shell, shell, wrap, py])
    edge('other device', network=[dict(accept, DeviceId='elsewhere')])
    edge('PID reuse', network=[dict(accept, InitiatingProcessCreationTime=utc(t+149))])
    edge('wrong port', network=[dict(accept, LocalPort=8801)])
    edge('wrong protocol', network=[dict(accept, Protocol='Udp')])
    edge('hash mismatch', proc=[shell, wrap, dict(py, SHA256='other')])
    edge('duplicate accept', network=[accept, accept])
    edge('conflicting listener', views=sockets+sockets)
    return tests


def replay(dataset, repo):
    tests = controls()
    obs, summary, target = snapshot(dataset)
    detail, facts, linked = defender(dataset, repo, target)
    mem = memory(dataset, target)
    check(len(obs) == len({o['RecordId'] for o in obs}) == 18 and summary['selected'] == 1, 'socket count')
    check(detail['loopback_peer'] and detail['span_us'] == 1_009_758, 'accept check')
    return dict(scope=SCOPE, FOR_003=summary, COR_015=detail, sparse_memory=mem,
                synthetic_checks=tests), obs, facts


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', type=Path, required=True)
    parser.add_argument('--dataset', type=Path, required=True)
    parser.add_argument('--observations', type=Path)
    parser.add_argument('--facts', type=Path)
    args = parser.parse_args()
    summary, obs, facts = replay(args.dataset, args.repo)
    for path, records in [(args.observations, obs), (args.facts, facts)]:
        if path:
            path.write_text(json.dumps(records, indent=2)+'\n')
    print(json.dumps(summary, indent=2))
