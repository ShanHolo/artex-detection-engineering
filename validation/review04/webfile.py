"""AOF-COR-013 and COR-004 context. Python 3.11+. No packet or file contents."""
import argparse
from collections import Counter
from datetime import datetime, timezone, timedelta
from decimal import Decimal
import gzip
import hashlib
import json
from pathlib import Path
import re
from urllib.parse import parse_qsl

SCOPE = 'air-ds-2026-001-v1'
HOST = 'web01.corp.mizanchain.com'
BASE = 'c:/inetpub/mizanpay'
NET = 'Network Logs & PCAPs/20261206T1848Z/zeek/pcap-20261206T1848Z-web01/'
LAW = 'Azure Logs/law-mizan-soc/'
XDR = 'Azure Logs/defender-xdr/hunting/'
SYS = 'ELK Logs/ELASTIC-LIVE-20261207/events/logs-windows.sysmon_operational-mizan.ndjson.gz'
PINS = {
    'validation/review03/web.json': '8f0648694ba24042869dc36df5d2c5a65b21f61ff52739553febfe38bfbc3d9c',
    '04-endpoint-detection/replay-results.json': '39a0a9e458a304443826a288556d5272da997d680e6f31c701172f853bc877d0',
}
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
SEC = 10_000_000  # 100 ns units preserve the Defender timestamp, independent of clock accuracy.
MS = SEC // 1000


def check(ok, msg):
    if not ok:
        raise ValueError(msg)


def stamp(text):
    m = re.fullmatch(r'(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,7}))?Z', text)
    check(m, 'UTC required')
    return int(datetime.fromisoformat(m[1] + 'Z').timestamp()) * SEC + int((m[2] or '').ljust(7, '0'))


def iso(t):
    return (EPOCH + timedelta(seconds=t // SEC)).strftime('%Y-%m-%dT%H:%M:%S') + f'.{t % SEC:07d}Z'


def during(t):
    return stamp('2026-12-06T18:46:01Z') <= t < stamp('2026-12-07T00:05:04Z')


def digest(*values):
    return hashlib.sha256(json.dumps(values, separators=(',', ':')).encode()).hexdigest()


def verify(root, pins):
    for name, value in pins.items():
        with (root / name).open('rb') as f:
            check(hashlib.file_digest(f, 'sha256').hexdigest() == value, 'Unexpected export ' + name)


def rows(path):
    with (gzip.open(path) if path.suffix == '.gz' else path.open('rb')) as f:
        for i, raw in enumerate(f, 1):
            # In the pinned Sysmon stream each relevant event mentions the upload tree.
            if path.name.endswith('ndjson.gz') and b'\\u' not in raw and b'uploads' not in raw.lower():
                continue
            yield i, json.loads(raw)


def full(value):
    return bool(isinstance(value, str) and re.fullmatch('[a-fA-F0-9]{64}', value))


def canonical(path):
    name = path.lower().replace('\\', '/')
    if not name.startswith(BASE + '/uploads/') or not name.endswith(('.exe', '.ashx', '.aspx')):
        return ''
    if any(not re.fullmatch('[a-z0-9_-][a-z0-9_.-]*', v) or v.endswith('.') for v in name.split('/')[1:]):
        return ''
    return name


def destination(uri):
    # The lab handler accepts an absolute destination in a single parameter.
    # Treat it as untrusted context. Never export the parameter or its value.
    try:
        pairs = parse_qsl(uri.partition('?')[2], strict_parsing=True, errors='strict', max_num_fields=1)
    except ValueError:
        return ''
    if len(pairs) == 1 and pairs[0][0] == 'p':
        return canonical(pairs[0][1])
    return ''


def one(rows):
    return rows[0] if len(rows) == 1 else None


def fresh(seen, key):
    check(all(str(x or '').strip() for x in key) and key not in seen, 'Missing or repeated source identity')
    seen.add(key)


def complete(h, f):
    return (f.get('depth') == 0 and f.get('source') == 'HTTP' and f.get('is_orig') is True
            and f.get('timedout') is False and f.get('missing_bytes') == f.get('overflow_bytes') == 0
            and h.get('request_body_len') == f.get('total_bytes') == f.get('seen_bytes')
            and type(f.get('seen_bytes')) is int and f['seen_bytes'] > 0 and full(f.get('sha256')))


def network(root):
    records, by_id, tx, count = {}, {}, set(), 0
    for i, h in rows(root / NET / 'http.log'):
        path = (h.get('uri') or '').partition('?')[0]
        if (h.get('method') != 'POST' or h.get('status_code') != 200 or h['id.resp_h'] != '10.10.1.20'
                or h['id.resp_p'] != 80 or not re.fullmatch(r'/uploads/.+\.as[ph]x', path, re.I | re.ASCII)):
            continue
        fresh(tx, (h['uid'], h['trans_depth']))
        count += 1
        for fid in h.get('orig_fuids', []):
            check(fid and fid not in by_id, 'Repeated originator file ID')
            by_id[fid] = i, h
    hints, out = [], []
    for line, f in rows(root / NET / 'files.log'):
        fid = f['fuid']
        if fid not in by_id:
            continue
        check(fid not in records, 'Ambiguous Zeek file reference')
        records[fid] = line
        i, h = by_id[fid]
        if f.get('mime_type') != 'application/x-dosexec':
            continue
        hints.append(line)
        check(all(h[k] == f[k] for k in ('uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p')),
              'HTTP file and connection disagree')
        if not complete(h, f) or h['orig_fuids'] != [fid]:
            continue
        start = int(Decimal(str(h['ts'])) * SEC)
        check(during(start) and f['ts'] == h['ts'], 'Request and originator file start')
        out.append(dict(http=i, file=line, at=start, size=f['seen_bytes'], sha=f['sha256'].lower(),
                        path=destination(h['uri']), link=digest(SCOPE, NET, h['uid'], h['trans_depth'], fid)))
    check(count == 1413 and len(records) == len(by_id), 'NET-001 replay')
    return out, dict(posts=count, origin_files=len(records), executable_hints=len(hints),
                     excluded_file_lines=sorted(set(hints) - {x['file'] for x in out}))


def defender(root, table):
    proc = table == 'DeviceProcessEvents'
    seen, entities, out = set(), set(), []
    for i, r in rows(root / XDR / (table + '.jsonl.gz')):
        if r['DeviceName'].lower() != HOST:
            continue
        name = r['FileName'].lower()
        path = r['FolderPath'].lower().replace('\\', '/').rstrip('/')
        if not path.endswith('/' + name):
            path += '/' + name
        path = canonical(path)
        if not path or not during(stamp(r['Timestamp'])):
            continue
        check(r['ActionType'] == ('ProcessCreated' if proc else 'FileCreated'), 'Check file mutation')
        check(r['TimeGenerated'] == r['Timestamp'] and full(r['SHA256']), 'Defender fields')
        fresh(seen, (r['DeviceId'], r['Timestamp'], r['ReportId']))
        if proc:
            fresh(entities, (r['DeviceId'], r['ProcessUniqueId']))
        out.append(dict(line=i, path=path, sha=r['SHA256'].lower(), size=int(r['FileSize']), device=r['DeviceId'],
                        worker=r['InitiatingProcessFileName'].lower(), parent=int(r['InitiatingProcessId']),
                        owner=r['InitiatingProcessUniqueId'], pid=int(r['ProcessId']) if proc else 0,
                        at=stamp(r['ProcessCreationTime'] if proc else r['Timestamp'])))
    return out


def sysmon(root):
    seen, ids, entities, out = set(), set(), set(), []
    for i, r in rows(root / SYS):
        s = r['_source']
        e = s.get('event', {})
        kind = e.get('code')
        if (kind not in ('1', '11', '26', '29') or e.get('provider') != 'Microsoft-Windows-Sysmon'
                or s['host']['name'].lower() != 'web01'):
            continue
        proc = s.get('process', {})
        obj = proc if kind == '1' else s.get('file', {})
        path = canonical(obj.get('executable' if kind == '1' else 'path') or '')
        if not path or not during(stamp(s['@timestamp'])):
            continue
        fresh(seen, (r['_index'], r['_id']))
        fresh(ids, (s['winlog']['record_id'],))
        if kind == '1':
            fresh(entities, (proc['entity_id'],))
        out.append(dict(line=i, kind=kind, path=path, worker=(proc.get('name') or '').lower(),
                        pid=proc.get('pid'), entity=proc.get('entity_id'), parent=proc.get('parent', {}).get('pid'),
                        at=stamp(s['@timestamp']), sha=(obj.get('hash', {}).get('sha256') or '').lower()))
    return out


def same_file(a, b):
    return bool(a['path'] and a['path'] == b['path'] and full(a['sha']) and a['sha'] == b['sha'])


def paired(p, sy):
    return (same_file(p, sy) and p['pid'] == sy['pid'] and p['parent'] == sy['parent']
            and abs(p['at'] - sy['at']) <= 5 * MS)


def match(t, w):
    return (same_file(t, w) and w['worker'] == 'w3wp.exe' and w['owner'] and w['size'] == t['size']
            and 0 < w['at'] // MS - t['at'] // MS < 5000 and 0 < w['at'] - t['at'] < 5 * SEC)


def execution(t, w, starts, sy):
    # Inspect the earliest path observation even if it has another hash.
    candidates = sorted([p for p in starts if p['path'] == w['path'] and w['at'] < p['at'] < t['at'] + 300 * SEC],
                        key=lambda r: r['at'])
    if not candidates or sum(p['at'] // MS == candidates[0]['at'] // MS for p in candidates) != 1:
        return None
    p = candidates[0]
    if not (p['device'] == w['device'] and p['size'] == w['size'] and same_file(w, p)
            and w['at'] // MS < p['at'] // MS < t['at'] // MS + 300000):
        return None
    procs = [s for s in sy if s['kind'] == '1' and s['path'] == w['path']]
    pair = one([s for s in procs if paired(p, s)])
    if not pair or not w['at'] // MS < pair['at'] // MS < t['at'] // MS + 300000:
        return None
    if sum(paired(z, pair) for z in starts) != 1:
        return None
    if any(s['line'] != pair['line'] and s['path'] == w['path'] and s['kind'] in ('1', '11', '26', '29')
           and w['at'] < s['at'] <= max(p['at'], pair['at']) for s in sy):
        return None
    return p, pair


def chain(transfers, files, starts, sy):
    output, audit = [], []
    for t in transfers:
        main = dict(Scope=SCOPE, Stream='webfile', Device='web01', LinkId=t['link'])
        def add(stage, at, *src):
            output.append(dict(main, EventMs=at // MS, Stage=stage, RecordId=digest(SCOPE, stage, src)))

        add('transfer', t['at'], t['http'], t['file'])
        equal = [w for w in files if t['sha'] == w['sha'] and t['size'] == w['size']]
        entry = dict(http=t['http'], zeek_file=t['file'], transfer_utc=iso(t['at']), bytes=t['size'],
                     digest_prefix=t['sha'][:12], equal_content_file_lines=[w['line'] for w in equal])
        audit.append(entry)
        w = one([w for w in files if match(t, w)])
        if not w or sum(bool(match(other, w)) for other in transfers) != 1:
            continue
        near = [s for s in sy if s['path'] == w['path'] and s['kind'] in ('11', '26', '29')
                and abs(s['at'] - w['at']) <= 50 * MS]
        a = one([s for s in near if s['kind'] == '11'])
        b = one([s for s in near if s['kind'] == '29'])
        if not (len(near) == 2 and a and b and a['entity'] and a['entity'] == b['entity']
                and a['worker'] == b['worker'] == w['worker'] and a['pid'] == b['pid'] == w['parent']
                and t['at'] < a['at'] <= b['at'] <= w['at'] and same_file(w, b)):
            continue
        add('write', w['at'], w['line'], a['line'], b['line'])
        entry.update(defender_file=w['line'], sysmon_11=a['line'], sysmon_29=b['line'], write_utc=iso(w['at']))
        candidate = execution(t, w, starts, sy)
        if candidate:
            p, s = candidate
            add('execute', p['at'], p['line'], s['line'])
            entry.update(defender_start=p['line'], sysmon_1=s['line'], execute_utc=iso(p['at']),
                         starts_same_image=sum(same_file(w, z) for z in starts))
    check(len({x['RecordId'] for x in output}) == len(output), 'Evidence reused')
    return output, audit


def versions(root, prior, files, sy):
    """Reuse the pinned Review 03 trace comparison. Do not infer request-to-shell causality."""
    groups = prior['cor004']['evidence']
    needed = {x['http']: x for g in groups for x in [g['selected'], *g['later_starts']]}
    posts = {}
    for i, h in rows(root / NET / 'http.log'):
        if i not in needed:
            continue
        x = needed[i]
        path = canonical(BASE + h['uri'].partition('?')[0])
        check(path and h['method'] == 'POST' and h['status_code'] == 200 and h['id.resp_h'] == '10.10.1.20'
              and int(Decimal(str(h['ts'])) * SEC) == stamp(x['start_utc']), 'Review 03 request drift')
        posts[i] = path
    paths = sorted(set(posts.values()))
    accepted, ids, traces = [], set(), set()
    for i, r in rows(root / LAW / 'MizanUpload_CL.jsonl.gz'):
        if r['Decision'] != 'accepted' or r['Computer'].lower() != HOST or not during(stamp(r['TimeGenerated'])):
            continue
        path = canonical(BASE + r['SavedPath'])
        if path not in paths:
            continue
        fresh(ids, (r['RequestId'],))
        fresh(traces, (r['TraceId'],))
        check(full(r['Sha256']), 'Upload digest')
        accepted.append(dict(path=path, digest=r['Sha256'].lower(), line=i, at=stamp(r['TimeGenerated'])))
    records, versions = [], {}
    for path in paths:
        app = sorted([r for r in accepted if r['path'] == path], key=lambda r: r['at'])
        creates = sorted([s for s in sy if s['path'] == path and s['kind'] == '11'], key=lambda r: r['at'])
        deletes = [s for s in sy if s['path'] == path and s['kind'] == '26']
        check(len(creates) == len(app) == len({a['digest'] for a in app}) == len(deletes) + 1,
              'Handler version count')
        for idx, (u, c) in enumerate(zip(app, creates, strict=True)):
            check(c['worker'] == 'w3wp.exe' and c['entity'] and abs(u['at'] - c['at']) < SEC and
                  sum(abs(a['at'] - c['at']) < SEC for a in app) == 1 and
                  sum(abs(x['at'] - u['at']) < SEC for x in creates) == 1, 'Handler write ambiguity')
            end = None
            info = dict(handler=path.split('/')[-1], sequence=idx + 1, upload=u['line'],
                        upload_utc=iso(u['at']), digest_prefix=u['digest'][:12],
                        sysmon_11=c['line'], created_utc=iso(c['at']))
            if not idx:
                ff = one([w for w in files if w['path'] == path])
                check(ff and ff['sha'] == u['digest'] and ff['parent'] == c['pid'] and ff['worker'] == c['worker']
                      and abs(ff['at'] - c['at']) <= 50 * MS, 'First write identity')
                info['defender_file'] = ff['line']
            if idx + 1 < len(app):
                nxt = creates[idx + 1]
                removal = one([d for d in deletes if d['at'] == nxt['at'] and d['pid'] == nxt['pid']
                               and d['entity'] == nxt['entity'] and d['sha'] == u['digest']])
                check(removal and c['at'] < removal['at'], 'Replacement lacks preceding digest')
                end = removal['at']
                info.update(sysmon_26=removal['line'], deleted_utc=iso(end))
            versions[c['line']] = path, c['at'], end, info
            records.append(info)
    refs = []
    for group in groups:
        path, start, end, info = versions[group['write']]
        check(start == stamp(group['write_utc']), 'Review 03 write drift')
        for x in [group['selected'], *group['later_starts']]:
            at = stamp(x['start_utc'])
            check(posts[x['http']] == path and start < at < stamp(group['shell_utc']) and (end is None or at < end),
                  'Review 03 request outside observed interval')
            refs.append(dict(http=x['http'], w3c=x['w3c'], frame=x['frame'], start_utc=x['start_utc'],
                             shell_line=group['shell'], shell_utc=group['shell_utc'], upload=info['upload'],
                             selected=x == group['selected']))
    return dict(handler_versions=records, request_context=refs)


def controls():
    path = BASE + '/uploads/a.exe'
    uri = '/uploads/test.ashx?p=' + path
    t = dict(at=SEC, path=path, size=1, sha='a' * 64, file=11, http=10, link='one')
    w = dict(t, at=2*SEC, worker='w3wp.exe', owner='D', device='A', parent=42, line=12)
    p = dict(w, at=3*SEC, pid=40, parent=21, line=13)
    a = dict(w, kind='11', pid=42, entity='S', line=14, at=w['at']-3*MS)
    b = dict(a, kind='29', at=w['at']-MS, line=15)
    c = dict(p, kind='1', line=16)
    sy = [a, b, c]
    f = dict(depth=0, source='HTTP', is_orig=True, timedout=False, missing_bytes=0, overflow_bytes=0,
             seen_bytes=1, total_bytes=1, sha256=t['sha'])
    h = dict(request_body_len=1)

    def stages(ts=(t,), fs=(w,), ps=(p,), ss=sy):
        return [v['Stage'] for v in chain(ts, fs, ps, ss)[0]]

    first, second = ['transfer'], ['transfer', 'write']
    tests = [destination(uri) == path, not destination(uri + '&p=x'),
             not destination(uri.replace('uploads/', 'uploads/../')),
             not destination(uri.replace('a.exe', 'a.exe%3astream')),
             not destination(uri.replace('a.exe', '%252e%252e/a.exe')),
             complete(h, f), not complete(h, dict(f, missing_bytes=1)), not complete(h, dict(f, overflow_bytes=1)),
             not complete(h, dict(f, total_bytes=None)), not complete(h, dict(f, timedout=True)),
             not complete(h, dict(f, is_orig=False)), not complete(h, dict(f, sha256='')),
             stages() == [*second, 'execute'], stages(fs=[]) == first, stages(ps=[]) == second,
             stages(fs=[w, dict(w, line=17)]) == first,
             stages(ts=[t, dict(t, http=2, file=3, link='two')]) == first*2,
             stages(ss=[a, dict(b, entity='T'), c]) == first,
             stages(ss=[a, dict(b, sha='b'*64), c]) == first,
             stages(ss=[a, dict(b, pid=99), c]) == first,
             stages(ss=[a, b, dict(c, parent=12)]) == second,
             stages(ss=[a, b, c, dict(c, line=17)]) == second,
             stages(ss=[*sy, dict(a, kind='26', at=w['at'] + 100*MS)]) == second,
             stages(ss=[*sy, dict(a, kind='11', at=w['at'] + SEC//2)]) == second,
             stages(ps=[p, dict(p, at=p['at']+1)]) == second, stages(ps=[dict(p, device='B')]) == second,
             stages(ps=[p, dict(p, at=p['at']-MS, sha='b'*64)]) == second,
             not match(t, dict(w, at=t['at'])), not match(t, dict(w, at=t['at']+5*SEC)),
             match(t, dict(w, at=t['at']+5*SEC-MS)), not match(t, dict(w, owner='')),
             not match(t, dict(w, path=BASE + '/uploads/b.exe')), not match(t, dict(w, size=2)),
             not match(t, dict(w, worker='other.exe')), not match(t, dict(w, sha='b'*64))]
    for delta, want in [(300*SEC-MS, True), (300*SEC, False), (SEC, False)]:
        at = t['at'] + delta
        tests.append((len(stages(ps=[dict(p, at=at)], ss=[a,b,dict(c, at=at)])) == 3) == want)
    check(all(tests), 'Failed controls ' + str([i for i, t in enumerate(tests, 1) if not t]))
    return len(tests)


def replay(root, repo):
    tests = controls()
    verify(repo, PINS)
    web, end = [json.loads((repo / name).read_bytes()) for name in PINS]
    hashes = end['compressed_sha256']
    pins = {NET+'http.log': web['sha256'][NET+'http.log'],
            NET+'files.log': 'fe87aff7c61b4a694da17125d747a595a59ff68a4655fab1f5e46cd8c842d63b',
            SYS: hashes['logs-windows.sysmon_operational-mizan'],
            LAW+'MizanUpload_CL.jsonl.gz': hashes['MizanUpload_CL']}
    for table in ('DeviceFileEvents', 'DeviceProcessEvents'):
        pins[XDR + table + '.jsonl.gz'] = hashes[table]
    verify(root, pins)
    transfers, totals = network(root)
    files = defender(root, 'DeviceFileEvents')
    starts = defender(root, 'DeviceProcessEvents')
    sy = sysmon(root)
    facts, audit = chain(transfers, files, starts, sy)
    context = versions(root, web, files, sy)
    check(Counter(x['Stage'] for x in facts) == dict(transfer=9, write=2, execute=2), 'Stage counts')
    check(len(starts) == 40 and all(one([w for w in files if same_file(w, p) and w['size'] == p['size']
              and w['device'] == p['device'] and w['at'] < p['at']]) for p in starts), 'Defender process coverage')
    check(all(one([s for s in sy if s['kind'] == '1' and paired(p, s)]) for p in starts), 'END-003 pair')
    return facts, dict(sha256=pins, prior_sha256=PINS, controls=tests, network=totals, paired_starts=len(starts),
                       stages=Counter(f['Stage'] for f in facts), transfers=audit, cor004=context)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', type=Path, required=True)
    parser.add_argument('--dataset', type=Path, required=True)
    parser.add_argument('--facts', type=Path)
    opt = parser.parse_args()
    facts, report = replay(opt.dataset, opt.repo)
    if opt.facts:
        opt.facts.write_text(json.dumps(facts, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(report, indent=2))
