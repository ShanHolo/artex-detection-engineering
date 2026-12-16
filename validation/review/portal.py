"""COR-004 source adapter. One pinned IIS site and one candidate per shell."""
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
import json
import runpy

from common import fact

ROOT = Path(__file__).resolve().parents[2]
END = ROOT / '04-endpoint-detection'
WEB = ROOT / '01-web-application-detection/detections/AOF-WEB-003/tuned'
windows = runpy.run_path(str(END / 'replay.py'))
relative = runpy.run_path(str(WEB / 'context.py'))['relative']
HOST = 'web01.corp.mizanchain.com'
DEVICE = 'web01'
SITE = 'mizanpay'
BASE = windows['BASE']
WINDOW = timedelta(minutes=5)


def stamp(text):
    t = windows['utc'](text)
    return t.replace(microsecond=t.microsecond // 1000 * 1000)


def request(row):
    """The WEB-003 predicate, restricted to the verified site mapping."""
    if ((row.get('Computer') or '').lower() != HOST or
            (row.get('sSiteName') or '').lower() != SITE or
            (row.get('csMethod') or '').upper() != 'POST' or str(row.get('scStatus')) != '200'):
        return None
    route = relative(row.get('csUriStem'))
    if route and '/uploads/' in route and route.endswith(windows['SUFFIXES']):
        return BASE + route


def select(writes, posts, shells):
    """Use a single active path and unambiguous latest observations. Never infer a file hash."""
    by_path = defaultdict(list)
    for w in writes:
        if w['host'] == DEVICE and w['path'].startswith(BASE + '/'):
            by_path[w['path']].append((stamp(w['created']), w))
    children = Counter((s['host'], s['child']) for s in shells)
    events, counts = [], Counter()
    for s in shells:
        host, worker, child = s['host'], s['entity'], s['child']
        if (host != DEVICE or not worker or not child or child == worker
                or children[host, child] != 1):
            counts['invalid_shell_identity'] += 1
            continue
        end = stamp(s['created'])
        choices = []
        tied = False
        for path, observations in by_path.items():
            current = [(t, w) for t, w in observations if end - WINDOW < t <= end]
            if not current or path not in posts:
                continue
            start = max(t for t, _ in current)
            latest = [w for t, w in current if t == start]
            if not any(w['entity'] == worker and w['parent_pid'] == s['parent_pid'] for w in latest):
                continue
            candidates = [(t, line) for t, line in posts[path] if start < t <= end]
            if not candidates:
                continue
            post = max(t for t, _ in candidates)
            ids = [line for t, line in candidates if t == post]
            if len(latest) != 1 or len(ids) != 1 or post == end:
                tied = True
                break
            choices.append((start, latest[0]['line'], post, ids[0]))
        if tied:
            counts['time_tie'] += 1
        elif len(choices) > 1:
            counts['multiple_paths'] += 1
        elif not choices:
            counts['no_eligible_path'] += 1
        else:
            start, write_id, post, post_id = choices[0]
            key = json.dumps([host, worker, child], separators=(',', ':'))
            events.extend([
                fact('portal', key, host, 'write', start, f'Sysmon:{write_id}'),
                fact('portal', key, host, 'post', post, f'W3CIISLog:{post_id}'),
                fact('portal', key, host, 'shell', end, f"Sysmon:{s['line']}"),
            ])
            counts['selected'] += 1
    return events, dict(sorted(counts.items()))


def load(root: Path):
    groups = windows['read'](root)
    report = windows['report'](root, groups)
    if report != json.loads((END / 'replay-results.json').read_bytes()):
        raise ValueError('Chapter 04 replay drift')
    posts = defaultdict(list)
    for line, row in windows['lines'](root, 'W3CIISLog'):
        route = request(row)
        if route and windows['phase'](row['TimeGenerated']) == 'during':
            posts[route].append((stamp(row['TimeGenerated']), line))
    writes = groups['Sysmon', '001', 'during']
    shells = groups['Sysmon', '002', 'during']
    paired = windows['process_pairs'](groups['Defender', '002', 'during'], shells)
    events, counts = select(writes, posts, shells)
    children = {e['RecordId'] for e in events if e['Stage'] == 'shell'}
    if sum(map(len, posts.values())) != report['portal']['http_200_posts'] or sum(counts.values()) != len(shells):
        raise ValueError('Unaccounted source events')
    stats = dict(sysmon_writes=len(writes), iis_posts=sum(map(len, posts.values())), posted_paths=len(posts),
                 sysmon_shells=len(shells), defender_shells_paired=len(paired), shell_breakdown=counts,
                 selected_shells_with_defender_pair=sum(f"Sysmon:{s['line']}" in children for _, s in paired),
                 selected_distinct_posts=len({e['RecordId'] for e in events if e['Stage']=='post'}),
                 selected_distinct_writes=len({e['RecordId'] for e in events if e['Stage']=='write'}))
    return events, stats


def synthetic():
    t0 = datetime(2026, 1, 1, tzinfo=timezone.utc)

    def at(ms):
        return t0 + timedelta(milliseconds=ms)

    site = dict(Computer=HOST, sSiteName=SITE, csMethod='POST', scStatus=200,
                csUriStem='/UPloads/x/Test.AsHx')
    path = BASE + '/uploads/x/test.ashx'
    other = BASE + '/uploads/y/test.ashx'
    if request(site) != path:
        raise ValueError('Case normalization')
    invalid = [dict(Computer='other'), dict(sSiteName='other'), dict(csMethod='GET'),
               dict(scStatus=403), dict(csUriStem='/uploads/../test.ashx'),
               dict(csUriStem='/uploads/test.pdf'), dict(csUriStem='/uploads/%32.ashx')]
    for patch in invalid:
        if request({**site, **patch}):
            raise ValueError('Unsafe site mapping or incorrect WEB-003 selector')

    w = dict(host=DEVICE, entity='worker', parent_pid=123, created=t0.isoformat(), path=path, line=11)
    s = dict(host=DEVICE, entity='worker', child='child', parent_pid=123, created=at(3000).isoformat(), line=20)
    posts = {path: [(at(1000), 1)]}
    controls = [
        ('one eligible route', [w], posts, [s], 'selected'),
        ('same leaf, other directory', [w], {other: posts[path]}, [s], 'no_eligible_path'),
        ('same PID, new worker', [dict(w,entity='other')], posts, [s], 'no_eligible_path'),
        ('wrong PID', [dict(w,parent_pid=456)], posts, [s], 'no_eligible_path'),
        ('other device', [dict(w,host='other')], posts, [s], 'no_eligible_path'),
        ('missing worker', [w], posts, [dict(s,entity='')], 'invalid_shell_identity'),
        ('repeated child', [w], posts, [s,s], 'invalid_shell_identity'),
        ('same latest write time', [w,dict(w,line=12)], posts, [s], 'time_tie'),
        ('same latest HTTP time', [w], {path:[(at(1000),1),(at(1000),2)]}, [s], 'time_tie'),
        ('POST at shell time', [w], {path:[(at(3000),1)]}, [s], 'time_tie'),
        ('POST at write time', [w], {path:[(t0,1)]}, [s], 'no_eligible_path'),
        ('overwrite after POST', [w,dict(w,created=at(1500).isoformat(),line=12)], posts, [s], 'no_eligible_path'),
        ('latest write from another worker', [w,dict(w,created=at(500).isoformat(),entity='other')],
            posts, [s], 'no_eligible_path'),
        ('competing paths', [w,dict(w,path=other,line=12)], {**posts,other:[(at(900),2)]}, [s], 'multiple_paths'),
        ('upper boundary', [w], posts, [dict(s,created=at(300000).isoformat())], 'no_eligible_path'),
        ('inside boundary', [w], posts, [dict(s,created=at(299999).isoformat())], 'selected'),
    ]
    for name, files, web, children, reason in controls:
        events, counts = select(files, web, children)
        if counts != {reason:len(children)} or len(events) != (3 if reason == 'selected' else 0):
            raise ValueError('COR-004 control failed: ' + name)
    records, _ = select([dict(w,line=12,created=at(500).isoformat()),w],
                        {path:[(at(2000),2),(at(1000),1)]}, [s])
    if [r['RecordId'] for r in records] != ['Sysmon:12','W3CIISLog:2','Sysmon:20']:
        raise ValueError('Deterministic latest write and latest POST')
    selectors, links = 1 + len(invalid), len(controls) + 1
    return dict(passed=selectors + links, selector_controls=selectors, linkage_controls=links)
