"""Form candidate evidence for COR-003 and COR-007 in one verified exercise."""
from bisect import bisect_left
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
import gzip
import json
import runpy
import sys

from common import fact

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'validation/tuning/ch02-azure'))
from guest_context import END, START, activity, pair, processes
from azure_events import check

CORRELATION = runpy.run_path(str(ROOT / '08-cross-domain-correlation/replay.py'))
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
MS = timedelta(milliseconds=1)
WIDTH = 300_000


def signins(root, provider):
    """Reuse the original success and identity selectors at millisecond resolution."""
    name = CORRELATION['SOURCES']['001'][provider][0]
    path = CORRELATION['names'](root, name, provider)
    if provider == 'Azure':
        manifest = (root / 'Azure Logs/SHA256SUMS').read_text()
        entries = {s.split()[-1].lstrip('*').removeprefix('./'): s.split()[0]
                   for s in manifest.splitlines() if s.strip()}
        digest = entries['law-mizan-soc/' + path.name]
    else:
        entries = json.loads((path.parents[1] / 'manifest.json').read_bytes())['streams']
        digest = entries[path.name.removesuffix('.ndjson.gz')]['sha256']
    CORRELATION['check_sha'](path, digest)
    return CORRELATION['subset'](CORRELATION['read'](root, name, provider, 0, '001'), 'run')


def observations(rows, launches, logins):
    """Return one stage per operation. Keep older prior sign-ins for downstream rejection."""
    windows = pair(rows, launches)
    source = {(r[4:6], r[2]): (r[0], r[-1]) for r in rows if r[4:6] in windows}
    by_time = defaultdict(lambda: defaultdict(set))
    for stamp, principal, line, *_ in logins:
        if all(principal):
            by_time[principal][stamp].add(line)
    times = {p: sorted(by_time[p]) for p in by_time}
    events, fixed, strict = [], set(), set()
    tied = 0
    for op, win in sorted(windows.items()):
        key, device = '|'.join(op), op[0].rsplit('/', 1)[-1]
        stamp, record = source[op, 'accept']
        outcome = win['outcome']
        shell = win['process_utc']
        shell_id = 'Sysmon:' + str(win['sysmon_line'])
        events.extend([
            fact('guest', key, device, 'accepted', stamp, 'activity:' + str(record)),
            fact('guest', key, device, 'shell', shell, shell_id),
            fact('guest', key, device, outcome, win['end_utc'], 'activity:' + str(source[op, outcome][1]))])
        if outcome != 'success':
            continue
        actor = win['tenant'], win['caller']
        history = times.get(actor, [])
        start = (win['start_utc'] - EPOCH) // MS
        end = (win['end_utc'] - EPOCH) // MS
        # COR-001 compares the result to the first sign-in within a fixed UTC bucket.
        if any(t < end and t // WIDTH == end // WIDTH for t in history):
            fixed.add(op)
        pos = bisect_left(history, start)
        if not pos:
            continue
        prior = history[pos - 1]
        lines = sorted(by_time[actor][prior])
        login_id = 'signin:' + ','.join(map(str, lines))
        events.extend([
            fact('identity', key, device, 'signin', EPOCH + prior * MS, login_id),
            fact('identity', key, device, 'start', win['start_utc'], 'activity:' + str(source[op, 'start'][1])),
            fact('identity', key, device, 'shell', shell, shell_id)])
        # Independent overlap measurement, not a filter on the event stream.
        if prior < start < (shell - EPOCH) // MS < prior + WIDTH:
            strict.add(op)
            tied += len(lines) > 1
    stats = dict(successful_signin_rows=len(logins), operation_candidates=len(windows),
                 terminal_failures_after_exercise=sum(x['outcome'] == 'failure' and x['end_utc'] >= END
                                                      for x in windows.values()),
                 signin_candidates=sum(e['Stage'] == 'signin' for e in events),
                 strict_identity_operations=len(strict), strict_with_tied_signin_rows=tied,
                 cor001_fixed_operations=len(fixed), same_operations=len(strict & fixed),
                 cor007_only=len(strict - fixed), cor001_only=len(fixed - strict))
    return events, stats


def load(root):
    """Check both cloud views against the same Sysmon evidence. Emit Azure once."""
    launches = processes(root)
    azure = list(activity(root, False))
    elastic = list(activity(root, True))
    left, right = signins(root, 'Azure'), signins(root, 'Elastic')
    check(Counter(r[:2] for r in left) == Counter(r[:2] for r in right), 'Sign-in evidence differs')
    check(pair(azure, launches) == pair(elastic, launches), 'Cloud lifecycles disagree')
    facts, stats = observations(azure, launches, left)
    other, other_stats = observations(elastic, launches, right)
    def signature(rows):
        return Counter(tuple(r[k] for k in ('Stream', 'Device', 'LinkId', 'Stage', 'EventMs')) for r in rows)
    check(signature(facts) == signature(other) and stats == other_stats, 'Cloud candidate parity')
    # Compare arrival order using the Elastic activity export that activity() verified.
    arrived = {}
    path = CORRELATION['names'](root, 'azure.activitylogs', 'Elastic')
    with gzip.open(path) as f:
        for raw in f:
            o = json.loads(raw)
            arrived[o['_index'], o['_id']] = CORRELATION['ms'](o['_source']['event']['ingested'])
    at = {(r[4:6], r[2]): arrived[r[-1]] for r in elastic if r[-1] in arrived}
    wins = pair(elastic, launches)
    success = [op for op, w in wins.items() if w['outcome'] == 'success']
    check(len(wins) == 346 and len(success) == 344 and stats['cor001_fixed_operations'] == 134,
          'Existing lab anchors differ')
    stats.update(verified_cloud_exports=4, shared_sysmon_exports=1, cloud_views_agree=True,
                 success_ingested_before_start=sum(at[k, 'success'] < at[k, 'start'] for k in success))
    return facts, stats


def synthetic():
    """Exercise source linkage independently of the three-stage query filters."""
    from azure_events import RC
    t = START + timedelta(minutes=10)
    path = '/subscriptions/sub/resourcegroups/rg/providers/microsoft.compute/virtualmachines/vm'
    actor = ('tenant', 'application')

    def op(stage, offset, identity=actor, cid='op'):
        return (t + offset * MS, RC, stage, 'sub', path, cid, *identity, stage + ':' + cid)

    def signin(offset, line=1, identity=actor):
        return ((t - EPOCH) // MS + offset, identity, line)

    start, accept, success = op('start', 0), op('accept', 1), op('success', 100)
    failure = op('failure', 100)
    shell = ('vm', t + 10 * MS, 'process', 25)
    login = signin(-10)
    base = [start, accept, success]
    checks = [
        ('in_order', base, [shell], [login], 1, 1),
        ('out_of_order', [success, accept, start], [shell], [login], 1, 1),
        ('failure_no_identity_chain', [start, accept, failure], [shell], [login], 1, 0),
        ('no_accepted_state', [start, success], [shell], [login], 0, 0),
        ('repeat_delivery', base + [start], [shell], [login], 1, 1),
        ('overlap', [*base, op('start', 0, cid='other')], [shell], [login], 0, 0),
        ('two_shells', base, [shell, ('vm', t + 12 * MS, 'proc2', 26)], [login], 0, 0),
        ('no_shell', base, [], [login], 0, 0),
        ('wrong_host', base, [('other', shell[1], 'proc', 26)], [login], 0, 0),
        ('other_tenant', base, [shell], [signin(-10, identity=('other', actor[1]))], 1, 0),
        ('other_principal', base, [shell], [signin(-10, identity=(actor[0], 'other'))], 1, 0),
        ('after_start', base, [shell], [signin(5)], 1, 0),
        ('tied_start', base, [shell], [signin(0)], 1, 0),
        ('latest_prior', base, [shell], [signin(-WIDTH), signin(-5, 2), signin(1, 3)], 1, 1),
        ('same_timestamp', base, [shell], [login, signin(-10, 2)], 1, 1),
        ('exact_cutoff', base, [shell], [signin(10 - WIDTH)], 1, 0),
        ('inside_cutoff', base, [shell], [signin(11 - WIDTH)], 1, 1),
        ('empty_identity', base, [shell], [signin(-10, identity=('', ''))], 1, 0),
    ]
    for label, rows, launches, logins, pairs, matched in checks:
        events, result = observations(rows, launches, logins)
        check(result['operation_candidates'] == pairs and result['strict_identity_operations'] == matched, label)
        check(len(events) == len({(e['Stream'], e['LinkId'], e['Stage']) for e in events}), label)
        if label == 'exact_cutoff':
            check(result['signin_candidates'] == 1, label)
        if label == 'same_timestamp':
            check(result['strict_with_tied_signin_rows'] == 1, label)
        if label == 'failure_no_identity_chain':
            check({e['Stage'] for e in events} == {'accepted', 'shell', 'failure'}, label)
    return dict(passed=len(checks))
