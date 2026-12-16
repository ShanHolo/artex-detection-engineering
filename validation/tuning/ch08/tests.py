"""Model tuned group semantics on synthetic fixtures or verified exports (Python 3.11+)."""
import argparse
from bisect import bisect_left
from collections import Counter, defaultdict
import gzip
import importlib.util
import json
from pathlib import Path
import sys
import runpy
import tempfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location('chapter08_synthetic', ROOT / 'validation/ch08/tests.py')
fixtures = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = fixtures
SPEC.loader.exec_module(fixtures)
base = fixtures.replay
sys.path.insert(0, str(ROOT / 'validation/tuning/ch02-azure'))
from azure_events import parse as parse_operation
context = runpy.run_path(str(ROOT / '08-cross-domain-correlation/detections/AOF-COR-001/tuned/context.py'))
contextualize = context['contextualize']

WIDTH = {'001': 300_000, '002': 120_000}


def require(ok, label):
    if not ok:
        raise ValueError(label)


def key(row, rid):
    return (row[0] // WIDTH[rid] * WIDTH[rid], *row[1])


def tuned(left, right, rid):
    """Match the native output columns. Count rows once even with many sign-ins."""
    buckets = defaultdict(lambda: [[], []])
    for side, rows in enumerate((left, right)):
        for row in rows:
            buckets[key(row, rid)][side].append(row[0])
    out = {}
    for group, (a, b) in buckets.items():
        if not a or not b:
            continue
        if rid == '001':
            first = min(a)
            later = [t for t in b if t > first]
            if later:
                out[group] = dict(FirstSignIn=first, FirstRunAfterSignIn=min(later),
                                  LastRun=max(later), SignInRows=len(a), RunRows=len(b),
                                  RunsAfterSignIn=len(later))
        else:
            distinct = {t // 1000 for t in a}
            out[group] = dict(FirstWaf=min(a), LastIIS=max(b), WafRows=len(a),
                              WafSeconds=len(distinct), IISRows=len(b))
    require(out.keys() == base.correlate(left, right, rid).keys(), 'Group coverage changed')
    return out


def strict_rolling_runs(signins, runs, width=WIDTH['001']):
    """Return each run once when the same identity has a strictly earlier sign-in < width ago."""
    by_identity = defaultdict(list)
    for row in signins:
        by_identity[row[1]].append(row[0])
    for times in by_identity.values():
        times.sort()
    matched = []
    for run in runs:
        run_time, identity = run[0], run[1]
        times = by_identity.get(identity, [])
        # The newest strictly earlier event is sufficient. Ignore ties even if present.
        pos = bisect_left(times, run_time)
        if pos and run_time - times[pos - 1] < width:
            matched.append(run)
    return matched


def rolling_controls():
    """Boundary, tie, repeated sign-ins and identity isolation for the research comparison."""
    def row(t, identity):
        return (t, identity, None, t, None)
    a, b, c, other = ('t', 'a'), ('t', 'b'), ('t', 'c'), ('other', 'a')
    signins = [row(0, a), row(1, a), row(0, b), row(10, c), row(20, other)]
    runs = [row(0, a), row(2, a), row(300_000, b), row(11, c), row(21, ('t', 'missing')),
            row(21, other)]
    observed = strict_rolling_runs(signins, runs)
    require(observed == [runs[1], runs[3], runs[5]], 'Strict rolling-window controls')
    require(strict_rolling_runs([row(299_999, a)], [row(300_000, a)]) == [row(300_000, a)],
            'One millisecond across a bucket boundary')
    require(not strict_rolling_runs([row(0, a)], [row(1, other)]), 'Tenant mismatch')
    require(strict_rolling_runs([row(1, a), row(0, a)], [row(1, a)]) == [row(1, a)],
            'Earlier sign-in before a tied one')
    require(len(strict_rolling_runs([row(0, a)], [row(1, a), row(1, a)])) == 2,
            'Distinct run rows with the same timestamp are preserved')
    return 10


def simulation(left, right, rid, final, waits=(0, 5, 10, 15)):
    """Rebuild each bucket at fixed offsets and upsert on the immutable group key."""
    state = {}
    report = []
    for mins in waits:
        def visible(row):
            return row[3] <= key(row, rid)[0] + WIDTH[rid] + mins * 60_000
        snapshot = tuned([e for e in left if visible(e)], [e for e in right if visible(e)], rid)
        require(state.keys() <= snapshot.keys() <= final.keys(), 'Unexpected key drift')
        entry = dict(wait_minutes=mins, keys=len(snapshot),
                     new_keys=len(snapshot.keys() - state.keys()),
                     existing_keys_revisited=len(state),
                     changed_existing=sum(snapshot[k] != state[k] for k in state),
                     complete_keys=sum(v == final[k] for k, v in snapshot.items()))
        if rid == '001':
            entry['runs_after_signin'] = sum(g['RunsAfterSignIn'] for g in snapshot.values())
        state.update(snapshot)
        require(state == snapshot, 'Unexpected upsert result')
        report.append(entry)
    return report


def cases(rid):
    E, C = fixtures.Event, fixtures.Scenario
    if rid == '001':
        extra = [
            C('tie_and_prior_run_excluded', 1, (E('run', 1), E('signin', 2), E('run', 2), E('run', 3))),
            C('multiple_signins_no_fanout', 1, (E('signin', 10), E('signin', 5), E('run', 7), E('run', 11))),
            C('same_service_second_tenant', 2, (E('signin', 0), E('run', 1),
              E('signin', 0, tenant=fixtures.OTHER), E('run', 1, tenant=fixtures.OTHER)))]
    else:
        extra = [
            C('two_waf_rows_one_second', 1, (E('waf', 999), E('waf', 10), E('iis', 0))),
            C('one_ms_over_second_boundary', 1, (E('waf', 999), E('waf', 1000), E('iis', 1000))),
            C('multiple_iis_rows_preserved', 1, (E('iis', 1), E('iis', 2), E('waf', 3)))]
    return fixtures.cases(int(rid)) + extra



def references(groups, operations):
    """Model the two additional query columns without changing the existing groups."""
    result = {k: dict(v, TenantKey=k[1], PrincipalKey=k[2], Bucket5m=k[0],
                      OperationRefs=set(), LinkableRows=0) for k, v in groups.items()}
    for t, _, _, _, resource, correlation, tenant, caller, _ in operations:
        ms = base.ms(t.isoformat())
        group = result.get((ms // WIDTH['001'] * WIDTH['001'], tenant, caller))
        if (group and ms > group['FirstSignIn'] and resource and correlation
                and '|' not in resource and '|' not in correlation):
            group['LinkableRows'] += 1
            group['OperationRefs'].add(resource + '|' + correlation)
    return result


def guest_controls():
    group = dict(Bucket5m=0, FirstSignIn=10, FirstRunAfterSignIn=20, LastRun=30,
                 TenantKey='t', PrincipalKey='p', OperationRefs=['vm|op', 'vm|op'])
    row = dict(outcome='success', start_utc=5, process_utc=12, end_utc=20,
               tenant='t', caller='p', sysmon_line=1)

    def check(refs, after, earlier, **overrides):
        source = dict(group, OperationRefs=refs)
        result = contextualize(source, {('vm','op'): dict(row, **overrides)})
        require(all(result[k] == v for k,v in source.items()), 'Original group changed')
        require((result['ProcessesAfterSignIn'], result['ProcessesAtOrBeforeSignIn'])
                == (after, earlier), 'Guest evidence incorrectly attached')

    check(group['OperationRefs'], 1, 0)
    check('vm|op', 0, 1, process_utc=10)
    check('vm|op', 0, 1, process_utc=9)
    check(None, 0, 0)
    check(['vm|', '|op', 'other|op', 'vm|op|other'], 0, 0)
    for edits in [dict(tenant='other'), dict(caller='other'), dict(outcome='failure'),
                  dict(process_utc=4), dict(process_utc=21), dict(end_utc=19), dict(end_utc=300000)]:
        check('vm|op', 0, 0, **edits)
    def operation(t, vm='vm', cid='op'):
        from datetime import datetime, timezone
        return (datetime.fromtimestamp(t/1000, timezone.utc), '', '', '', vm, cid, 't', 'p', '')
    g = (0,'t','p')
    enriched = references({g:group}, [operation(10,'tied'), operation(9,'early'), operation(20),
         operation(20), operation(21,'missing',''), operation(22,'invalid|vm')])[g]
    require(enriched['OperationRefs'] == {'vm|op'} and enriched['LinkableRows'] == 2,
            'Time, invalid key or duplicate handling')
    serialized = dict(group, OperationRefs=json.dumps(['vm|op']))
    entry = dict(row, GuestKey='vm|op')
    for records, expected in [([entry], 1), ([entry, entry], 0)]:
        result = contextualize(serialized, context['index_rows'](records))
        require(len(result['ProcessEvidence']) == expected, 'Serialized or duplicate keys')
    return 15


def guest_replay(filename, provider, runs, groups, observed):
    # Reuse the exact rows already selected for the primary rule.
    numbers = {row[2] for row in runs}
    with gzip.open(filename, 'rb') as f:
        operations = [parse_operation(json.loads(raw), provider == 'Elastic')
                      for i,raw in enumerate(f, 1) if i in numbers]
    require(len(operations) == len(numbers), 'Missing operation')
    inputs = references(groups, operations)
    output = [contextualize(g, observed) for g in inputs.values()]
    evidence = [e for g in output for e in g['ProcessEvidence']]
    require(len({e['operation'] for e in evidence}) == len(evidence), 'Operation used twice')
    totals = dict(linkable_rows=sum(g['LinkableRows'] for g in output),
                  unique_operations=sum(len(g['OperationRefs']) for g in output),
                  groups_with_vm_evidence=sum(bool(g['ProcessEvidence']) for g in output),
                  process_after_first_signin=sum(g['ProcessesAfterSignIn'] for g in output),
                  process_at_or_before_first_signin=sum(g['ProcessesAtOrBeforeSignIn'] for g in output))
    return totals, inputs


def synthetic():
    summary = {}
    expected = {
        'tie_and_prior_run_excluded': {'RunRows': 3, 'RunsAfterSignIn': 1},
        'multiple_signins_no_fanout': {'SignInRows': 2, 'RunRows': 2, 'RunsAfterSignIn': 2},
        'two_waf_rows_one_second': {'WafRows': 2, 'WafSeconds': 1},
        'one_ms_over_second_boundary': {'WafRows': 2, 'WafSeconds': 2},
        'multiple_iis_rows_preserved': {'IISRows': 2, 'WafSeconds': 1}}
    with tempfile.TemporaryDirectory() as tmp:
        for rid in WIDTH:
            cases_seen = cases(rid)
            for case in cases_seen:
                observed = {}
                for provider in ['Azure', 'Elastic']:
                    inputs = []
                    for idx, (src, rows) in enumerate(fixtures.native_rows(int(rid), case, provider).items()):
                        path = base.names(Path(tmp), src, provider)
                        path.parent.mkdir(parents=True, exist_ok=True)
                        with gzip.open(path, 'wt', encoding='utf-8') as f:
                            for rec in rows:
                                print(json.dumps(rec), file=f)
                        inputs.append(list(base.read(Path(tmp), src, provider, idx, rid)))
                    actual = tuned(*inputs, rid)
                    require(len(actual) == case.expected, case.label)
                    if case.label in expected:
                        obj = next(iter(actual.values()))
                        require(all(obj[k] == v for k, v in expected[case.label].items()), case.label)
                    observed[provider] = actual
                require(observed['Azure'] == observed['Elastic'], case.label)
            summary[rid] = dict(scenarios=len(cases_seen), source_shapes=2,
                matched_cases=sum(c.expected > 0 for c in cases_seen),
                benign_cases=sum(c.benign for c in cases_seen),
                benign_matches=[c.label for c in cases_seen if c.benign and c.expected],
                added_cases=[c.label for c in cases_seen[-3:]])
    # One row at close, another exactly at +5 min and the final one 1 ms after.
    # A further bucket's last record arrives beyond the proposed +10 min check.
    left = [(1, ('t', 'a'), 1, 300000, None), (1, ('t', 'b'), 2, 1, None)]
    right = [(2, ('t', 'a'), 3, 600000, None), (3, ('t', 'a'), 4, 600001, None),
             (4, ('t', 'b'), 5, 900001, None)]
    rows = simulation(left, right, '001', tuned(left, right, '001'), (0, 5, 10, 11))
    require([(r['keys'], r['complete_keys']) for r in rows] == [(0, 0), (1, 0), (1, 1), (2, 2)],
            'Ingestion cutoff boundaries')
    summary['rolling_window_controls'] = rolling_controls()
    summary['guest_context_controls'] = guest_controls()
    summary['extra_late_arrival_control'] = 'Passed. One valid key still missing at +10 minutes.'
    return summary


def replay(root):
    from guest_context import observed
    observed_guests = observed(root)
    guest_inputs = {}
    az = {s.split()[-1].lstrip('*'): s.split()[0].lower() for s in
          (root / base.ROOT.parent / 'SHA256SUMS').read_text().splitlines() if s.strip()}
    el = json.loads((root / base.EVENTS / 'manifest.json').read_text())['streams']
    out = dict(verified_files=0, start_inclusive=base.fmt(base.START), end_exclusive=base.fmt(base.END))
    for rid, sources in base.SOURCES.items():
        exercise = {}
        rolling_exercise = {}
        out[rid] = {}
        for provider, streams in sources.items():
            sides = []
            for side, stream in enumerate(streams):
                filename = base.names(root, stream, provider)
                digest = az['law-mizan-soc/' + filename.name] if provider == 'Azure' else el['logs-' + stream + '-mizan']['sha256']
                base.check_sha(filename, digest)
                out['verified_files'] += 1
                sides.append(list(base.read(root, stream, provider, side, rid)))
            data = out[rid][provider] = {}
            for period in ('before', 'run', 'after'):
                left, right = [base.subset(rows, period) for rows in sides]
                groups = tuned(left, right, rid)
                data[period + '_groups'] = len(groups)
                if period != 'run':
                    continue
                exercise[provider] = groups
                if rid == '001':
                    data['run_rows_in_groups'] = sum(v['RunRows'] for v in groups.values())
                    data['runs_after_signin'] = sum(v['RunsAfterSignIn'] for v in groups.values())
                    data['excluded_at_or_before_signin'] = data['run_rows_in_groups'] - data['runs_after_signin']
                    data['vm_context'], guest_inputs[provider] = guest_replay(
                        filename, provider, right, groups, observed_guests)
                    rolling = strict_rolling_runs(left, right)
                    data['strict_rolling_runs'] = len(rolling)
                    data['additional_vs_fixed_bucket_runs'] = len(rolling) - data['runs_after_signin']
                    rolling_exercise[provider] = Counter((row[0], row[1]) for row in rolling)
                else:
                    data['waf_rows_all'] = len(left)
                    data['waf_seconds_all'] = len({(e[1], e[0] // 1000) for e in left})
                    data['waf_rows_in_groups'] = sum(g['WafRows'] for g in groups.values())
                    data['waf_seconds_in_groups'] = sum(g['WafSeconds'] for g in groups.values())
                    data['iis_before_waf'] = sum(g['LastIIS'] < g['FirstWaf'] for g in groups.values())
                if provider == 'Elastic':
                    data['snapshots'] = simulation(left, right, rid, groups)
                    complete = {}
                    for row in left + right:
                        k = key(row, rid)
                        if k in groups:
                            complete[k] = max(complete.get(k, 0), row[3])
                    delays = [t - k[0] - WIDTH[rid] for k, t in complete.items()]
                    data['all_input_delay_from_close_seconds_min_max'] = [min(delays) / 1000, max(delays) / 1000]
                    data['last_input_utc'] = base.fmt(max(complete.values()))
                    data['groups_with_inputs_after_exercise'] = sum(t >= base.END for t in complete.values())
        require(exercise['Azure'] == exercise['Elastic'], rid + ' aggregate mismatch')
        if rid == '001':
            require(guest_inputs['Azure'] == guest_inputs['Elastic'], 'Operation reference mismatch')
            require(out[rid]['Azure']['vm_context'] == out[rid]['Elastic']['vm_context'],
                    'Guest evidence mismatch')
            require(rolling_exercise['Azure'] == rolling_exercise['Elastic'],
                    rid + ' rolling-window export mismatch')
        out[rid]['same_exercise_keys_counts_and_times'] = True
    return out


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--dataset', type=Path)
    opts = parser.parse_args()
    result = {'scope': 'Python replay of tuned semantics. Native and Sigma checks are separate.',
              'synthetic': synthetic()}
    if opts.dataset:
        result['dataset'] = replay(opts.dataset)
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
