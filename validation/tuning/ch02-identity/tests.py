"""Offline Entra candidate enrichment, reconciliation and aggregate-only replay.

Python 3.11+. This module uses no network clients and emits no real event data.
"""
import argparse
from collections import Counter, defaultdict
from datetime import datetime
import gzip
import hashlib
import json
from pathlib import Path
from uuid import UUID

ROLE = '62e90394-69f5-4237-9190-012177145e10'
DIRECT = 'add member to role'
NOTICE = 'add member to role outside of pim (permanent)'
CREATE = 'create application – certificates and secrets management'
UPDATE = 'update application – certificates and secrets management'
LIMIT_MS = 120_000
START = '2026-12-06T18:46:01Z'
STOP = '2026-12-07T00:05:04Z'


def ms(iso):
    t = datetime.fromisoformat(iso)
    if t.tzinfo is None:
        raise ValueError('UTC offset required')
    return int(t.timestamp()) * 1000 + t.microsecond // 1000


def text(s):
    return s.lower() if isinstance(s, str) else ''


def key(v):
    try:
        # Some roles encode property values as JSON strings inside JSON.
        raw = v.strip()
        out = UUID(json.loads(raw) if raw.startswith('"') else raw)
        return str(out) if out.int else None
    except (ValueError, AttributeError, TypeError):
        return None


def resources(x):
    if isinstance(x, str):
        try:
            x = json.loads(x)
        except ValueError:
            return []
    return x if isinstance(x, list) and all(isinstance(e, dict) for e in x) else []


def templates(target, prop):
    return [key(p.get('newValue')) for p in resources(target.get('modifiedProperties'))
            if text(p.get('displayName')) == prop]


def enrich(doc, elastic=False):
    """Use original structured targets, never the positions of flattened arrays."""
    d = doc.get('_source', doc) if elastic else doc
    a = d['azure']['auditlogs'] if elastic else d
    event = d['event'] if elastic else {}
    action = text(event.get('action') if elastic else a.get('OperationName'))
    outcome = text(event.get('outcome') if elastic else a.get('Result'))
    if outcome != 'success' or (action not in (DIRECT, NOTICE)
                                and action.strip() not in (CREATE, UPDATE)):
        return None
    t = resources(a.get('TargetResources'))
    z = {'audit': text(a.get('Id')).strip(), 'corr': text(a.get('CorrelationId')).strip(),
         'tenant': key(a.get('AADTenantId')),
         'time': ms(d['@timestamp'] if elastic else a['TimeGenerated']),
         'ingested': ms(event['ingested']) if event.get('ingested') else None,
         'action': action.strip(), 'result': outcome,
         'sigma': {'OperationName': action, 'Result': outcome,
                   'NormalizedOperationName': action.strip()}}
    if action.strip() in (CREATE, UPDATE):
        app = key(t[0].get('id')) if len(t) == 1 and text(t[0].get('type')) == 'application' else None
        z.update(kind='app', app=app, trimmed=action != action.strip(),
                 baseline=action.strip(' ') in (CREATE, UPDATE))
        z['sigma']['ApplicationObjectId'] = app or ''
        return z
    users = [e for e in t if text(e.get('type')) == 'user']
    roles = [e for e in t if text(e.get('type')) == 'role']
    if action == DIRECT:
        ids = [v for u in users for v in templates(u, 'role.templateid')]
        if ROLE not in ids:
            return None
        z['sigma']['UserRoleTemplateId'] = ROLE
        z['kind'] = 'grant'
    else:
        z['kind'] = 'notice'
        ids = [v for r in roles for v in templates(r, 'templateid')]
        if len(roles) != 1:
            ids = []
    uid = key(users[0].get('id')) if len(users) == 1 else None
    valid = z['tenant'] and uid and ids == [ROLE] and z['audit']
    z['join'] = (z['tenant'], uid, ROLE) if valid else None
    return z


def pair(records):
    """Return unique grant/notice index pairs for one complete bounded replay.

    Retain all other candidates. Duplicate audit IDs disable reconciliation.
    """
    refs = Counter((r['tenant'], r['audit']) for r in records)
    groups = defaultdict(lambda: ([], []))
    for i, z in enumerate(records):
        if z.get('join'):
            groups[z['join']][int(z['kind'] == 'notice')].append(i)
    links = []
    for left, right in groups.values():
        for i in left:
            for j in right:
                if 0 <= records[j]['time'] - records[i]['time'] <= LIMIT_MS:
                    links.append((i, j))
    degree = Counter(k for ij in links for k in ij)
    return [(i, j) for i, j in links if degree[i] == degree[j] == 1
            and all(refs[records[k]['tenant'], records[k]['audit']] == 1 for k in (i, j))]


def summary(rows, elastic):
    notices = sum(r['kind'] == 'notice' for r in rows)
    grants = sum(r['kind'] == 'grant' for r in rows)
    apps = [r for r in rows if r['kind'] == 'app']
    links = pair(rows)
    out = {'004_baseline_notices_retained': notices,
           '004_provisional_grants': grants,
           '004_unique_pairs': len(links),
           '004_unpaired_notices': notices - len(links),
           '004_unpaired_provisionals': grants - len(links),
           '004_review_items_after_reconciliation': grants + notices - len(links),
           '004_different_correlation_ids': sum(bool(rows[i]['corr'] and rows[j]['corr'])
                                                and rows[i]['corr'] != rows[j]['corr']
                                                for i, j in links),
           '005_baseline_matches': sum(r['baseline'] for r in apps),
           '005_matches': len(apps),
           '005_actions': {'create': sum(r['action'] == CREATE for r in apps),
                           'update': sum(r['action'] == UPDATE for r in apps)},
           '005_trimmed': sum(r['trimmed'] for r in apps),
           '005_with_object_id': sum(bool(r['app']) for r in apps),
           '005_distinct_tenant_object_pairs': len({(r['tenant'], r['app']) for r in apps
                                                    if r['tenant'] and r['app']})}
    if elastic:
        out['004_ingestion_lead_seconds_in_grant_order'] = [
            (rows[j]['ingested'] - rows[i]['ingested']) / 1000
            for i, j in sorted(links, key=lambda p: rows[p[0]]['time'])
            if rows[j]['ingested'] is not None and rows[i]['ingested'] is not None]
    return out


def replay(root):
    az = root / 'Azure Logs'
    elk = root / 'ELK Logs/ELASTIC-LIVE-20261207'
    suffix = 'law-mizan-soc/AuditLogs.jsonl.gz'
    digests = {s.split()[-1].removeprefix('*').removeprefix('./'): s.split()[0]
               for s in (az / 'SHA256SUMS').read_text().splitlines() if s.strip()}
    stream = 'logs-azure.auditlogs-mizan'
    dg = json.loads((elk / 'manifest.json').read_text())['streams'][stream]['sha256']
    files = [(az / suffix, digests[suffix]), (elk / 'events' / (stream + '.ndjson.gz'), dg)]
    out = {'start_inclusive': START, 'end_exclusive': STOP, 'verified_sha256': 0}
    fingerprints = []
    start, stop = ms(START), ms(STOP)
    for n, (path, want) in enumerate(files):
        with path.open('rb') as f:
            if hashlib.file_digest(f, 'sha256').hexdigest() != want.lower():
                raise ValueError('Source file checksum mismatch')
        out['verified_sha256'] += 1
        sets = {'before': [], 'exercise': [], 'after': []}
        counts = Counter()
        with gzip.open(path) as src:
            for raw in src:
                doc = json.loads(raw)
                row = doc.get('_source', doc) if n else doc
                a = row['azure']['auditlogs'] if n else row
                when = ms(row['@timestamp'] if n else a['TimeGenerated'])
                phase = 'before' if when < start else 'after' if when >= stop else 'exercise'
                counts[phase] += 1
                r = enrich(doc, bool(n))
                if r:
                    sets[phase].append(r)
        out['Elastic' if n else 'Azure'] = {'rows': dict(counts),
            **{phase: summary(items, bool(n)) for phase, items in sets.items()}}
        fingerprints.append(Counter((z['kind'], z['time'], z['action'], z['tenant'], z['audit'],
                                     z['corr'], z.get('join'), z.get('app')) for z in sets['exercise']))
    if fingerprints[0] != fingerprints[1]:
        raise ValueError('Cross-export mismatch')
    out['same_exercise_events_including_multiplicity'] = True
    return out


def synthetic():
    tenant, user, other, app_id = [str(UUID(int=n)) for n in range(1, 5)]
    u = {'type': 'User', 'id': user}
    grant = dict(u, modifiedProperties=[{'displayName': 'Role.TemplateId',
                                         'newValue': json.dumps(ROLE.upper())}])
    raw_grant = dict(u, modifiedProperties=[{'displayName': 'Role.TemplateId',
                                             'newValue': ROLE.upper()}])
    role = {'type': 'Role', 'modifiedProperties': [{'displayName': 'TemplateId', 'newValue': ROLE}]}
    app = {'type': 'Application', 'id': app_id, 'appId': other}
    cases = [
        ('direct', DIRECT, [grant], 'success', 'grant', None),
        ('direct raw template id', DIRECT, [raw_grant], 'success', 'grant', None),
        ('notice', NOTICE, [role, u], 'success', 'notice', None),
        ('unrelated role', DIRECT, [dict(u, modifiedProperties=[
            {'displayName': 'Role.TemplateId', 'newValue': other}])], 'success', None, None),
        ('different target', DIRECT, [u, dict(grant, type='Group')], 'success', None, None),
        ('name alone', DIRECT, [dict(u, displayName='Global Administrator')], 'success', None, None),
        ('wrong property', DIRECT, [dict(u, modifiedProperties=role['modifiedProperties'])],
         'success', None, None),
        ('incomplete', DIRECT, [], 'success', None, None),
        ('unsuccessful', DIRECT, [grant], 'failure', None, None),
        ('all notices', NOTICE, [], 'success', 'notice', None),
        ('failed notice', NOTICE, [u, role], 'failure', None, None),
        ('rotation', '  ' + UPDATE.upper() + ' ', [app], 'success', 'app', app_id),
        ('creation', CREATE, [app], 'Success', 'app', app_id),
        ('multiple targets', UPDATE, [app, u], 'success', 'app', None),
        ('other type', UPDATE, [u], 'success', 'app', None),
        ('no object', CREATE, [], 'success', 'app', None),
        ('invalid id', CREATE, [dict(app, id='invalid')], 'success', 'app', None),
        ('failed rotation', UPDATE, [app], 'failure', None, None),
        ('other operation', 'update application', [app], 'success', None, None),
    ]
    reference = {}
    for elastic in [False, True]:
        for label, action, targets, result, want, oid in cases:
            a = {'Id': label, 'AADTenantId': tenant, 'CorrelationId': label,
                 'TargetResources': targets if elastic else json.dumps(targets),
                 'OperationName': action, 'TimeGenerated': START, 'Result': result}
            doc = {'_source': {'azure': {'auditlogs': a}, '@timestamp': START,
                               'event': {'action': action, 'outcome': result, 'ingested': START}}}
            z = enrich(doc if elastic else a, elastic)
            if (z or {}).get('kind') != want or (z or {}).get('app') != oid:
                raise ValueError(label)
            if want:
                reference[label] = z
                if z['result'] != 'success' or z['action'] != action.strip().lower():
                    raise ValueError(label)
            if want == 'app' and (z['sigma']['ApplicationObjectId'] != (oid or '') or
                                  z['sigma']['NormalizedOperationName'] != action.strip().lower()):
                raise ValueError(label)
    g, n = reference['direct'], reference['notice']
    if g['sigma']['UserRoleTemplateId'] != ROLE or g['join'] != (tenant, user, ROLE):
        raise ValueError('Mapped role template')
    pairs = [
        ([g, n], [(0, 1)]),
        ([n, g], [(1, 0)]),
        ([g, dict(n, time=g['time'] + LIMIT_MS)], [(0, 1)]),
        ([g, dict(n, time=g['time'] + LIMIT_MS + 1)], []),
        ([g, dict(n, time=g['time'] - 1)], []),
        ([g, dict(n, join=(other, user, ROLE), tenant=other)], []),
        ([g, dict(n, join=(tenant, other, ROLE))], []),
        ([g, dict(n, join=(tenant, user, other))], []),
        ([g, reference['all notices']], []),
        ([g, dict(g, audit='second'), n], []),
        ([g, n, dict(n, audit='second')], []),
        ([g, g, n, dict(g, audit='another')], []),
        ([g, dict(n, audit=g['audit'])], []),
        ([g], []),
        ([n], []),
        ([g, n, dict(g, audit='g2', time=g['time'] + LIMIT_MS + 1),
          dict(n, audit='n2', time=n['time'] + LIMIT_MS + 1)], [(0, 1), (2, 3)]),
    ]
    for index, (rows, expected) in enumerate(pairs):
        if pair(rows) != expected or summary(rows, False)[
                '004_review_items_after_reconciliation'] != len(rows) - len(expected):
            raise ValueError(f'Pairing case {index}')
    return {'event_cases_per_source': len(cases), 'source_shapes': 2,
            'reconciliation_cases': len(pairs), 'passed': True}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dataset', type=Path, help='Root of the extracted exercise')
    args = parser.parse_args()
    report = {'synthetic': synthetic()}
    if args.dataset:
        report['replay'] = replay(args.dataset)
    print(json.dumps(report, indent=2, sort_keys=True))
