"""Reproduce the Windows web evidence for AOF-END-001 through 003. Python 3.11+."""
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path
import argparse
import gzip
import hashlib
import json
import re

START = '2026-12-06T18:46:01Z'
STOP = '2026-12-07T00:05:04Z'
SYSMON = 'logs-windows.sysmon_operational-mizan'
HASHES = {
    'DeviceFileEvents': 'ba13353f3e5aebcc8853da93be3be1a03946415bf7509647233ff710262d1f5b',
    'DeviceProcessEvents': '13d026f47ba798829ba380548649d34e9e896f438e3e57ac5d9213cffd0df8c8',
    'MizanUpload_CL': '9d9ae22693ed162ccfcfd35a8cc60e03f0d07f7f447d49a964dfce058a649f09',
    'W3CIISLog': 'b8b2ab15425f682a0c380d32e9541218c82648be578c8fd76fa336fe1f2e4601',
    SYSMON: 'f4390fb7f6193a42c6275d1910372d2ea89f48b89d89f82e2f483ddacb74d868',
}
SHELLS = ('cmd.exe', 'powershell.exe', 'pwsh.exe')
SUFFIXES = ('.aspx', '.ashx')
BASE = 'c:/inetpub/mizanpay'
PERIODS = ['before', 'during', 'after']


def utc(t):
    dt = datetime.fromisoformat(t)
    if dt.utcoffset() != timedelta():
        raise ValueError('UTC is required')
    return dt


def phase(t):
    return 'before' if utc(t) < utc(START) else 'during' if utc(t) < utc(STOP) else 'after'


def lines(root, table):
    elastic = table == SYSMON
    folder = (root / 'ELK Logs/ELASTIC-LIVE-20261207' if elastic else
              root / 'Azure Logs' / ('defender-xdr/hunting' if table.startswith('Device') else 'law-mizan-soc'))
    manifest = json.loads((folder / 'manifest.json').read_bytes())['streams' if elastic else 'tables'][table]
    path = folder / ('events/' + table + '.ndjson.gz' if elastic else table + '.jsonl.gz')
    with path.open('rb') as f:
        digest = hashlib.file_digest(f, 'sha256').hexdigest()
    if digest != HASHES[table] or digest != manifest['sha256']:
        raise ValueError('Unexpected export ' + table)
    n = 0
    with gzip.open(path) as f:
        for n, line in enumerate(f, 1):
            # In this pinned UTF-8 stream every match mentions the worker or the path.
            if elastic and b'\\u' not in line:
                low = line.lower()
                if not any(token in low for token in (b'uploads', b'w3wp.exe', b'runcommandextension', b'powershell.exe')):
                    continue
            yield n, json.loads(line)
    if n != manifest['docs' if elastic else 'rows']:
        raise ValueError('Row count mismatch ' + table)


def classify(write, worker, name, path):
    iis = worker.lower() == 'w3wp.exe'
    upload = '\\uploads\\' in path.lower() or path.lower().endswith('\\uploads')
    if write:
        return ['001'] if iis and upload and name.lower().endswith(SUFFIXES) else []
    keys = []
    if iis and name.lower() in SHELLS:
        keys.append('002')
    if upload and name.lower().endswith('.exe'):
        keys.append('003')
    return keys


def read(root):
    groups = defaultdict(list)
    for table in ('DeviceFileEvents', 'DeviceProcessEvents', SYSMON):
        sy = table == SYSMON
        for line, obj in lines(root, table):
            if sy:
                s = obj['_source']
                ev, p = s.get('event', {}), s.get('process', {})
                if ev.get('provider') != 'Microsoft-Windows-Sysmon' or ev.get('code') not in ('1', '11'):
                    continue
                write = ev['code'] == '11'
                path = (s.get('file', {}).get('path') if write else p.get('executable')) or ''
                name = path.split('\\')[-1]
                parent = p if write else p.get('parent', {})
                worker = parent.get('name', '')
                # The lab's process.name equals the leaf of the executable for selected starts.
                keys = classify(write, worker, name, path)
                if not write and s['host']['name'].lower() == 'web01':
                    if (worker.lower(), name.lower()) in {
                        ('runcommandextension.exe', 'cmd.exe'), ('cmd.exe', 'powershell.exe')
                    }:
                        keys.append('context')
                if not write and worker.lower() == 'w3wp.exe' and (p.get('name') or '').lower() in SHELLS and '002' not in keys:
                    raise ValueError('Check process path')
                if not keys:
                    continue
                if not write and p['name'].lower() != name.lower():
                    raise ValueError('Inconsistent process name')
                t = s['@timestamp']
                row = dict(time=t, created=t, ingested=ev['ingested'], host=s['host']['name'].lower(),
                           sha256='' if write else p.get('hash', {}).get('sha256', '').lower(),
                           pid=None if write else int(p['pid']), parent_pid=int(parent['pid']),
                           child=p.get('entity_id'), entity=parent.get('entity_id'), record=s['winlog']['record_id'],
                           original='' if write else p.get('pe', {}).get('original_file_name', ''),
                           source_key=(obj['_index'], obj['_id']))
            else:
                write = table == 'DeviceFileEvents'
                if obj.get('ActionType') != ('FileCreated' if write else 'ProcessCreated'):
                    continue
                worker, name, path = obj['InitiatingProcessFileName'], obj['FileName'], obj['FolderPath']
                keys = classify(write, worker, name, path)
                if (not write and worker.lower() == 'cmd.exe' and name.lower() == 'powershell.exe'
                        and obj.get('InitiatingProcessParentFileName', '').lower() == 'runcommandextension.exe'
                        and obj['DeviceName'].lower().split('.')[0] == 'web01'):
                    keys.append('context')
                if not keys:
                    continue
                t = obj['Timestamp']
                if t != obj['TimeGenerated']:
                    raise ValueError('Review the Defender clocks')
                if not path.lower().endswith('\\' + name.lower()):
                    path = path.rstrip('\\') + '\\' + name
                row = dict(time=t, created=t if write else obj['ProcessCreationTime'],
                           host=obj['DeviceName'].lower(), sha256=(obj.get('SHA256') or '').lower(),
                           pid=None if write else int(obj['ProcessId']), parent_pid=int(obj['InitiatingProcessId']),
                           child=obj.get('ProcessUniqueId'), entity=obj.get('InitiatingProcessUniqueId'), record=obj['ReportId'],
                           original=obj.get('ProcessVersionInfoOriginalFileName', ''),
                           source_key=(obj['DeviceName'], t, obj['ReportId']))
            row.update(line=line, parent=worker.lower(), path=path.lower().replace('\\', '/'), name=name.lower())
            for key in keys:
                groups[('Sysmon' if sy else 'Defender', key, phase(t))].append(row)
    for key, rows in groups.items():
        rows.sort(key=lambda r: (utc(r['time']), r['line']))
        if len(set(r['source_key'] for r in rows)) != len(rows):
            raise ValueError('Duplicate source IDs ' + str(key))
    return groups


def portal(root, files, sysfiles):
    """Use only the one verified host and site root, never a basename join."""
    uploads, requests = defaultdict(list), defaultdict(list)
    for i, r in lines(root, 'MizanUpload_CL'):
        if (phase(r['TimeGenerated']) == 'during' and r['Decision'] == 'accepted'
                and r['Computer'].lower() == 'web01.corp.mizanchain.com'
                and r['SavedPath'].lower().endswith(SUFFIXES)):
            uploads[BASE + r['SavedPath'].lower()].append((i, r['TimeGenerated'], r['Sha256'].lower()))
    for i, w in lines(root, 'W3CIISLog'):
        path = (w.get('csUriStem') or '').lower()
        if (w['csMethod'].upper() == 'POST' and str(w['scStatus']) == '200'
                and '/uploads/' in path and path.endswith(SUFFIXES) and phase(w['TimeGenerated']) == 'during'):
            if (w['Computer'].lower(), w['sSiteName'].lower()) != ('web01.corp.mizanchain.com', 'mizanpay'):
                raise ValueError('Check site mapping')
            requests[BASE + path].append((w['TimeGenerated'], i))
    if not set(requests) <= set(uploads):
        raise ValueError('Request without upload')
    matched = []
    for path in sorted(requests):
        app = sorted(uploads[path], key=lambda x: utc(x[1]))
        dd = [r for r in files if r['path'] == path]
        ss = [r for r in sysfiles if r['path'] == path]
        t, i = min(requests[path], key=lambda x: utc(x[0]))
        if not dd or not ss or not all(utc(r['time']) < utc(t) for r in [dd[0], ss[0]]):
            raise ValueError('Check order of file and HTTP records')
        if not all(re.fullmatch('[a-f0-9]{64}', x[2]) for x in app):
            raise ValueError('Unexpected digest')
        matched.append(dict(file=path.split('/')[-1], successful_posts=len(requests[path]),
                            first_post=t, iis_line=i, upload_lines=[r[0] for r in app],
                            distinct_upload_digests=len(set(r[2] for r in app)),
                            upload_digest_prefixes=[r[2][:12] for r in app],
                            defender_file_lines=[r['line'] for r in dd],
                            defender_hash_seen_in_app=all(r['sha256'] in {a[2] for a in app} for r in dd),
                            sysmon_file_lines=[r['line'] for r in ss],
                            first_sysmon_create=ss[0]['time'], first_sysmon_ingest=ss[0]['ingested']))
    return {'accepted_uploads': sum(map(len, uploads.values())), 'accepted_paths': len(uploads),
            'http_200_posts': sum(map(len, requests.values())), 'paths': matched}


def process_pairs(defender, sysmon):
    def identity(r):
        return r['host'].split('.')[0], r['path'], r['pid'], r['parent_pid'], r['sha256']
    pairs = []
    for d in defender:
        matches = [s for s in sysmon if identity(d) == identity(s)
                   and abs(utc(d['created']) - utc(s['created'])) <= timedelta(milliseconds=5)]
        if len(matches) != 1 or not d['sha256']:
            raise ValueError('Review process pairing')
        pairs.append((d, matches[0]))
    if len(set(s['line'] for _, s in pairs)) != len(pairs):
        raise ValueError('Not a one-to-one pairing')
    return pairs


def lineage(r, candidates):
    return [p for p in candidates if p['host'] == r['host'] and p['child'] and p['child'] == r['entity']
            and p['pid'] == r['parent_pid'] and utc(p['created']) < utc(r['created'])]


def example(r):
    return {k: r[k] for k in ('line', 'created', 'name', 'pid', 'parent', 'parent_pid', 'ingested') if k in r}


def report(root, groups):
    def rows(src, rid):
        return groups[src, rid, 'during']
    d1, d2, d3, dx = [rows('Defender', k) for k in ('001','002','003','context')]
    s1, s2, s3, sx = [rows('Sysmon', k) for k in ('001','002','003','context')]
    for rows_, source in [(d1+d2+d3, 'web01.corp.mizanchain.com'), (s1+s2+s3, 'web01')]:
        if {x['host'] for x in rows_} != {source}:
            raise ValueError('Unexpected device')
    counts = {}
    for key in ('001', '002', '003'):
        counts[key] = {}
        for source in ('Defender', 'Sysmon'):
            selection = rows(source, key)
            counts[key][source] = {p: len(groups[source, key, p]) for p in PERIODS}
            counts[key][source]['distinct_paths'] = len({r['path'] for r in selection})
            if source == 'Sysmon':
                lags = sorted(round((utc(r['ingested']) - utc(r['time'])).total_seconds()*1000) for r in selection)
                counts[key][source]['ingest_ms_min_max'] = [min(lags), max(lags)]
    for cohort in (d1+d2, s1+s2):
        if len({r['entity'] for r in cohort}) != 1 or not cohort[0]['entity']:
            raise ValueError('Check worker identities')
    shell_pairs = process_pairs(d2, s2)
    binary_pairs = process_pairs(d3, s3)
    digests, ancestry, chains = {}, Counter(), []
    for d, s in binary_pairs:
        if s['original'] != d['original'] or not re.fullmatch('[a-f0-9]{64}', d['sha256']):
            raise ValueError('Check executable metadata')
        key = s['sha256']
        entry = digests.setdefault(key, dict(name=s['name'], original_name=s['original'] or None,
                                             first_defender_line=d['line'], first_sysmon_line=s['line'], starts=0))
        if (entry['name'], entry['original_name']) != (s['name'], s['original'] or None):
            raise ValueError('Conflicting metadata')
        entry['starts'] += 1
        if lineage(s, s2):
            ancestry['direct_child_of_iis_interpreter'] += 1
        elif lineage(s, sx):
            parent, = lineage(s, sx)
            cmd = lineage(parent, sx)
            if cmd and cmd[0]['parent'] == 'runcommandextension.exe':
                root_cmd, = cmd
                dp, = lineage(d, dx)
                if (dp['pid'] != parent['pid'] or dp['parent_pid'] != root_cmd['pid']
                        or abs(utc(dp['created']) - utc(parent['created'])) > timedelta(milliseconds=5)):
                    raise ValueError('Check parent identity')
                ancestry['run_command_descendant'] += 1
                chains.append({'sysmon': [example(r) for r in (root_cmd,parent,s)],
                               'defender': [example(r) for r in (dp,d)], 'sha256': key})
            else:
                ancestry['other'] += 1
        else:
            ancestry['other'] += 1
    if {r['path'] for r in d1} != {r['path'] for r in s1}:
        raise ValueError('File paths differ between sensors')
    return dict(start_inclusive=START, end_exclusive=STOP, compressed_sha256=HASHES,
                counts=counts, portal=portal(root,d1,s1),
                interpreter_pairs=len(shell_pairs), executable_pairs=len(binary_pairs),
                first_shell={'defender':example(d2[0]),'sysmon':example(s2[0])},
                shells_by_name={src:dict(Counter(r['name'] for r in rows(src,'002'))) for src in ('Defender','Sysmon')},
                executable_metadata=digests, sysmon_ancestry=dict(ancestry), linked_processes=chains)


if __name__ == '__main__':
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument('--dataset', type=Path, required=True)
    root = args.parse_args().dataset
    print(json.dumps(report(root, read(root)), sort_keys=True, indent=2))
