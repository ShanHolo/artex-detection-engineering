"""Offline case check for AIR-DS-2026-001 v1.0.0. Do not extract or print log bodies."""
import argparse
from datetime import datetime
import gzip
import hashlib
import json
from pathlib import Path
import re
import zipfile

AUDIT = 'ELK Logs/ELASTIC-LIVE-20261207/events/logs-k8s.audit-mizan.ndjson.gz'
TRIAGE = 'Forensics Triage/Mizan-k8s02-triage-20261207.zip'
PINS = {AUDIT: 'ad1157ca854780eef2c5cb4a7924062af99d8a7023358109b95e0745a9ad4537',
        TRIAGE: 'de908dcd3d37323f566711aee6b9b3186cf136b4ac723ddafc309a0cc4ee581a'}
CHECK = 'pentest-hijack-check'
DEPLOYER = 'system:serviceaccount:payments:deployer'
LOG = 'k8s02/[root]/var/log/'
END = datetime.fromisoformat('2026-12-07T00:05:04Z')


def require(ok, label):
    if not ok:
        raise ValueError(label)


def replay(root):
    for rel, pin in PINS.items():
        with (root / rel).open('rb') as raw:
            require(hashlib.file_digest(raw, 'sha256').hexdigest() == pin, 'Input mismatch')
    bindings, creates, deletes = {}, [], []
    with gzip.open(root / AUDIT) as raw:
        for i, line in enumerate(raw, 1):
            a = json.loads(line)['_source']['k8s']['audit']
            obj = a.get('objectRef', {})
            if (obj.get('namespace') != 'payments' or obj.get('resource') != 'pods'
                    or a['stage'] != 'ResponseComplete'
                    or a.get('annotations', {}).get('authorization.k8s.io/decision') != 'allow'):
                continue
            name, actor = obj.get('name'), a['user']['username']
            event = a['stageTimestamp'], i
            kind = a['verb'], obj.get('subresource'), a['responseStatus'].get('code')
            if kind == ('create', 'binding', 201) and actor == 'system:kube-scheduler':
                key = name, obj['uid']
                require(key not in bindings, 'Ambiguous binding')
                bindings[key] = event
            if name == CHECK and actor == DEPLOYER:
                if kind == ('create', None, 201):
                    creates.append(event)
                if kind == ('delete', None, 200):
                    deletes.append(event)
    checks = []
    uid_rows = sorted((event, uid) for (name, uid), event in bindings.items() if name == CHECK)
    require(len(creates) == len(deletes) == len(uid_rows) == 4, 'Unexpected lifetimes')
    previous = ''
    for (c, ci), ((b, bi), uid), (d, di) in zip(sorted(creates), uid_rows, sorted(deletes), strict=True):
        require(previous < c < b < d and datetime.fromisoformat(d) < END, 'Overlapping lifetimes')
        previous = d
        checks.append(dict(create_utc=c, create_line=ci, binding_line=bi, delete_line=di,
                           pull_error_first_line=None, backoff_first_line=None))
    later = []
    with zipfile.ZipFile(root / TRIAGE) as z:
        with z.open(LOG + 'syslog') as src:
            for i, line in enumerate(src, 1):
                if b'ErrImagePull' not in line and b'ImagePullBackOff' not in line:
                    continue
                for pos, (_, uid) in enumerate(uid_rows):
                    if uid.encode() in line:
                        for marker, key in [(b'ErrImagePull', 'pull_error_first_line'),
                                            (b'ImagePullBackOff', 'backoff_first_line')]:
                            if marker in line and checks[pos][key] is None:
                                checks[pos][key] = i
        # Ignore the second Velociraptor copy of each file.
        logs = [x for x in z.namelist() if x.startswith(LOG + 'pods/payments_') and x.endswith('.log')]
        check_logs = sum(any(uid in x for _, uid in uid_rows) for x in logs)
        for path in logs:
            match = re.fullmatch(r'(settlement-engine-[0-9]+-[a-z0-9]+)_([a-f0-9-]{36})/settle/0.log',
                                 path.removeprefix(LOG + 'pods/payments_'))
            if not match:
                continue
            binding, number = bindings[match.groups()]
            with z.open(path) as raw:
                hit = re.fullmatch(rb'(2026-12-07T[0-9:.]+Z) stdout F HIJACK-MARKER-v2\r?\n?',
                                   raw.readline(256))
            if hit:
                stamp = hit[1].decode()
                require(END < datetime.fromisoformat(binding) < datetime.fromisoformat(stamp),
                        'Unexpected clock order')
                later.append(dict(binding_line=number, binding_utc=binding, first_line_utc=stamp))
    require(len(later) == len({row['binding_line'] for row in later}), 'Duplicate log identity')
    return dict(sha256=PINS, check_uids=len(uid_rows), check_pods=checks,
                retained_check_log_files=check_logs,
                later_distinct_uids_with_first_line_marker=sorted(later, key=lambda x:x['binding_utc']))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dataset', type=Path, required=True)
    print(json.dumps(replay(parser.parse_args().dataset), sort_keys=True, indent=2))
