"""Verify the chapter offline. Add --dataset for a fresh replay of seven compressed exports."""
import argparse
import csv
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
CHAPTER = REPO / '05-endpoint-detection'


def require(value, message):
    if not value:
        raise ValueError(message)


def verify(script, output, *args):
    raw = subprocess.check_output([sys.executable, '-B', script, *args], cwd=REPO)
    require(json.loads(raw) == json.loads(output.read_bytes()), 'Report changed: ' + output.name)
    print('PASS', output.relative_to(REPO), flush=True)


def inventory(web):
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator='\n')
    writer.writerow(['sha256', 'observed_name_lowercase', 'reported_original_name', 'paired_starts',
                     'first_defender_line', 'first_sysmon_line'])
    for sha, r in sorted(web['executable_metadata'].items()):
        writer.writerow([sha, r['name'], r['original_name'], r['starts'],
                         r['first_defender_line'], r['first_sysmon_line']])
    return buf.getvalue()


def check():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dataset', type=Path)
    opt = parser.parse_args()
    require(not sys.flags.optimize, 'Enable Python assertions')
    tests = json.loads((HERE / 'tests-results.json').read_bytes())['rules']
    k = json.loads((HERE / 'engine/kql-results.json').read_bytes())['queries']
    es = {Path(q['path']).parent.name: q for q in json.loads(
        (HERE / 'engine/esql-results.json').read_bytes())['queries']}
    sigma = json.loads((HERE / 'engine/sigma-results.json').read_bytes())['files']
    ids = {f'AOF-END-{i:03d}' for i in range(1, 6)}
    require(set(tests) == set(k) == set(es) == set(sigma) == ids, 'Incomplete results')
    for rid in sorted(ids):
        require(k[rid]['timeGeneratedType'] == 'datetime' and k[rid]['matchingOutputTypes']
                and not k[rid]['diagnostics'] and not k[rid]['fallbackDiagnostics'], rid)
        require(es[rid]['syntax_errors'] == 0 and sigma[rid]['parse'] == sigma[rid]['schema'] == 'pass', rid)
        for name, result in [('sentinel.kql', k), ('elastic.esql', es), ('sigma.yml', sigma)]:
            data = (CHAPTER / 'detections' / rid / name).read_bytes()
            require(hashlib.sha256(data).hexdigest() == result[rid]['sha256'] == tests[rid][name]['sha256'], rid)
    print('PASS 15 rule hashes and saved language checks', flush=True)
    verify(HERE / 'tests.py', HERE / 'tests-results.json')
    verify(HERE / 'native/run.py', HERE / 'native/plan.json', '--dry-run')
    for script in [HERE / 'native/check.py', HERE.parent / 'engine/native/check_guards.py']:
        subprocess.run([sys.executable, '-B', script], cwd=REPO, check=True)
    web = json.loads((CHAPTER / 'replay-results.json').read_bytes())
    guest = json.loads((HERE / 'guest-results.json').read_bytes())
    require(inventory(web) == (CHAPTER / 'observed-sha256.csv').read_text(), 'Digest list drift')
    starts = {c['sysmon'][0]['line']: c for c in web['linked_processes']}
    failures = guest['exercise']['azure']['failures_with_process']
    overlap = [x for x in failures if x['sysmon_line'] in starts]
    require(len(overlap) == 1, 'Check failure overlap')
    fail = overlap[0]
    chain = starts[fail['sysmon_line']]
    require(chain['defender'][0]['line'] == fail['defender_descendant_line']
            and chain['sysmon'][0]['created'] == fail['process_utc']
            and fail['start_utc'] < chain['sysmon'][-1]['created'] < fail['result_utc'], 'Timeline mismatch')
    print('PASS observed hashes and guest timeline', flush=True)
    if opt.dataset:
        for folder, script, name in [(CHAPTER, 'replay', 'replay'), (HERE, 'guest', 'guest'), (HERE, 'linux', 'linux')]:
            verify(folder / (script + '.py'), folder / (name + '-results.json'),
                   '--dataset', str(opt.dataset.resolve()))
    print('Replay:', 'matched stored aggregates' if opt.dataset else 'skipped')
    print('Native engines and alert delivery were not exercised.')


if __name__ == '__main__':
    check()
