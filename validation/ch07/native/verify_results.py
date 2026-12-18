"""Verify the stored synthetic native observations without contacting either service."""
from collections import Counter
from datetime import datetime, timedelta
from hashlib import sha256
from pathlib import Path
import json
import re
import runpy

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
KEYS = ['AOF-FOR-%03d' % i for i in range(1, 4)] + ['AOF-COR-013','AOF-COR-014','AOF-COR-015','AOF-COR-016']
def require(value, reason):
    if not value:
        raise ValueError(reason)

def normalized(row):
    x = dict(row)
    if '@timestamp' in x:
        x['TimeGenerated'] = x.pop('@timestamp')
        del x['_index'], x['_id']
    raw = x.get('TimeGenerated')
    require(isinstance(raw, str) and raw, 'Missing timestamp')
    stamp = datetime.fromisoformat(raw.replace('Z', '+00:00'))
    require(stamp.utcoffset() == timedelta(0), 'Time zone')
    x['TimeGenerated'] = stamp.isoformat(timespec='microseconds')
    if 'SourceRecords' in x:
        records = x['SourceRecords']
        if isinstance(records, str):
            records = json.loads(records)
        require(type(records) is list and all(type(v) is str for v in records), 'Source types')
        x['SourceRecords'] = sorted(records)
    return json.dumps(x, sort_keys=True, separators=(',', ':'))

def compare():
    tools = runpy.run_path(str(HERE/'run.py'))
    plan, inputs, queries = tools['prepare'](REPO)
    require(plan == json.loads((HERE/'plan.json').read_text()), 'Changed synthetic plan')
    report = json.loads((HERE/'observed.json').read_text())
    require(sha256((HERE/'plan.json').read_bytes()).hexdigest() == report['plan_sha256'], 'Plan hash')
    require(report['counts'] == plan['counts'], 'Input counts')
    require(report['input_sha256'] == plan['input_sha256'], 'Input hashes')
    files = report['sources']
    required = {'validation/ch07/native/plan.json', 'validation/ch07/native/run.py',
                'validation/engine/native/local_lab.py'}
    for rid in KEYS:
        base = '07-malware-forensic-research/detections' if rid in tools['FOR'] else 'reviews/04'
        required.update(f'{base}/{rid}/{name}' for name in ('sentinel.kql', 'elastic.esql', 'sigma.yml'))
    require(set(files) == required, 'Expected all 24 source files in the native test')
    for file, digest in files.items():
        path = (REPO / file).resolve()
        require(path.is_relative_to(REPO), 'Path outside this checkout')
        require(sha256(path.read_bytes()).hexdigest()==digest, 'Changed input '+file)
    for key in ('kql','esql'):
        engine = report['engines'][key]
        require(engine['file_hashes'] == plan['sha256'], 'Source digests')
        require(set(engine['rules']) == set(KEYS), 'Rules')
    names=set()
    http_keys=[]
    allowed=[]
    for rid in KEYS:
        seen = {}
        for backend in ('kql', 'esql'):
            result = report['engines'][backend]['rules'][rid]
            rows = result['observed']
            wanted = plan['expected'][rid][backend]
            query = queries[rid][backend]
            source = tools['FORENSICS'] if rid in tools['FOR'] else tools['EVIDENCE']
            if backend == 'kql':
                query = inputs[backend][source] + query
            else:
                channel = tools['STREAM'][source]
                idx = report['elastic_indices'][channel]
                names.add(idx)
                require(re.fullmatch('artex-fixture-[0-9a-f]{32}', idx), 'Index name')
                alias = 'logs-' + channel + '-artex' + idx[len('artex-fixture-'):]
                query = query.replace('FROM '+channel+'-*','FROM '+alias)
                if rid in tools['FOR']:
                    wanted = [r | {'_index':idx} for r in wanted]
            require(sha256(query.encode()).hexdigest()==result['executed_sha256'], 'Executed text changed '+rid)
            require(re.fullmatch('[a-f0-9]{64}', result['executed_sha256']), 'Execution digest')
            tools['verify'](result['expected'], wanted)
            tools['verify'](rows, wanted)
            seen[backend] = Counter(normalized(r) for r in rows)
            require(result['match_count']==len(rows)==len(wanted), 'Cardinality')
        require(seen['kql']==seen['esql'], 'Cross-engine difference '+rid)
        for item in report['engines']['kql']['rules'][rid]['observed']:
            if 'Artifact' in item:
                http_keys.append((item['Scope'], item['Device'], item['RecordId']))
                if plan['cases']['forensic'][item['SourceLine']-1].startswith('approved '):
                    allowed.append(rid)
            elif item['LinkId'] == rid+'-approved':
                allowed.append(rid)
        print('PASS', rid, 'Kusto', seen['kql'].total(), 'Elasticsearch', seen['esql'].total())
    require(len(names)==2, 'Expected two fixture indices')
    require(len(http_keys)==len(set(http_keys))==12, 'Unique forensic observations')
    require(allowed==KEYS, 'One labeled authorized match per rule')
    print('PASS unique forensic identities and all seven authorized controls')
    print('PASS all 14 executions and 7 cross-engine comparisons')

if __name__ == '__main__':
    compare()
