"""Run Kusto semantic checks and the version-pinned ES|QL grammar offline."""
from argparse import ArgumentParser
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[3]
HOME = Path(__file__).resolve().parent
VALIDATION = ROOT/'validation'
TABLE = 'ArtexEvidence_CL'
GROUP = ['Scope','Device','LinkId']


def main():
    parser = ArgumentParser()
    parser.add_argument('--esql-cache', required=True, type=Path)
    parser.add_argument('--java', default='java')
    args = parser.parse_args()
    render = runpy.run_path(str(HOME/'render.py'))
    folders = [ROOT/'reviews/05'/('AOF-COR-'+n) for n in render['PROFILE']]
    model = json.loads((HOME/'rendered.json').read_text())
    columns = {s:'string' for s in GROUP+['RecordId','Stream','Stage']}
    columns['EventMs'] = 'long'
    schema = dict(schemas={TABLE:columns}, keys={TABLE:GROUP},
                  inputs={folder.name:TABLE for folder in folders})
    tool = VALIDATION/'ch07/engine/verify-kql.cjs'
    kql = json.loads(subprocess.check_output(
        ['node',tool,*[f/'sentinel.kql' for f in folders]], text=True, input=json.dumps(schema)))
    for folder in folders:
        for name, saved in model[folder.name].items():
            if hashlib.sha256((folder/name).read_bytes()).hexdigest() != saved:
                raise ValueError('Hash mismatch '+name)
        order = render['read_rule'](folder.name[-3:],(folder/'sigma.yml').read_bytes())[1]
        required = {k:'string' for k in GROUP}
        required.update({s.title()+'Ms':'long' for s in order})
        required.update(TimeGenerated='datetime', SourceRecords='dynamic')
        if kql['outputs'][folder.name] != required:
            raise ValueError('Wrong Kusto output columns or types')
    parse = runpy.run_path(str(VALIDATION/'ch05/engine/verify.py'))['parse_esql']
    with tempfile.TemporaryDirectory() as work:
        parse(ROOT, folders, args.esql_cache.resolve(), args.java, Path(work))
    report = dict(sha256=model, kusto=kql, esql=dict(grammar='9.6.0',
        accepted=[f.name for f in folders], malformed_where_rejected=True))
    data = json.dumps(report,indent=2,sort_keys=True)+'\n'
    if (HOME/'languages.json').exists():
        if (HOME/'languages.json').read_text()!=data:
            raise ValueError('Check saved language results')
        print('Verified KQL types, ES|QL grammar and negative controls.')
    else:
        (HOME/'languages.json').write_text(data)


if __name__ == '__main__':
    main()
