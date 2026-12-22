"""Review 05. Validate Sigma schemas, parse collections and capture stock conversions offline."""
import argparse
from collections import defaultdict
from hashlib import sha256
from importlib.metadata import version
import json
from pathlib import Path
import sys
import tempfile
from uuid import UUID

from jsonschema import Draft202012Validator, FormatChecker
import yaml

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
SCHEMA_COMMIT = 'ba9251aa834b11a70dbf80836b453dba99c5159e'
SCHEMAS = {
    'sigma-detection-rule-schema.json': 'eb95ddb1bc2503145a6e84511e38990f74fe9a843067065a23d3763457fb2d95',
    'sigma-correlation-rules-schema.json': '201f72a10b8fa89ba2546b963d13d810a7855c8249acb1004cba08630c780350',
}
PINS = {
    'pysigma': '1.1.0', 'pysigma-backend-kusto': '1.0.1',
    'pysigma-backend-elasticsearch': '2.0.3', 'PyYAML': '6.0.5', 'jsonschema': '4.26.0',
}
GROUP = ['Scope', 'Device', 'LinkId']
CONTRACT = {
    '017': ('dcrepl', ['command', 'process', 'replication'], 120),
    '018': ('cert', ['issued', 'ticket'], 3600),
    '019': ('appkey', ['added', 'used'], 3600),
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def offline(event, args):
    if event in {'socket.connect', 'socket.getaddrinfo', 'socket.sendto'}:
        raise PermissionError('Network calls disabled for this verifier')


class UniqueLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        result = super().construct_mapping(node, deep)
        require(len(result) == len(node.value), 'Duplicate YAML key')
        return result


def validators(directory):
    output = {}
    for name, fingerprint in SCHEMAS.items():
        raw = (directory / name).read_bytes()
        require(sha256(raw).hexdigest() == fingerprint, 'Schema digest mismatch for ' + name)
        schema = json.loads(raw)
        Draft202012Validator.check_schema(schema)
        output[name] = Draft202012Validator(schema, format_checker=FormatChecker())
    return output


def prior_ids():
    seen = set()
    files = 0
    for path in sorted([*REPO.glob('0*-*/detections/**/sigma.yml'), *REPO.glob('reviews/*/**/sigma.yml')]):
        if path.is_relative_to(REPO / 'reviews/05'):
            continue
        files += 1
        for doc in yaml.load_all(path.read_bytes(), Loader=UniqueLoader):
            uid = UUID(doc['id'])
            require(uid not in seen, 'Duplicate existing UUID ' + str(uid))
            seen.add(uid)
    return seen, files


def convert(backend, text, collection):
    parsed = collection.from_yaml(text)
    try:
        queries = backend().convert(parsed)
    except NotImplementedError as exc:
        return {'result': 'unsupported', 'exception': type(exc).__name__, 'reason': str(exc).split(' (while')[0]}
    require(queries and all(isinstance(q, str) and q.strip() for q in queries), 'Empty converter output')
    return {'result': 'generated', 'queries': queries}


def model(number, names, generated, fixture):
    """Explain one specific ES|QL converter output. Refuse an unfamiliar query shape."""
    stream, stages, seconds = CONTRACT[number]
    conditions = [f'Stream=="{stream}" and Stage=="{stage}"' for stage in stages]
    predicate = ' or '.join(f'({expr})' for expr in conditions)
    cases = ', '.join(f'{expr}, "{name}"' for expr, name in zip(conditions, names, strict=True))
    expected_text = (
        f'from * metadata _id, _index, _version | where {predicate}\n'
        f'| eval event_type=case({cases})\n'
        f'| eval timebucket=date_trunc({seconds}seconds, @timestamp) '
        '| stats event_type_count=count_distinct(event_type) by timebucket, Scope, Device, LinkId\n'
        f'| where event_type_count >= {len(stages)}'
    )
    require(generated == [expected_text], 'Unexpected converter shape. Review the bucket model.')
    # This is a counterexample model, independent of Elasticsearch. Assume one source,
    # scalar keyword fields, @timestamp = EventMs, and exact counts of the 2–3 stages.
    groups = defaultdict(set)
    for row in fixture['rows']:
        if row['Stream'] == stream and row['Stage'] in stages:
            key = tuple(row[k] for k in GROUP)
            groups[key, row['EventMs'] // (seconds * 1000)].add(row['Stage'])
    observed = {key for (key, _), distinct in groups.items() if len(distinct) >= len(stages)}
    expected = set(map(tuple, fixture['expected'][number]))
    return dict(expected_groups=len(expected), modeled_groups=len(observed),
                shared=len(observed & expected), extra=sorted(map(list, observed - expected)),
                missed=sorted(map(list, expected - observed)))


def verify(schemas, work):
    for package, pin in PINS.items():
        require(version(package) == pin, 'Install ' + package + '==' + pin)
    from sigma.data import mitre_attack
    local = work / 'offline.json'
    local.write_text('{"objects":[]}', encoding='utf-8')
    mitre_attack.set_cache_dir(str(work / 'cache'))
    mitre_attack.set_url(str(local))
    from sigma.collection import SigmaCollection
    from sigma.backends.kusto import KustoBackend
    from sigma.backends.elasticsearch import ESQLBackend

    backends = {'kusto': KustoBackend, 'esql': ESQLBackend}
    schema = validators(schemas)
    seen, old_files = prior_ids()
    old_count = len(seen)
    raw = (HERE.parent / 'fixtures.json').read_bytes()
    fixture = json.loads(raw)
    require(len(fixture['rows']) == 208, 'Review the fixture revision')
    report = {
        'scope': 'Stock pySigma converters without pipelines. Conversion and Python model only. No SIEM execution.',
        'versions': {p: version(p) for p in PINS}, 'schema_commit': SCHEMA_COMMIT, 'schema_sha256': SCHEMAS,
        'other_sigma_files': old_files, 'other_uuids': old_count,
        'fixture_sha256': sha256(raw).hexdigest(), 'synthetic_rows': len(fixture['rows']),
        'esql_model': 'One source, scalar keywords, UTC @timestamp equal to EventMs, exact small distinct counts.',
        'rules': {},
    }
    names_seen = set()
    for number, (stream, stages, seconds) in CONTRACT.items():
        rid = 'AOF-COR-' + number
        path = REPO / 'reviews/05' / rid / 'sigma.yml'
        content = path.read_bytes()
        text = content.decode('utf-8')
        docs = list(yaml.load_all(text, Loader=UniqueLoader))
        require(len(docs) == len(stages) + 1, rid + ' document count')
        for doc in docs:
            kind = 'correlation-rules' if 'correlation' in doc else 'detection-rule'
            schema[f'sigma-{kind}-schema.json'].validate(doc)
            uid = UUID(doc['id'])
            require(uid not in seen, 'Duplicate UUID ' + str(uid))
            seen.add(uid)
        names = [doc['name'] for doc in docs[:-1]]
        require(len(set(names)) == len(names) and not names_seen.intersection(names), 'Duplicate selector name')
        names_seen.update(names)
        require(docs[-1]['correlation'] == {'type': 'temporal', 'rules': names, 'group-by': GROUP,
                                            'timespan': f'{seconds}s'}, rid + ' correlation contract')
        SigmaCollection.from_yaml(text)
        conversions = {key: convert(cls, text, SigmaCollection) for key, cls in backends.items()}
        require(conversions['kusto']['result'] == 'unsupported', 'Review Kusto correlation support')
        require(conversions['esql']['result'] == 'generated', 'ES|QL correlation missing')
        selectors = {}
        for stage, doc in zip(stages, docs[:-1], strict=True):
            require(doc['logsource'] == {'product': 'artex', 'service': 'evidence'}
                    and doc['fields'] == [*GROUP, 'RecordId', 'EventMs']
                    and doc['detection'] == {'selection': {'Stream': stream, 'Stage': stage},
                                             'condition': 'selection'}, rid + ' evidence contract')
            source = yaml.safe_dump(doc, sort_keys=False)
            result = {key: convert(cls, source, SigmaCollection) for key, cls in backends.items()}
            require(result['kusto'].get('queries') == [f'Stream =~ "{stream}" and Stage =~ "{stage}"'],
                    'Unexpected Kusto selector')
            require(result['esql'].get('queries') == [
                f'from * metadata _id, _index, _version | where Stream=="{stream}" and Stage=="{stage}"'
            ], 'Unexpected ES|QL selector')
            # The exact predicate assertions above pin each backend's comparison
            # operator. Compare matched row positions, preserving duplicate inputs.
            def positions(selection, casefold=False):
                def normalize(value):
                    return value.casefold() if casefold else value
                return [i for i, row in enumerate(fixture['rows'])
                        if all(normalize(row[k]) == normalize(v) for k, v in selection.items())]

            reference = positions(doc['detection']['selection'])
            literal = {'Stream': stream, 'Stage': stage}
            kusto = positions(literal, casefold=True)
            esql = positions(literal)
            require(reference and reference == kusto == esql, 'Unexpected selector row set')
            result['modeled_selector'] = {
                'input_rows': len(fixture['rows']), 'reference_rows': len(reference),
                'kusto_rows': len(kusto), 'esql_rows': len(esql), 'same_row_positions': True,
                'zero_based_positions_sha256': sha256(json.dumps(reference).encode()).hexdigest(),
            }
            selectors[doc['name']] = result
        report['rules'][rid] = dict(sha256=sha256(content).hexdigest(), documents=len(docs),
                                    schema='pass', parse='pass', correlation=conversions, selectors=selectors,
                                    modeled_esql=model(number, names, conversions['esql']['queries'], fixture))
    report['unique_documents'] = len(seen) - old_count
    require(report['unique_documents'] == 10 and len(names_seen) == 7, 'Missing documents')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--schemas', type=Path, required=True)
    parser.add_argument('--write', action='store_true', help='Regenerate the local Sigma report')
    args = parser.parse_args()
    sys.addaudithook(offline)
    with tempfile.TemporaryDirectory() as work:
        result = verify(args.schemas, Path(work))
    saved = HERE / 'sigma-results.json'
    if args.write:
        saved.write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    else:
        require(json.loads(saved.read_bytes()) == result, 'Saved Sigma report differs')
    print('PASS 10 documents. Seven selectors per backend. ES|QL emitted 3 correlations. Kusto unsupported.')


if __name__ == '__main__':
    main()
