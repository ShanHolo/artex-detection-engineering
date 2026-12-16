"""Reproduce the two ordered-correlation batches. Offline unless explicitly requested."""
import argparse
from contextlib import closing
from hashlib import sha256
import json
from operator import itemgetter
from pathlib import Path
import sys
from unittest.mock import patch
from uuid import uuid4

sys.dont_write_bytecode = True
from cases import cases
from ordered import KEYS, Lab

VALIDATION = Path(__file__).resolve().parents[2]
REVIEW = VALIDATION / 'review'
sys.path.insert(0, str(REVIEW))
from catalog import CATALOG, span
from check import projections, relational, require
from native import run as native
from run import contract, correlate

DIGEST = 'f2aa69c3a6655ed657c138e501479d9b05712a1fee6045b2e8c268145dd20720'
order = itemgetter(*KEYS)


def project(matches, stages):
    output = []
    for group, (times, refs) in matches.items():
        row = dict(zip(KEYS, group, strict=True))
        row.update({s.capitalize()+'Ms': t for s, t in zip(stages, times, strict=True)})
        row.update(TimeGenerated=times[-1], SourceRecords=sorted(refs))
        output.append(row)
    return sorted(output, key=order)


def compare(db, rows, spec, plan, label):
    db.load(rows)
    strict = db.run(plan)
    require(strict == correlate(rows, spec), label+' key, stage clock or source mismatch')
    clocks = {key: times for key, (times, _) in strict.items()}
    require(clocks == relational(rows, spec), label+' conditional aggregation mismatch')
    loose = db.run(plan, strict=False)
    require(set(strict) <= loose, label+' sequence-only comparison missed a strict group')
    return project(strict, plan[1]), len(loose - set(strict))


def typed_rows(rows):
    # Kusto strings represent a missing value with the empty string.
    return [{k: ('' if v is None and k != 'EventMs' else v) for k, v in r.items()} for r in rows]


def offline(db):
    frozen, _, _, queries = native.prepare()
    require(json.dumps(frozen, indent=2)+'\n' == (REVIEW/'native/plan.json').read_text(),
            'Review 01 plan changed')
    batch, _ = native.fixtures()
    rows, expected, verdicts = [], {}, {}
    total = added = 0
    for number in CATALOG:
        projections(number)  # checks the three file hashes and the authored query contracts
        rid = 'AOF-COR-'+number
        spec = contract(number)  # resolves named selections and order from sigma.yml
        plan = spec[0], spec[1], span(spec[2])
        actual, extras = compare(db, batch, spec, plan, rid)
        require(actual == sorted(frozen['expected'][rid], key=order), rid+' base mismatch')
        expected[rid], verdicts[rid] = [], {}
        for i, (name, events, count) in enumerate(cases(plan)):
            hits, extra = compare(db, events, spec, plan, rid+' '+name)
            require(len(hits) == count, rid+' verdict '+name)
            extras += extra
            # Keep unrelated test cases separate in the shared engine batch.
            prefix = f'{number}-{i:02d}-'
            local = []
            for event in events:
                item = event.copy()
                for key in (*KEYS, 'RecordId'):
                    if item[key]:
                        item[key] = prefix + item[key]
                local.append(item)
            rows.extend(local)
            verdicts[rid][prefix+name] = count
            expected[rid].extend(project(correlate(local, spec), plan[1]))
        expected[rid].sort(key=order)
        checks = len(frozen['cases_per_rule']) + len(verdicts[rid])
        total += checks
        added += extras
        print(f'{rid}  {checks} passed, {extras} extra groups under sequence-only comparison')
    for rid, wanted in expected.items():
        spec = contract(rid[-3:])
        plan = spec[0], spec[1], span(spec[2])
        for inputs in (rows, typed_rows(rows)):
            actual, _ = compare(db, inputs, spec, plan, rid+' shared batch')
            require(actual == wanted, rid+' shared batch mismatch')
    bundle = dict(rows=rows, expected=expected, verdicts=verdicts)
    data = json.dumps(bundle, separators=(',', ':'), sort_keys=True).encode()+b'\n'
    require(sha256(data).hexdigest() == DIGEST, 'Additional synthetic batch changed')
    require((total, added) == (291, 82), 'Unexpected comparison counts')
    print(f'PASS {total} offline cases, {added} extra groups in the diagnostic profile')
    print('Additional batch SHA-256', DIGEST)
    # Use the same field order as the hashed batch in the Elastic bulk payload.
    return json.loads(data), queries


def run_extra(lab, engine, bundle, queries):
    rows = bundle['rows']
    if engine == 'kql':
        decl, _ = native.inputs(typed_rows(rows))
        require(decl.count('null') == sum(r['EventMs'] is None for r in rows), 'Unexpected nulls')
        decl = decl.replace('null', 'long(null)')
        lab.prepare({native.TABLE: decl}, {native.TABLE: len(rows)})
    else:
        _, payload = native.inputs(rows)
        stream = 'artex-extra-'+uuid4().hex
        lab.prepare({stream: payload}, {stream: len(rows)})
        alias, = lab.owned
        require(alias.startswith('logs-'+stream+'-artex'), 'Unexpected alias')
    for rid, variants in queries.items():
        query = variants[engine]
        if engine == 'kql':
            query = decl + query
        else:
            query = query.replace('FROM artex-evidence-*', 'FROM '+alias)
        # Repeated link IDs within one scenario can belong to distinct devices.
        key = itemgetter('LinkId', 'Scope', 'Device')
        observed = sorted(lab.query(query), key=key)
        native.verify(observed, sorted(bundle['expected'][rid], key=key))
        print(f'PASS {engine} {rid}  {len(observed)} groups')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--engine', choices=('kql', 'esql'))
    parser.add_argument('--confirm-disposable', action='store_true')
    args = parser.parse_args()
    if bool(args.engine) != args.confirm_disposable:
        parser.error('Use --engine with --confirm-disposable only for a fresh isolated lab')
    with patch('socket.socket', side_effect=AssertionError('Offline test')), closing(Lab()) as db:
        bundle, queries = offline(db)
    if args.engine:
        sys.path.insert(0, str(VALIDATION/'engine/native'))
        from local_lab import Elastic, Kusto
        lab = Kusto() if args.engine == 'kql' else Elastic()
        run_extra(lab, args.engine, bundle, queries)


if __name__ == '__main__':
    main()
