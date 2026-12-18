"""Independent, local selection checks for Chapter 07. Requires Python 3.11+ and PyYAML."""
import argparse
from collections import Counter
from datetime import datetime, timedelta
import json
from pathlib import Path
import re
import runpy
import sys

import yaml

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
RULES = HERE.parents[1] / '07-malware-forensic-research/detections'
IDS = tuple(f'AOF-FOR-{i:03d}' for i in range(1, 4))
TAGS = ('Artifact', 'Location', 'ItemKind', 'ContentClass', 'State')
IDENTITY = ('Scope', 'Device', 'RecordId', 'Reference')
COLUMNS = set(TAGS + IDENTITY + ('SourceLine', 'TimeGenerated'))
OUTPUT = 'TimeGenerated, Scope, Device, RecordId, Artifact, Reference, SourceLine'


def check(ok, label):
    if not ok:
        raise ValueError(label)


def canonical(row):
    """The source adapter is required for all three formats, especially Sigma."""
    if type(row) is not dict or set(row) != COLUMNS:
        return False
    if not all(type(row[k]) is str and row[k].strip() and row[k] == row[k].strip()
               for k in IDENTITY + TAGS):
        return False
    if any(row[k] != row[k].casefold() for k in TAGS):
        return False
    if type(row['SourceLine']) is not int or not 0 < row['SourceLine'] < 2**63:
        return False
    try:
        return datetime.fromisoformat(row['TimeGenerated']).utcoffset() == timedelta(0)
    except (TypeError, ValueError):
        return False


def expected(row):
    """No predicates from a rule file or native fixture are used in this reference model."""
    if not canonical(row):
        return None
    if row['Artifact'] == 'disk' and row['Location'] == 'upload' and row['State'] == 'allocated':
        if row['ItemKind'] == 'handler' and row['ContentClass'] == 'aspnet':
            return IDS[0]
        if row['ItemKind'] == 'executable' and row['ContentClass'] == 'pe':
            return IDS[1]
    if (row['Artifact'] == 'socket' and row['State'] == 'wildcard_listen'
            and row['Location'] == 'temporary' and row['ContentClass'] == 'python'
            and row['ItemKind'] == 'script'):
        return IDS[2]
    return None


def query(text, engine):
    """Accept only the literal equality pipelines used here. Reject any unknown stage."""
    lines = [line.strip() for line in text.splitlines() if line.strip() and not line.lstrip().startswith('//')]
    if engine == 'kql':
        header = 'ArtexForensics_CL'
        guard = ('| where isnotempty(Scope) and isnotempty(Device) and isnotempty(RecordId) '
                 'and isnotempty(Reference) and SourceLine > 0 and isnotnull(TimeGenerated)')
        tail = [guard, '| project '+OUTPUT]
    else:
        header = 'FROM artex-forensics-* METADATA _index, _id'
        guard = ('| WHERE Scope != "" AND Device != "" AND RecordId != "" AND Reference != "" '
                 'AND SourceLine > 0 AND @timestamp IS NOT NULL')
        tail = [guard, '| KEEP '+OUTPUT.replace('TimeGenerated', '@timestamp')+', _index, _id',
                '| LIMIT 10000']
    check(lines[:1] == [header] and lines[-len(tail):] == tail, engine+' source, identity or projection')
    selection = {}
    for line in lines[1:-len(tail)]:
        match = re.fullmatch(r'\| (?:where|WHERE) ([A-Za-z]+) == "([a-z_]+)"', line)
        check(match and match[1] not in selection, engine+' unsupported or repeated clause')
        selection[match[1]] = match[2]
    check(set(selection) == set(TAGS), engine+' field coverage')
    return selection


def sigma(text):
    """Check the actual YAML predicate. No wildcards, modifiers or implicit alternatives."""
    doc = yaml.safe_load(text)
    block = doc['detection']
    check(doc['logsource']['product'] == 'artex' and doc['logsource']['service'] == 'forensics',
          'Sigma source')
    check(set(block) == {'condition', 'selection'} and block['condition'] == 'selection',
          'unsupported Sigma condition')
    sel = block['selection']
    check(type(sel) is dict and set(sel) == set(TAGS)
          and all(type(v) is str and re.fullmatch('[a-z_]+', v) for v in sel.values()), 'Sigma fields')
    return sel


def plans():
    selections = {}
    for rid in IDS:
        directory = RULES / rid
        selections[rid] = {engine:query((directory / file).read_text(encoding='utf-8'), engine)
                           for engine, file in [('kql','sentinel.kql'), ('esql','elastic.esql')]}
        selections[rid]['sigma'] = sigma((directory/'sigma.yml').read_text(encoding='utf-8'))
    return selections


def sigma_strings(row, selection):
    return all(isinstance(row.get(k), str) and row[k].casefold() == v.casefold()
               for k, v in selection.items())


def positives(rows, selection, mode):
    if mode == 'sigma':
        return [i for i, row in enumerate(rows) if canonical(row) and sigma_strings(row, selection)]
    # For the typed fixture and replay input, the checked KQL and ES|QL guards share these semantics.
    result = [i for i, row in enumerate(rows) if all(row.get(key) for key in IDENTITY)
              and row.get('TimeGenerated') is not None and (row.get('SourceLine') or 0) > 0
              and all(row.get(k) == v for k,v in selection.items())]
    if mode == 'esql':
        check(len(result) <= 10000, 'ES|QL result limit exceeded, partition the replay')
    return result


def compare(rows, rules, labels=None):
    """Compare exact input positions. Preserve matching identifiers in different scopes."""
    model = [expected(row) for row in rows]
    if labels is not None:
        check(set(labels) == set(IDS), 'unexpected fixture coverage')
    hits, raw_extra = {}, {}
    for rid, choices in rules.items():
        want = [i for i, rule in enumerate(model) if rule == rid]
        if labels is not None:
            check(want == labels[rid], rid+' hand-labelled positives')
        for mode, sel in choices.items():
            check(positives(rows,sel,mode) == want, rid+' '+mode+' selection mismatch')
        raw_extra[rid] = sum(sigma_strings(r, choices['sigma']) and not canonical(r) for r in rows)
        hits[rid] = len(want)
    return dict(observations=len(rows), positives=hits, unmatched=model.count(None),
                raw_sigma_extra_without_adapter=raw_extra, equal_input_positions=True)


def validate_batch(rows):
    seen = set()
    for row in rows:
        check(canonical(row), 'noncanonical observation')
        key = tuple(row[k] for k in IDENTITY[:3])
        check(key not in seen, 'duplicate scoped record')
        seen.add(key)


def additional(rules):
    base = dict(Scope='unit', Device='one', RecordId='1', Reference='sample.bin',
                TimeGenerated='2026-12-01T00:00:00Z', SourceLine=1, Artifact='disk',
                Location='upload', ItemKind='executable', ContentClass='pe', State='allocated')
    fixtures = [
        (base, IDS[1]),  # A verified PE may have an alternate extension.
        (dict(base, Reference='sample.exe', ContentClass='text'), None),
        (dict(base, Reference='sample.aspx', ItemKind='handler'), None),
        (dict(base, Reference='sample.ashx', ItemKind='handler', ContentClass='aspnet'), IDS[0]),
        (dict(base, Location='temporary'), None),
        (dict(base, State='deleted'), None),
        (dict(base, ContentClass='aspnet'), None),
        (dict(base, State='allocated', Artifact='socket'), None)]
    socket = dict(base, Artifact='socket', ItemKind='script', ContentClass='python',
                  Location='temporary', State='wildcard_listen')
    fixtures.extend([(socket, IDS[2]), (dict(socket, State='bound_listen'), None),
                     (dict(socket, ItemKind='interpreter'), None), (dict(socket, Location='other'), None)])
    rows = [dict(x, RecordId=str(i)) for i,(x, _) in enumerate(fixtures)]
    labels = {rid:[i for i,(_, r) in enumerate(fixtures) if r == rid] for rid in IDS}
    validate_batch(rows)
    summary = compare(rows, rules, labels)
    bad = [{k:v for k,v in base.items() if k != cut} for cut in sorted(COLUMNS)]
    bad += [dict(base, **{k: None}) for k in sorted(COLUMNS)]
    bad += [dict(base, **{k:' '}) for k in IDENTITY + TAGS]
    bad += [dict(base, **{k:base[k].upper()}) for k in TAGS]
    bad += [dict(base, SourceLine=x) for x in (-1, 0, True, 1.0, '7', 2**63)]
    bad += [dict(base, TimeGenerated=x) for x in ('', 'invalid', '2026-12-01T00:00:00',
                                                 '2026-12-01T00:00:00+01:00')]
    for row in bad:
        check(not canonical(row), 'invalid adapter row accepted')
    for copy in (base, dict(base, Reference='changed')):
        try:
            validate_batch([base, copy])
        except ValueError:
            continue
        raise ValueError('repeated or conflicting record accepted')
    summary.update(rejected_malformed=len(bad), rejected_duplicate_batches=2)
    return summary



def disk_metadata(rules):
    """Exercise the producer with synthetic metadata. No file contents or volume access."""
    sys.path.insert(0, str(HERE))
    try:
        observe = runpy.run_path(str(HERE/'disk.py'))['observation']
    finally:
        sys.path.pop(0)
    suffixes = ('.exe', '.bin', '.aspx', '.ashx', '.txt', '')
    labels = {rid:[] for rid in IDS}
    rows = []
    for classification in ('pe','aspnet','other'):
        for ext in suffixes:
            line = len(rows)+1
            data = dict(path='c:/inetpub/mizanpay/uploads/sample'+ext, entry=line+200, sequence=2,
                        sha256=f'{line:064x}', line=line)
            data['class'] = classification
            entry = observe(data)
            if classification == 'pe':
                check(entry['ItemKind']=='executable', 'PE lost due to extension')
                labels[IDS[1]].append(len(rows))
            if classification == 'aspnet' and ext in ('.aspx', '.ashx'):
                labels[IDS[0]].append(len(rows))
            rows.append(entry)
    validate_batch(rows)
    return compare(rows, rules, labels)


def test(paths):
    rows, labels, names = runpy.run_path(str(HERE/'native/run.py'))['forensic_cases']()
    check(len(rows) == len(names), 'fixture labels')
    rules = plans()
    report = dict(native_fixture=compare(rows, rules, labels), independent_controls=additional(rules),
                  disk_metadata=disk_metadata(rules))
    if paths:
        replay = []
        for p in paths:
            block = json.loads(p.read_text(encoding='utf-8'))
            check(type(block) is list and block, 'expected a nonempty observation array')
            replay.extend(block)
        validate_batch(replay)
        report['replay'] = compare(replay, rules)
        report['replay']['by_source'] = dict(sorted(Counter(x['Artifact'] for x in replay).items()))
    return report


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--observations', type=Path, nargs='+')
    print(json.dumps(test(cli.parse_args().observations), indent=2, sort_keys=True))
