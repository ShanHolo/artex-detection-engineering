"""Render the restricted Review 05 Sigma profile into normalized KQL and ES|QL.

Only these three ordered stage lists on the ArtexEvidence schema are supported.
Ordering, source uniqueness and half-open event-time bounds are project controls.
"""
from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path
import re
import yaml

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
PROFILE = {
    '017': ('dcrepl', ('command', 'process', 'replication'), 120),
    '018': ('cert', ('issued', 'ticket'), 3600),
    '019': ('appkey', ('added', 'used'), 3600),
}


class Unique(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        mapping = super().construct_mapping(node, deep)
        if len(node.value) != len(mapping):
            raise ValueError('Duplicate YAML key')
        return mapping


def read_rule(num, raw):
    *selectors, last = yaml.load_all(raw, Loader=Unique)
    meta = {'title','id','status','description','author','date','falsepositives','level'}
    if set(last) != meta | {'correlation'}:
        raise ValueError('Unexpected correlation document fields')
    for doc in selectors:
        if set(doc) != meta | {'name','logsource','detection','fields'}:
            raise ValueError('Unexpected selector document fields')
    rule = last['correlation']
    if set(rule) != {'type', 'group-by', 'rules', 'timespan'} or rule['type'] != 'temporal':
        raise ValueError('Unsupported correlation')
    if rule['group-by'] != ['Scope', 'Device', 'LinkId']:
        raise ValueError('Unexpected group fields')
    links = {s['name']:s for s in selectors}
    if not (len(links) == len(selectors) == len(rule['rules']) and set(links) == set(rule['rules'])):
        raise ValueError('Unexpected selector references')
    steps, streams = [], set()
    for ref in rule['rules']:
        doc = links[ref]
        detection = doc['detection']
        if (doc['logsource'] != {'product':'artex','service':'evidence'}
                or set(detection) != {'selection','condition'} or detection['condition'] != 'selection'
                or 'filter' in doc or 'correlation' in doc):
            raise ValueError('Unsupported selector')
        selection = detection['selection']
        if set(selection) != {'Stream','Stage'}:
            raise ValueError('Unsupported predicate')
        steps.append(selection['Stage'])
        streams.add(selection['Stream'])
    stream, = streams
    match = re.fullmatch(r'([1-9][0-9]*)s',rule['timespan'])
    if not match or (stream, tuple(steps), int(match[1])) != PROFILE[num]:
        raise ValueError('The stage order, stream or horizon changed. Review the adapter first.')
    return stream, steps, int(match[1])


def render(num, stream, stages, secs):
    fields = [s.title()+"Ms" for s in stages]
    count = len(stages)
    names = ", ".join(fields)
    heading = f"// AOF-COR-{num} | Bind source records using validation/review05 before grouping. UTC milliseconds.\n"
    for es in [False, True]:
        guard = (" AND " if es else " and ").join([f"{s} > 0" for s in fields]+[a+" <= "+b for a,b in zip(fields,fields[1:])]+[f'LastMs - FirstMs < {secs*1000}'])
        tests = ", ".join(map(json.dumps,stages))
        projection = f"Scope, Device, LinkId, {names}, SourceRecords"
        key = "Scope, Device, LinkId, Stage, EventMs, RecordId"
        if es:
            ag = ",\n        ".join([f'{f} = MIN(EventMs) WHERE Stage == "{s}"' for f,s in zip(fields,stages)])
            t = f'''FROM artex-evidence-*
| WHERE Stream == "{stream}" AND Stage IN ({tests})
| WHERE Scope != "" AND Device != "" AND LinkId != "" AND RecordId != "" AND EventMs > 0
| STATS Copies = COUNT(*) BY {key}
| STATS StageRows = COUNT(*),
        SourceRecords = VALUES(RecordId),
        FirstMs = MIN(EventMs),
        LastMs = MAX(EventMs),
        {ag}
    BY Scope, Device, LinkId
| WHERE StageRows == {count} AND MV_COUNT(SourceRecords) == {count}
| WHERE {guard}
| EVAL TimeGenerated = TO_DATETIME(LastMs)
| KEEP TimeGenerated, {projection}
| LIMIT 10000
'''
        else:
            ag = ",\n        ".join([f'{f} = minif(EventMs, Stage == "{s}")' for f,s in zip(fields,stages)])
            t = f'''ArtexEvidence_CL
| where Stream == "{stream}" and Stage in ({tests})
| where isnotempty(Scope) and isnotempty(Device) and isnotempty(LinkId) and isnotempty(RecordId) and EventMs > 0
| distinct {key}
| summarize StageRows = count(),
        SourceRecords = make_set(RecordId, {count+1}),
        FirstMs = min(EventMs),
        LastMs = max(EventMs),
        {ag}
    by Scope, Device, LinkId
| where StageRows == {count} and array_length(SourceRecords) == {count}
| where {guard}
| project TimeGenerated = unixtime_milliseconds_todatetime(LastMs), {projection}
'''
        yield ("elastic.esql" if es else "sentinel.kql"), heading+t


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, help='Optional new output directory for six matching files')
    args = parser.parse_args()
    outputs = {}
    report = {}
    for number in PROFILE:
        key = 'AOF-COR-'+number
        folder = REPO/'reviews/05'/key
        raw = (folder/'sigma.yml').read_bytes()
        model = read_rule(number, raw)
        entry = report[key] = {'sigma.yml': sha256(raw).hexdigest()}
        for name, body in render(number,*model):
            value = body.encode()
            if value != (folder/name).read_bytes():
                raise ValueError('Target differs from reviewed query: '+key+'/'+name)
            entry[name] = sha256(value).hexdigest()
            outputs[Path(key)/name] = value
    if args.output:
        args.output.mkdir(parents=True, exist_ok=False)
        for path, data in outputs.items():
            dest = args.output/path
            dest.parent.mkdir(exist_ok=True)
            dest.write_bytes(data)
    print(json.dumps(report,indent=2,sort_keys=True))


if __name__ == '__main__':
    main()
