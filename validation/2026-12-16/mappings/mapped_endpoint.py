"""Experimental, narrow source and predicate compiler. Only the five reviewed rules are supported."""
import sys
import hashlib
import json
from pathlib import Path, PurePosixPath
import yaml

sys.dont_write_bytecode = True
REPO = Path(__file__).resolve().parents[3]
K, E = 'sentinel.kql', 'elastic.esql'
# Source contracts apply to all rules of a given product and category.
SCOPE = {
    ('windows','file_event'): {
        K: ['DeviceFileEvents', 'ActionType == "FileCreated"'],
        E: ['FROM logs-windows.sysmon_operational-* METADATA _index, _id',
            'event.provider == "Microsoft-Windows-Sysmon" AND event.code == "11"']},
    ('windows','process_creation'): {
        K: ['DeviceProcessEvents', 'ActionType == "ProcessCreated"'],
        E: ['FROM logs-windows.sysmon_operational-* METADATA _index, _id',
            'event.provider == "Microsoft-Windows-Sysmon" AND event.code == "1"']},
    ('linux','process_creation'): {
        K: ['DeviceProcessEvents', 'ActionType == "ProcessCreated"'],
        E: ['FROM logs-auditd.log-* METADATA _index, _id',
            'auditd.log.record_type == "SYSCALL" AND auditd.log.SYSCALL == "execve"',
            'auditd.log.success == true']}
}

def q(s):
    if not isinstance(s,str) or not s.isascii() or any(c in s for c in '"*?\r\n'):
        raise ValueError('Unsupported literal')
    return json.dumps(s)

def compile_filters(doc,lang):
    src = doc['logsource']
    prod, cat = src['product'], src['category']
    detection = doc['detection']
    if detection['condition'] != 'selection' or set(detection) != {'selection','condition'}:
        raise ValueError('Only a single AND selection is supported')
    k = lang == K
    parts = list(SCOPE[(prod,cat)][lang])
    filename = cat == 'file_event'
    for key,value in detection['selection'].items():
        name,op = key.split('|')
        vals = value if type(value) is list else [value]
        for x in vals: q(x)
        if prod == 'linux':
            if op != 'cased' or len(vals)!=1:
                raise ValueError('Linux comparisons must be exact')
            if name == 'User':
                if k: parts.append(f'AccountName == {q(value)}')
                else: parts[-1] += f' AND user.effective.name == {q(value)}'
            elif name == 'Image':
                path = PurePosixPath(value)
                if not path.is_absolute(): raise ValueError('Absolute image required')
                if k:
                    parts[-1] += f' and FileName == {q(path.name)}'
                    opts = [value,str(path.parent),str(path.parent)+'/']
                    parts.append('FolderPath in ('+', '.join(map(q,opts))+')')
                else: parts.append(f'process.executable == {q(value)}')
            else: raise ValueError(key)
            continue
        if op == 'endswith' and name in ('ParentImage','Image') and all(v.startswith('\\') and v.count('\\')==1 for v in vals):
            # Input is a scalar leaf field. Exact equality enforces the separator boundary.
            leaves = [v[1:] for v in vals]
            if k:
                col = 'InitiatingProcessFileName' if name == 'ParentImage' or filename else 'FileName'
            else:
                col = 'TO_LOWER(process.parent.name)' if name == 'ParentImage' else 'TO_LOWER(process.name)'
                leaves = [v.lower() for v in leaves]
            if len(vals)==1: parts.append(f'{col} {"=~" if k else "=="} {q(leaves[0])}')
            else: parts.append(col+(' in~ (' if k else ' IN (')+', '.join(map(q,leaves))+')')
            continue
        if name != ('TargetFilename' if filename else 'Image'):raise ValueError(key)
        col = 'file.path' if filename else 'process.executable'
        if op == 'contains' and len(vals)==1 and value.startswith('\\') and value.endswith('\\'):
            if k:
                parts.append(f'FolderPath contains @"{value}" or FolderPath endswith @"{value[:-1]}"')
            else: parts.append(f'LOCATE(TO_LOWER({col}), {q(value.lower())}) > 0')
        elif op == 'endswith' and all(v.startswith('.') and v[1:].isalpha() for v in vals):
            if k: parts.append(' or '.join('FileName endswith '+q(v) for v in vals))
            else: parts.append(' OR '.join(f'TO_LOWER({col}) LIKE "*{v.lower()}"' for v in vals))
        else: raise ValueError(key)
    return ('\n| where ' if k else '\n| WHERE ').join(parts)

def main():
    report = {}
    pinned = json.loads((REPO/'validation/ch04/native/queries.json').read_text())
    for yml in sorted((REPO/'04-endpoint-detection/detections').glob('AOF-END-*/sigma.yml')):
        doc=yaml.safe_load(yml.read_bytes())
        out=report[yml.parent.name]={}
        for lang in (K,E):
            generated=compile_filters(doc,lang)
            path=yml.with_name(lang)
            authored=path.read_text()
            source=authored.split('\n| extend ' if lang==K else '\n| KEEP ',1)[0]
            key=path.relative_to(REPO).as_posix()
            if hashlib.sha256(path.read_bytes()).hexdigest()!=pinned[key] or source!=generated:
                raise ValueError('Mapped filter mismatch in '+key)
            out[lang]={'source_and_filters_equal':True,'compiled':generated}
    if len(report)!=5:raise ValueError('Unexpected endpoint inventory')
    print(json.dumps(report,indent=2))

if __name__=='__main__':main()
