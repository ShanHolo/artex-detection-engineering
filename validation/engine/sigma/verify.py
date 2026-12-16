"""Validate the reviewed Sigma documents and probe the two unconfigured converters.
Run from the project root. Supply the official SigmaHQ JSON Schema directory.
No online MITRE enrichment or network calls are required.
"""
import json, sys, tempfile, hashlib
from pathlib import Path
import yaml
from jsonschema import Draft202012Validator, FormatChecker
from sigma.data import mitre_attack
from sigma.collection import SigmaCollection
from sigma.backends.kusto import KustoBackend
from sigma.backends.elasticsearch import ESQLBackend

def check(schemas):
    validators={}
    for kind in ('detection-rule','correlation-rules'):
        schema=json.loads((schemas/('sigma-'+kind+'-schema.json')).read_text())
        Draft202012Validator.check_schema(schema)
        validators[kind]=Draft202012Validator(schema,format_checker=FormatChecker())
    ids=set()
    obj={'conversion_scope':'Stock pySigma converters without normalization pipelines. Successful conversion does not imply equivalent behavior. Native queries are maintained separately.','files':{}}
    paths=sorted(Path('.').glob('0[38]-*/detections/*/sigma.yml'))
    if len(paths)!=5: raise ValueError('Run from the root of the chapter package')
    for p in paths:
        s=p.read_text()
        docs=list(yaml.safe_load_all(s))
        names=[doc.get('name') for doc in docs if 'detection' in doc]
        for doc in docs:
            kind='correlation-rules' if 'correlation' in doc else 'detection-rule'
            validators[kind].validate(doc)
            if doc['id'] in ids: raise ValueError('Duplicate rule ID')
            ids.add(doc['id'])
            if 'correlation' in doc and (doc['correlation']['rules']!=names or len(set(names))!=2):
                raise ValueError('Missing or unordered name references')
        SigmaCollection.from_yaml(s)
        entry={'documents':len(docs),'schema':'pass','parse':'pass','sha256':hashlib.sha256(s.encode()).hexdigest()}
        for name,engine in [('kusto',KustoBackend),('esql',ESQLBackend)]:
            try:
                emitted=engine().convert(SigmaCollection.from_yaml(s))
                if not emitted: raise ValueError('Empty output')
                entry[name]={'result':'generated','queries':emitted}
            except Exception as exc:
                entry[name]={'result':'unsupported or failed','exception':type(exc).__name__,'reason':str(exc).split('\n')[0][:350]}
        obj['files'][p.parent.name]=entry
    if len(ids)!=9: raise ValueError('Expected seven detections and two correlation documents')
    obj['unique_documents']=len(ids)
    return obj

if __name__=='__main__':
    with tempfile.TemporaryDirectory() as d:
        local=Path(d)/'offline.json'
        local.write_text('{"objects":[]}')
        mitre_attack.set_cache_dir(str(Path(d)/'cache'))
        mitre_attack.set_url(str(local))
        print(json.dumps(check(Path(sys.argv[1])),indent=2))
