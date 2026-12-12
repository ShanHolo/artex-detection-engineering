"""Generate Chapter 01 lab queries with pinned pySigma backends.
No network calls for enrichment. Only use these versions in an isolated test
on the three reviewed inputs. Run from the repository root.
"""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import yaml
from sigma.data import mitre_attack
from sigma.collection import SigmaCollection
from sigma.processing.pipeline import ProcessingPipeline

ROOT = Path('01-web-application-detection/detections')
KMAP = {'cs-method':'csMethod', 'sc-status':'scStatus', 'cs-uri-stem':'csUriStem'}
EMAP = {'cs-method':'http.request.method', 'sc-status':'http.response.status_code',
        'cs-uri-stem':'url.path', 'Computer':'host.name'}


def translate(text, backend, target):
    doc = list(yaml.safe_load_all(text))
    changes = [{'type':'field_name_mapping','mapping':KMAP if target=='kql' else EMAP}]
    if target=='kql':
        # The Sentinel IIS status field has type string.
        selection = doc[0]['detection']['selection']
        if 'sc-status' in selection:
            selection['sc-status'] = [str(x) for x in selection['sc-status']]
    else:
        changes += [{'type':'set_state','key':'index','val':'logs-iis.access-*'}]
    pp = ProcessingPipeline.from_dict({'name':'iis-lab','transformations':changes})
    obj = SigmaCollection.from_yaml(yaml.safe_dump_all(doc,sort_keys=False))
    result=backend(processing_pipeline=pp).convert(obj)
    if len(result)!=1:
        raise ValueError(f'Expected one query, got {len(result)}')
    return result[0]


def generate():
    from sigma.backends.kusto import KustoBackend
    from sigma.backends.elasticsearch import ESQLBackend
    out={}
    for i in [1,2,3]:
        text=(ROOT/f'AOF-WEB-{i:03d}'/'sigma.yml').read_text()
        for target, backend in [('kql',KustoBackend),('esql',ESQLBackend)]:
            try:
                query=translate(text,backend,target)
                out[f'{target}{i}']=query
            except NotImplementedError as exc:
                if target!='kql' or i!=2: raise
                out['unsupported_kql2']=str(exc)
                out['kql2_base']=translate(text.split('---')[0],backend,target)
    return out


if __name__=='__main__':
    with TemporaryDirectory() as tmp:
        stix=Path(tmp)/'no-enrichment.json'
        stix.write_text('{"objects":[]}')
        mitre_attack.set_cache_dir(str(Path(tmp)/'cache'))
        mitre_attack.set_url(str(stix))
        print(json.dumps(generate(),indent=2))
