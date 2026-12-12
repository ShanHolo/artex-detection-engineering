"""Generate Chapter 02 Sigma predicates from the repository root. See README for the pinned versions."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import yaml
from sigma.data import mitre_attack
from sigma.collection import SigmaCollection
from sigma.processing.pipeline import ProcessingPipeline
ROOT=Path("02-cloud-detection-engineering/detections")


def convert(text, backend, target, activity):
    changes=[]
    if target=='esql':
        stream='activitylogs' if activity else 'auditlogs'
        fields={'OperationNameValue':'event.action','ActivityStatusValue':'event.outcome',
                'SubscriptionId':'azure.subscription_id','_ResourceId':'azure.resource.id'} if activity else {
                'OperationName':'event.action','Result':'event.outcome'}
        changes=[{'type':'field_name_mapping','mapping':fields},
                 {'type':'set_state','key':'index','val':'logs-azure.'+stream+'-*'}]
    pp=ProcessingPipeline.from_dict({'name':'cloud-test','transformations':changes})
    results=backend(processing_pipeline=pp).convert(SigmaCollection.from_yaml(text))
    if len(results)!=1: raise ValueError('Expected exactly one conversion')
    return results[0]


def generate():
    from sigma.backends.kusto import KustoBackend
    from sigma.backends.elasticsearch import ESQLBackend
    out={}
    for i in range(1,6):
        text=(ROOT/f'AOF-CLD-{i:03d}'/'sigma.yml').read_text()
        for target,backend in [('kql',KustoBackend),('esql',ESQLBackend)]:
            try: out[f'{target}{i}']=convert(text,backend,target,i<=3)
            except NotImplementedError as e:
                if target!='kql' or i!=2:raise
                out['unsupported_kql2']=str(e)
                out['kql2_base']=convert(text.split('---')[0],backend,target,True)
    return out


if __name__=='__main__':
    with TemporaryDirectory() as tmp:
        stix=Path(tmp)/'no-enrichment.json'
        stix.write_text('{"objects":[]}')
        mitre_attack.set_cache_dir(str(Path(tmp)/'cache'))
        mitre_attack.set_url(str(stix))
        print(json.dumps(generate(),indent=2))
