"""Verify the stored Chapter 07 release offline without the case or SIEM services."""
import hashlib, json, re, subprocess, sys
from pathlib import Path
C=Path(__file__).resolve().parent
P=C.parents[1]
R=P/'validation/review04'
CH=P/'07-malware-forensic-research'
def need(ok,name):
    if not ok:raise ValueError(name)
def data(f):return json.loads(f.read_bytes())
def run(f,*args):
    return subprocess.check_output([sys.executable,'-B',f,*args],cwd=P)
def sha(f):return hashlib.sha256(f.read_bytes()).hexdigest()

def verify():
    static=data(C/'engine/results.json')
    need(len(static['sha256'])==7 and static['sigma']['unique_documents']==18,'Static scope')
    for rid,sums in static['sha256'].items():
        d=(CH/'detections' if 'FOR' in rid else P/'reviews/04')/rid
        need(set(sums)=={'sentinel.kql','elastic.esql','sigma.yml'},rid)
        for f,h in sums.items():need(sha(d/f)==h,rid+' '+f)
    print('PASS fingerprints of 21 source files and static report scope',flush=True)
    for f,n in [(C/'test_disk.py','passed'),(C/'memory.py','controls')]:
        need(json.loads(run(f,*(['--controls'] if n=='controls' else [])))[n]==(32 if n=='controls' else 61),str(f))
    run(C/'test_reference.py')
    results=data(C/'results.json')
    need(json.loads(run(C/'tests.py'))=={k:v for k,v in results.items() if k!='replay'},'Detector tests')
    disk=data(C/'disk.json')
    linux=data(R/'linux.json')
    rows=results['replay']
    lp=linux['FOR_003']
    need(rows['observations']==disk['total']+lp['tcp4']+lp['tcp6']==1241,'Observation count')
    handlers=[x for x in disk['selected'] if x['name'].endswith(('.aspx','.ashx')) and x['content']=='aspnet']
    need(list(rows['positives'].values())==[len(handlers),disk['types']['pe'],lp['selected']]==[15,14,1],'Selection counts')
    need(data(C/'memory.json')['controls']==32 and len(linux['synthetic_checks'])==32,'Socket and memory checks')
    print('PASS stored forensic counts and independent selection tests',flush=True)
    rev=data(R/'results.json')
    model=data(R/'test_review.json')
    need(json.loads(run(R/'test_review.py','--repo',P))==model,'Review fixture')
    need(rev['input']['unique_facts']==38 and rev['cases']==93,'Review inputs')
    for k,n in zip(('013','014','015','016'),(2,8,1,2)):
        record=rev['rules'][k].copy()
        fact=record.pop('fact_replay')
        need(fact['strict_groups']==n and fact['discrepancies']==0 and record==model['rules'][k],k)
    web=data(R/'webfile.json')
    ntfs=data(R/'ntfs.json')
    need(web['controls']==38 and ntfs['passed']==42 and web['paired_starts']==ntfs['linked_starts']==40,'Start counts')
    need(ntfs['complete_below_300s']==8 and web['stages']=={'transfer':9,'write':2,'execute':2},'Source counts')
    hist=next(x['history'] for x in disk['revisions'] if x['path'].endswith('/g.ashx'))
    uploads=data(R/'versions.json')
    need(len(uploads)==len(hist)==5 and all(x['trace_match'] and x['verified'] and x['line']==y['line']
        and x['sha256']==y['sha256'] and x['bytes']==y['size'] for x,y in zip(uploads,hist)),'Transfer digests')
    print('PASS 93 review fixtures, four replay totals and five upload digests',flush=True)
    report=data(C/'yara.json')
    rules=CH/'yara/artex-web01.yar'
    hits=report['uploads']['matches']
    need(sha(rules)==report['rules_sha256'],'YARA changed')
    ids=set(re.findall(r'^rule (\w+)',rules.read_text(),re.M))
    need(len(ids)==10 and {x['rule'] for x in hits.values()}==ids,'Signature coverage')
    need(len(hits)==18 and len({x['sha256'] for x in hits.values()})==12,'File coverage')
    for name,x in hits.items():
        need(any(a['entry']==x['entry'] and a['name']==name and a['sha256']==x['sha256'] for a in disk['selected']),name)
    need(report['synthetic']==dict(controls=52,matches=0) and report['reference']['files']==289
         and report['reference']['matches']==report['reference']['overlap']==0 and report['scans_per_engine']==1564,'YARA controls')
    need(report['reference']['corpus_sha256']==data(C/'reference-summary.json')['corpus_sha256'],'Reference digest')
    print('PASS saved YARA results, rule names and cross-checked evidence hashes',flush=True)
    need(run(C/'native/run.py','--dry-run')==(C/'native/plan.json').read_bytes(),'Fixture plan')
    run(C/'native/verify_results.py')
    print('PASS stored native results for 14 executions',flush=True)
    run(P/'validation/ch06/check.py')
    print('PASS earlier checks through Chapter 06 and Review 03. No SIEM, YARA or case replay requested.')
if __name__=='__main__':verify()
