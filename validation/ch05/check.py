"""Verify the chapter and the review in a trusted checkout. No network or live engine."""
from pathlib import Path
import argparse,subprocess,sys,json,hashlib
HERE=Path(__file__).resolve().parent
REPO=HERE.parents[1]
REV=REPO/'validation/review02'
def require(ok,why):
    if not ok:raise RuntimeError(why)
def run(file,*args,saved=None):
    raw=subprocess.check_output([sys.executable,'-B',str(file),*map(str,args)],cwd=REPO)
    if saved:require(json.loads(raw)==json.loads(saved.read_bytes()),'Drift: '+str(file))
    print('PASS',file.relative_to(REPO),flush=True)
def main(ds):
    static=json.loads((HERE/'engine/results.json').read_text())
    require(len(static['sha256'])==6,'count')
    for rid,files in static['sha256'].items():
        folder=(REPO/'05-kubernetes-detection/detections' if rid.startswith('AOF-K8S') else REPO/'reviews/02')/rid
        require(set(files)=={'sentinel.kql','elastic.esql','sigma.yml'},'inventory')
        for filename,pin in files.items():
            require(hashlib.sha256((folder/filename).read_bytes()).hexdigest()==pin,'hash: '+rid)
    print('PASS 18 rule files')
    run(HERE/'tests.py',saved=HERE/'tests.json')
    run(REV/'test_review.py','--repo',REPO,saved=REV/'test_review.json')
    run(REV/'host_controls.py')
    run(REV/'test_cloud.py',saved=REV/'test_cloud.json')
    run(HERE/'native/run.py','--dry-run',saved=HERE/'native/plan.json')
    for folder in ('tuning','ch04','review','2026-12-16'):
        run(REPO/'validation'/folder/'check.py')
    run(REPO/'validation/2026-12-16/sigma/check_review.py')
    print('PASS earlier checks on 23 published rules and saved results')
    if ds:
        for folder,base,save,repo_needed in [(HERE,'replay','results',False),(REV,'identity','identity',False),
            (REV,'host','host',False),(REV,'cloud','cloud',True),(REV,'audit_check','audit_check',True),(REV,'replay','results',False)]:
            extra=['--repo',REPO] if repo_needed else []
            run(folder/(base+'.py'),'--dataset',ds.resolve(),*extra,saved=folder/(save+'.json'))
    print('Dataset replay '+('passed' if ds else 'skipped')+'. No native engine or alert delivery test.')
if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--dataset',type=Path)
    main(p.parse_args().dataset)
