"""Verify the stored draft results. Optionally compare to the local original dataset."""
import argparse, hashlib, json, subprocess, sys
from tempfile import TemporaryDirectory
from pathlib import Path
HERE=Path(__file__).resolve().parent
REPO=HERE.parents[1]
REV=REPO/'validation/review03'

def require(cond,why):
    if not cond:
        raise ValueError(why)

def run(file,*args,saved=None):
    raw=subprocess.check_output([sys.executable,'-B',str(file),*map(str,args)],cwd=REPO)
    if saved:
        require(json.loads(raw)==json.loads(saved.read_bytes()),'Different result '+str(saved))
    print('PASS',file.relative_to(REPO),flush=True)

def main(ds):
    static=json.loads((HERE/'engine/results.json').read_text())
    require(len(static['sha256'])==6,'Expected six new rules')
    for rid,files in static['sha256'].items():
        folder=REPO/('06-network-detection/detections' if rid.startswith('AOF-NET') else 'reviews/03')/rid
        require(set(files)=={'sentinel.kql','elastic.esql','sigma.yml'},'Inventory mismatch')
        for filename,pin in files.items():
            require(hashlib.sha256((folder/filename).read_bytes()).hexdigest()==pin,'Changed file '+rid)
    print('PASS 18 rule files')
    run(HERE/'tests.py',saved=HERE/'tests.json')
    run(REV/'test_review.py',saved=REV/'test_review.json')
    run(HERE/'native/run.py','--dry-run',saved=HERE/'native/plan.json')
    run(HERE/'native/verify_results.py')
    for name in ('check.py','native/verify_results.py'):
        run(REPO/'validation/ch05'/name)
    print('PASS prior 29-rule checks and saved results')
    summary=json.loads((HERE/'results.json').read_text())
    require((len(summary['inventory']),summary['packets_full_captures'])==(19,16173191),'Coverage')
    require([summary['matches'][f'AOF-NET-{n:03d}']['transactions'] for n in range(1,4)]==[1413,3,3],'HTTP totals')
    groups=json.loads((REV/'results.json').read_text())['rules']
    require([groups[f'{n:03d}']['fact_replay']['strict_groups'] for n in range(10,13)]==[1,1,47],'Review totals')
    if ds:
        inputs=('--dataset',ds.resolve())
        for name,output in [('replay','results'),('verify_network_frames','verify_network_frames')]:
            run(HERE/(name+'.py'),*inputs,saved=HERE/(output+'.json'))
        with TemporaryDirectory() as work:
            sources=[]
            for name in ('web','directory','kube'):
                extra=[]
                if name!='web':
                    sources.append(Path(work)/(name+'.json'))
                    extra=['--facts',sources[-1]]
                run(REV/(name+'.py'),'--repo',REPO,*inputs,*extra,saved=REV/(name+'.json'))
            run(REV/'test_review.py','--facts',*sources,saved=REV/'results.json')
    print('Dataset replay '+('passed' if ds else 'skipped')+'. No new engine execution or alert delivery.')

if __name__=='__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('--dataset',type=Path)
    main(cli.parse_args().dataset)
