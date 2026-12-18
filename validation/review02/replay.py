"""Replay the two source adapters and compare strict mapped Sigma with local query models."""
import argparse,hashlib,json,sqlite3
from pathlib import Path
from contextlib import closing
import host,cloud,identity,test_review as test

here=Path(__file__).resolve().parent
repo=here.parents[1]
def digest(*values):
    return hashlib.sha256(json.dumps(values,separators=(',',':')).encode()).hexdigest()
def normalized(num,items):
    """The unique group ID derives from source identity, not from a time bucket."""
    rows=[]
    for item in items:
        if num=='008':
            key=digest(item['scope'],item['namespace'],item['uid'])
            labels=['audit','audit','DPE']
        else:
            key=item['link']
            labels=['MI','KeyVault']
        stream,stages,_,_=test.PLANS[num]
        for stage,label in zip(stages,labels,strict=True):
            rows.append(dict(Scope=item['scope'],Device=item['node'],LinkId=key,Stream=stream,Stage=stage,
                  EventMs=item[stage+'_us']//1000,RecordId=label+':'+str(item[stage+'_line'])))
    return rows

def compare(num,rows,n):
    folder=repo/'reviews/02'/('AOF-COR-'+num)
    spec=test.sigma_plan(folder/'sigma.yml')
    plans=[test.read_query(folder/f,num) for f in ('sentinel.kql','elastic.esql')]
    goal=test.mapped(rows,spec)
    test.require(len(goal)==n,'exercise grouping drift')
    with closing(sqlite3.connect(':memory:')) as db:
        db.execute('CREATE TABLE evidence('+','.join(test.FIELDS)+')')
        for inp,expected in [(rows,goal),(rows[::-1]*3,goal),([r for r in rows if r['Stage']!=spec[1][-1]],{})]:
            test.require(test.mapped(inp,spec)==expected,'mapped mismatch')
            for plan in plans:test.require(test.query(db,plan,inp)==expected,'model mismatch')
    return dict(groups=len(goal),source_rows=len(rows),spans_ms=sorted(max(v[1])-min(v[1]) for v in goal.values()),
                repeated_reverse_groups=len(test.evaluate(rows[::-1]*3,num)),incomplete_groups=0)

def replay(dataset):
    pods=host.candidates(dataset)
    signins=cloud.candidates(dataset)
    audit=json.loads((here/'audit_check.json').read_text())
    cloud_ref=json.loads((here/'cloud.json').read_text())['COR009']
    chapter=json.loads((repo/'validation/ch05/results.json').read_text())
    pair={r['dpe_line']:r for r in audit['mount_comparison']['pairs']}
    test.require({k['create_line'] for k in pods}==set(chapter['rules']['K8S-004']['lines']),'Chapter links changed')
    ev=normalized('008',pods)+normalized('009',signins)
    result={num:compare(num,ev,n) for num,n in [('008',4),('009',1)]}
    result['input']='Local models only. Mixed 14-row batch. Source IDs combine table and pinned export line.'
    comparison=[]
    for k in pods:
        linked=pair[k['mount_line']]
        delta=k['mount_us']-k['binding_us']
        comparison.append(dict(create_line=k['create_line'],binding_line=k['binding_line'],defender_line=k['mount_line'],
              auditd_line=linked['auditd_line'],defender_minus_binding_us=delta,auditd_minus_binding_us=delta+linked['auditd_minus_dpe_us']))
    test.require(len(comparison)==4 and all(c['defender_minus_binding_us']<0<c['auditd_minus_binding_us'] for c in comparison),'clock relation changed')
    result['independent_clock_checks']=comparison
    # Deliberately wrong ordering gate as a negative control.
    result['strict_order_dpe_after_binding']=sum(k['mount_us']>k['binding_us'] for k in pods)
    change=[dict(r,EventMs=identity.us(cloud_ref['signin_generated'])//1000) if r['Stage']=='signin' else r for r in ev]
    result['using_signin_TimeGenerated']=len(test.evaluate(change,'009'))
    test.require(result['using_signin_TimeGenerated']==0,'Verify the sign-in clock')
    return result
if __name__=='__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('--dataset',type=Path,required=True)
    print(json.dumps(replay(cli.parse_args().dataset),indent=2,sort_keys=True))
