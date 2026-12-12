"""Cloud detection lab on synthetic data only. Run from the repository root."""
from collections import Counter
import datetime as dt
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
CHAPTER = Path("02-cloud-detection-engineering")
VM = "Microsoft.Compute/virtualMachines/runCommand/action"
STORE = "Microsoft.Storage/storageAccounts/"
PIM = "Add member to role outside of PIM (permanent)"
UPDATE = "Update application – Certificates and secrets management"
CREATE = "Create application – Certificates and secrets management"


def fixtures():
    # The last column is an independent expected rule ID. Zero is a negative case.
    activity = [
        (VM, "Success", 1), (VM.upper(), "Succeeded", 1), (VM.lower(), "success", 1),
        (VM, "Start", 0), (VM, "Accept", 0), (VM, None, 0), (None, "Success", 0),
        (VM.replace("/action", "/write"), "Success", 0), (VM+"/other", "Success", 0),
        (STORE+"listAccountSas/action", "Success", 3),
        (STORE+"listServiceSas/action", "sUcCeEdEd", 3),
        ((STORE+"listKeys/action").lower(), "success", 3),
        (STORE+"listServiceSas/action", "Failure", 0), (STORE+"listKeys/action", "Start", 0),
        (STORE+"listKeys/actionX", "Success", 0), (STORE+"read", "Success", 0),
        (PIM, "success", 0), (UPDATE, "success", 0)]
    audit = [
        (PIM,"success",4), (PIM.lower(),"success",4), (PIM.upper(),"SUCCESS",4),
        ("Add member to role","success",0), (PIM,"failure",0), (PIM+" extra","success",0),
        ("Add eligible member to role","success",0), (None,"success",0),
        (CREATE+" ","success",5), (UPDATE+" ","success",5), (UPDATE.lower(),"success",5),
        ("  "+UPDATE.upper()+"  ","SUCCESS",5), (CREATE,"failure",0),
        (UPDATE,None,0), ("Update application","success",0),
        (UPDATE+" report","success",0), (UPDATE.replace("–","-"),"success",0),
        (VM,"success",0), (STORE+"listKeys/action","success",0)]
    want={i:[] for i in range(1,6)}
    streams={True:[],False:[]}
    def add(plane, op, status, t, sub, vm):
        label=('az' if plane else 'id')+str(len(streams[plane])+1).zfill(3)
        streams[plane].append(dict(label=label,op=op,status=status,sub=sub,vm=vm,
                                    time=t,minute=t[:16]+":00Z"))
        return label
    for plane,items in ((True,activity),(False,audit)):
        for i,(op,status,expected) in enumerate(items):
            uid=add(plane,op,status,f'2026-01-01T10:00:{i:02d}Z','test','r1')
            if expected:want[expected].append(uid)
    # Each batch has its own date. Expected matches are declared, not inferred.
    batches=[
        ([('s','v1')],[]),
        ([('s','v1'),('s','v1'),('s','v1')],[]),
        ([('s','v1'),('s','v2')],[('s',2)]),
        ([('s','v1'),('s','v2'),('s','v3'),('s','v3')],[('s',3)]),
        ([('s','v1'),('t','v2')],[]),
        ([('s','v1'),('S','V1')],[]),
        ([('s','v1'),(' S ','V2 ')],[('s',2)]),
        ([('s','v1'),('s',None),('s',''),('s',' ')],[]),
        ([(None,'v1'),(None,'v2'),('','v1'),('','v2')],[]),
        ([('s','v1'),('s','v2'),('t','v3'),('t','v4')],[('s',2),('t',2)]),
        ([('s','v1'),('s','v2')],[]),  # across the minute boundary
        ([('s','v1'),('s','v2')],[]),  # unrelated action
        ([('s','v1'),('s','v2')],[('s',2)]),  # status alias
        ([('s','v1'),('s','v2')],[]),  # only one terminal failure
        ([('s','v1'),('s','v2')],[('s',2)])]  # exact lowercase
    for n,(batch,targets) in enumerate(batches,1):
        day=f"2026-02-{n:02d}"
        for j,(sub,vm) in enumerate(batch):
            t="10:01:00" if n==11 and j else "10:00:59"
            op=VM.replace("/action","/write") if n==12 else VM.lower() if n==15 else VM
            status="Failed" if n==13 else "Start" if n==14 and j else "failure" if n==15 else "Failure"
            add(True,op,status,day+'T'+t+'Z',sub,vm)
        want[2].extend((s,day+"T10:00",v) for s,v in targets)
    return streams,want,len(activity)+len(audit)+len(batches)


def queries(engine):
    conv=json.loads((HERE/'converted.json').read_text())
    for i in range(1,6):
        path=CHAPTER/'detections'/f'AOF-CLD-{i:03d}'
        filename='sentinel.kql' if engine=='kql' else 'elastic.esql'
        yield 'original',i,(path/filename).read_text().strip()
        if engine=='kql':
            source='AzureActivity' if i<=3 else 'AuditLogs'
            if i==2:
                yield 'manual-correlation',i,('AzureActivity | where '+conv['kql2_base']+
                    ' | extend SubKey=tolower(trim(" +",SubscriptionId)), VMKey=tolower(trim(" +",_ResourceId))'
                    ' | where isnotempty(SubKey) and isnotempty(VMKey)'
                    ' | summarize by SubKey, MinuteUTC, VMKey'
                    ' | summarize VMCount=count() by SubKey, MinuteUTC | where VMCount >= 2')
            else:
                q=conv[f'kql{i}']
                yield 'mapped',i,source+' | where '+q
                if i==5:
                    yield 'normalized',i,source+' | extend OperationName=trim(" +",OperationName) | where '+q
        else:
            q=conv[f'esql{i}']
            yield 'mapped',i,q
            op='TRIM(event.action)' if i==5 else 'event.action'
            prep=f' | EVAL event.action = TO_LOWER({op}), event.outcome = TO_LOWER(event.outcome)'
            if i==2:
                prep+=(' | EVAL azure.resource.id = TO_LOWER(TRIM(azure.resource.id)),'
                       ' azure.subscription_id = TO_LOWER(TRIM(azure.subscription_id))'
                       ' | WHERE azure.resource.id IS NOT NULL AND azure.resource.id != ""'
                       ' AND azure.subscription_id IS NOT NULL AND azure.subscription_id != ""')
            yield 'normalized',i,q.replace(' | where ',prep+' | where ',1)


def verify(rows,engine,i,want):
    if i!=2:
        key='_id' if engine=='esql' else 'EventDataId' if i<=3 else 'Id'
        got=[r[key] for r in rows]
    else:
        def key(r):
            stamp=r.get('TimeGenerated',r.get('MinuteUTC'))
            t=dt.datetime.fromisoformat(stamp.replace('Z','+00:00')).astimezone(dt.timezone.utc)
            if t.second or t.microsecond:raise ValueError('Expected fixed minutes')
            return (r.get('SubKey',r.get('azure.subscription_id')),t.strftime('%Y-%m-%dT%H:%M'),
                    int(r.get('VMCount',r.get('value_count'))))
        got=list(map(key,rows))
    return list((Counter(want[i])-Counter(got)).elements()),list((Counter(got)-Counter(want[i])).elements())


def run(engine):
    streams,want,count=fixtures()
    if engine=='kql':
        from kusto_lab import KustoLab as Lab
    elif engine=='esql':
        from elastic_lab import ElasticLab as Lab
    else: raise ValueError('Expected kql or esql')
    labs={k:Lab(rows,k) for k,rows in streams.items()}
    if engine=='esql':print('Elastic version',labs[True].version)
    print('Synthetic rows',sum(map(len,streams.values())),'cases',count,'targets',list(map(len,want.values())))
    failed=False
    for mode,i,q in queries(engine):
        label=f'{engine} {mode} AOF-CLD-{i:03d}'
        try:
            rows=labs[i<=3].query(q)
            missing,extra=verify(rows,engine,i,want)
            if missing or extra:
                print('DIFF',label,'rows',len(rows),'missing',missing,'extra',extra)
                if not (mode=='mapped' and (engine=='esql' or i==5)):failed=True
            else:print('PASS',label,'rows',len(rows))
        except Exception as exc:
            print('ERROR',label,str(exc)[:900])
            failed=True
    if failed:raise SystemExit(1)


if __name__=='__main__': run(sys.argv[1])
