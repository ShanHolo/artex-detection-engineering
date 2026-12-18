"""Verify published END-005 on both exports and count independent auditd mount executions."""
from pathlib import Path
import argparse,runpy,json,gzip
from datetime import timedelta
from collections import Counter

def check(dataset,repo):
    old=runpy.run_path(str(Path(repo)/'validation/ch04/linux.py'))
    summary={}
    dpe={}
    execve=[]
    host_ids=set()
    device_ids=set()
    for source,file,n in old['inputs'](Path(dataset)):
        during=Counter()
        mounts=[]
        node_shells=Counter()
        distinct=set()
        with file.open('rb',buffering=8388608) as raw,gzip.GzipFile(fileobj=raw) as stream:
            for i,line in enumerate(stream,1):
                if not any(w in line for w in (b'postgres',b'/mount',b'\\u',b'"mount"')):continue
                doc=json.loads(line)
                if source=='defender':
                    if doc.get('ActionType')=='ProcessCreated' and doc.get('FolderPath')=='/usr/bin/mount' and doc['DeviceName'] in ('k8s01','k8s02') and old['phase'](old['clock'](doc['Timestamp']))=='during':
                        dpe[i]=(doc['DeviceName'],int(doc['ProcessId']),old['clock'](doc['ProcessCreationTime']))
                        device_ids.add((doc['DeviceName'],doc['DeviceId']))
                    if not old['defender_match'](doc):continue
                    when=old['clock'](doc['Timestamp'])
                    host=doc['DeviceName']
                    retain=(host,doc['Timestamp'],doc['ReportId'])
                else:
                    s=doc['_source']
                    log=s.get('auditd',{}).get('log',{})
                    when=old['clock'](s['@timestamp'])
                    host=s['host']['name']
                    p=s.get('process',{})
                    if (host in ('k8s01','k8s02') and old['phase'](when)=='during'
                            and log.get('record_type')=='SYSCALL' and log.get('SYSCALL')=='execve'
                            and p.get('executable')=='/usr/bin/mount' and log.get('success') is True):
                        mounts.append(i)
                        host_ids.add((host,s['host']['id']))
                        execve.append((i,host,int(p['pid']),when))
                    if not old['audit_candidate'](s) or log.get('success') is not True:continue
                    retain=(doc['_index'],doc['_id'])
                if old['phase'](when)!='during':continue
                during[host]+=1
                distinct.add(retain)
                if host.split('.')[0] in ('k8s01','k8s02'):node_shells[host]+=1
        if n!=i or sum(during.values())!={'auditd':9495,'defender':7796}[source]:raise ValueError('replay drift')
        summary[source]=dict(rows=n,sha256=old['PINNED'][source],end005_matches=sum(during.values()),
                distinct_keys=len(distinct),distinct_hosts=len(during),end005_at_cluster_nodes=sum(node_shells.values()))
        if source=='auditd':summary[source]['mount_execve_source_lines']=mounts
    if any(len({q[1] for q in ids if q[0]==node})!=1 for ids in (host_ids,device_ids) for node in {v[0] for v in ids}):
        raise ValueError('Host identity ambiguity')
    potential={i:[(j,(t2-t)//timedelta(microseconds=1)) for j,h2,p2,t2 in execve
                  if h==h2 and p==p2 and abs((t2-t).total_seconds())<=1] for i,(h,p,t) in dpe.items()}
    agreed=[dict(dpe_line=i,auditd_line=q[0][0],auditd_minus_dpe_us=q[0][1]) for i,q in potential.items() if len(q)==1 and
            sum(any(v[0]==q[0][0] for v in linked) for linked in potential.values())==1]
    summary['mount_comparison']=dict(unit='Same unique lab host name, executable and PID, absolute time difference at most 1s, one-to-one only',
        dpe=len(dpe),auditd=len(execve),linked=len(agreed),pairs=agreed)
    return summary

if __name__=='__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('--repo',type=Path,required=True)
    cli.add_argument('--dataset',type=Path,required=True)
    args=cli.parse_args()
    print(json.dumps(check(args.dataset,args.repo),indent=2))
