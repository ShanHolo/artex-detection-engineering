"""Independent expected positives and adapter boundaries for the network chapter."""
import json,runpy
from pathlib import Path
from replay import (HERE, T0, T1, source_plans, hits, check, first_copy, normalize,
                    path_class, host_class, viewpoint)

def tests():
    lab=runpy.run_path(str(HERE/'native/run.py'))
    rows,labels,names=lab['network_cases']()
    plans=source_plans()
    found={k:[] for k in plans}
    for i,r in enumerate(rows):
        for rid in hits(r,plans):
            found[rid].append(i)
    check(found==labels,'Network fixture mismatch')
    checks=[]
    def expect(name,test):
        check(test,name)
        checks.append(name)
    for x,w in [('/uploads/abc.ASHX?flag=1','upload_handler'),('/Uploads/file.aspx','upload_handler'),
                ('/uploads/dir/abc.AsHx','upload_handler'),('/uploads/.aspx','other'),
                ('/public/uploads/file.ashx','other'),('/uploads/x.aspx/b','other'),
                ('/file?name=abc.tgz','other'),('/a.TAR.GZ?q','tar_gzip'),
                ('/x.tgz','tar_gzip'),('/x.tgz.tmp','other'),('/file.py.txt','other'),
                ('/file.py?d','python'),('/file%2Epy','other'),('//host/file.py','other'),
                ('http://host/x.py','other'),('/.py','other'),(None,'other')]:
        expect('path '+str(x),path_class(x)==w)
    host='192.0.2.2'
    for v,y in [(host,True),(host+':9911',True),(host+':80',False),(host+'.bad',False),
                ('192.0.2.9',False),(host+'@example',False),(None,False),(' '+host,False)]:
        expect('host '+str(v),(host_class(v,host,9911)=='matching_ipv4')==y)
    peer='10.10.1.30'
    for sensor,a,b,p,v in [
        ('web01',peer,'10.10.1.20',80,'portal'),('egress01b',peer,'1.1.1.1',80,'egress'),
        ('egress01b','10.10.0.4','1.1.1.1',80,'other'),('egress01c',peer,'10.10.1.20',80,'other'),
        ('lnx01','10.10.3.11',peer,1023,'other'),('lnx01b','10.10.3.11',peer,1024,'peer_high'),
        ('lnx01','10.10.1.20',peer,9911,'peer_high'),('k8s02','10.10.3.11',peer,9911,'other'),
        ('lnx01',peer,peer,9911,'other'),('lnx01','192.0.2.1',peer,9911,'other')]:
        expect('sensor '+sensor+' '+a+' '+str(p),viewpoint(sensor,a,b,p)==v)
    test={'ts':T0//1000000,'uid':'unit','trans_depth':1,'id.orig_h':'10.10.1.20',
          'id.resp_h':peer,'id.resp_p':9911,'uri':'/a.py','method':'GET','host':peer}
    norm=lambda **args:normalize(test|args,'lnx01',1)
    expect('missing status survives for a request',norm()['StatusCode']==0 and hits(norm(),plans)==['AOF-NET-003'])
    expect('two requests on a connection',norm()['RecordId']!=norm(trans_depth=2)['RecordId'])
    expect('invalid depth',norm(trans_depth=0) is None)
    expect('missing uid',norm(uid='') is None)
    expect('boolean depth',norm(trans_depth=True) is None)
    expect('malformed tuple',norm(**{'id.resp_p':-1}) is None)
    expect('lookalike responses',not hits(norm(method='get'),plans))
    seen={}
    expect('new transaction',first_copy(seen,'one','a'))
    expect('exact repeat',not first_copy(seen,'one','a'))
    try:
        first_copy(seen,'one','b')
    except ValueError:
        checks.append('conflicting duplicate rejected')
    else:
        raise ValueError('conflict was accepted')
    return dict(synthetic_http_rows=len(rows),selected_indices=found,adapter_controls=len(checks),checks=checks)

if __name__=='__main__':
    print(json.dumps(tests(),indent=2,sort_keys=True))
