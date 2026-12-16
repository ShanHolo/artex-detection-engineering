"""Additional hand-labelled controls for sigma13.py. No host data or remote services."""
from collections import defaultdict
from copy import deepcopy
from sigma13 import normalize,enrich,project,ensure,select,add_ms,fx

def exercise(rules):
    base,_=normalize(True)
    checks=defaultdict(list)
    def run(rule,name,subset,count,assertion=lambda out: True):
        table=defaultdict(list,deepcopy(subset))
        enrich(table)
        out,_=project(rule,rules[rule],table)
        ensure(len(out)==count and assertion(out),f"{rule}/{name} unexpected output {out}")
        checks[rule].append(name)
    web='W3CIISLog';activity='AzureActivity';sign='AADServicePrincipalSignInLogs'
    win='SecurityEvent';audit='AuditLogs';iis='MizanIIS_CL';waf='AGWFirewallLogs'
    req=base[web][0]
    def request(method,status,path,host='server',site='a',ms=10,idx=0):
        return add_ms({**req,'_id':str(idx),'cs-method':method,'sc-status':status,'cs-uri-stem':path,
                       'Computer':host,'s-sitename':site},ms)
    rid='WEB-001'
    for m,s,p,n,kind in [('get',206,'/BACKUPS/snapshot.SQL.ZIP',1,'Partial Content'),
                         ('GET',200,'/x/Backups/name.bAk',1,'OK'),('GET',404,'/backups/x.bak',0,''),
                         ('GET',200,'/backups2/x.sql',0,''),('GET',200,'/backups/x.sql.txt',0,'')]:
        run(rid,f'{m} {s} {p}',{web:[request(m,s,p)]},n,lambda rows:not rows or rows[0]['ResponseKind']==kind)
    rid='WEB-002'
    def series(count,host='srv',ms=0):
        return [request('pOsT',202,'/p',host=host,ms=ms,idx=i) for i in range(count)]
    for name,rows,n in [('threshold minus one',series(999),0),('exact threshold',series(1000),1),
                ('empty host',series(1000,''),0),('different hosts',series(999)+series(1,'alt'),0),
                ('across UTC minute',series(999,ms=59999)+series(1,ms=60000),0)]:
        run(rid,name,{web:rows},n,lambda out:not out or out[0]['Requests']==1000)
    rid='WEB-003';a=request('POST',200,'/uPloadS/handler.aSHx')
    for name,b,n in [('same handler',dict(a,_id='b'),1),('different site',dict(a,_id='b',**{'s-sitename':'b'}),2),
            ('missing site',dict(a,_id='b',**{'s-sitename':''}),2),('different bucket',add_ms(dict(a,_id='b'),300000),2),
            ('wrong directory',dict(a,_id='b',**{'cs-uri-stem':'/uploads2/handler.ashx'}),1)]:
        run(rid,name,{web:[a,b]},n,lambda out:sum(x['Requests'] for x in out)==(1 if name=='wrong directory' else 2))
    seq=base[activity];vm=seq[0]
    rid='CLD-001'
    for name,d,n,linked in [('success',{},1,True),('succeeded',dict(ActivityStatusValue='SUCCEEDED'),1,True),
                    ('failure',dict(ActivityStatusValue='Failure'),0,False),
                    ('missing key',dict(CorrelationId=''),1,False),('invalid delimiter',dict(CorrelationId='a|b'),1,False)]:
        run(rid,name,{activity:[dict(vm,**d)]},n,lambda out:not out or bool(out[0]['GuestKey'])==linked)
    rid='CLD-002';vm1=seq[5];vm2=seq[7]
    for name,b,n in [('distinct VM',vm2,1),('duplicate normalized VM',dict(vm2,_ResourceId=' /SYNTHETIC/VM1 '),0),
                      ('different subscription',dict(vm2,SubscriptionId='other'),0),
                      ('empty VM',dict(vm2,_ResourceId=''),0),('other minute',add_ms(vm2,60000),0)]:
        run(rid,name,{activity:[vm1,b]},n)
    rid='CLD-003'
    for op,n in [('listKeys',1),('listAccountSas',1),('listServiceSas',1),('listKeysExtra',0),('read',0)]:
        r=dict(vm,OperationNameValue=('Microsoft.Storage/storageAccounts/'+op+'/action').upper())
        run(rid,op,{activity:[r]},n,lambda out:not out or out[0]['StorageOperation']==op)
    rid='CLD-004';grant=base[audit][0]
    for name,t,txt,n in [('quoted template','User','"'+fx.GLOBAL_ADMIN+'"',1),('wrong target','Group',fx.GLOBAL_ADMIN,0),
               ('incorrect template','User',fx.OTHER,0),('wrong property','User',fx.GLOBAL_ADMIN,0),
               ('wrong result','User',fx.GLOBAL_ADMIN,0)]:
        prop={'displayName':'not.Role.TemplateId' if name=='wrong property' else 'Role.TemplateId','newValue':txt}
        b=dict(grant,TargetResources=[dict(type=t,modifiedProperties=[prop])])
        if name=='wrong result': b['Result']='failure'
        run(rid,name,{audit:[b]},n)
    rid='CLD-005';app=base[audit][4]
    for name,b,n,linked in [('outer spaces',dict(app,OperationName='  '+app['OperationName']),1,True),
             ('two applications',dict(app,TargetResources=app['TargetResources']*2),1,False),
             ('wrong object type',dict(app,TargetResources=[dict(type='User',id=fx.ACTOR)]),1,False),
             ('failed',dict(app,Result='failure'),0,False),('unrelated event',dict(app,OperationName='Read'),0,False)]:
        run(rid,name,{audit:[b]},n,lambda out:not out or bool(out[0]['ApplicationObjectId'])==linked)
    rid='AD-001';issued=base[win][0];receipt=base[win][14]
    for name,rows,state in [('no receipt',[issued],'unseen'),('ambiguous receipt',[issued,receipt,receipt],'ambiguous'),
              ('five-minute limit',[issued,add_ms(receipt,-299999)],'unique_receipt'),
              ('just outside',[issued,add_ms(receipt,-300000)],'outside_window'),
              ('missing serial',[dict(issued,SerialNumber=''),receipt],'insufficient_keys')]:
        run(rid,name,{win:rows},1,lambda out:out[0]['ReceiptState']==state)
    rid='AD-002';reset=base[win][5]
    for name,b,n in [('case insensitive',dict(reset,TargetUserName='ADM.USER'),1),
                      ('prefix mismatch',dict(reset,TargetUserName='xadm.user'),0),('missing SID',dict(reset,TargetSid=''),1),
                      ('another event',dict(reset,EventID=4738),0),('no target',dict(reset,TargetUserName=''),0)]:
        run(rid,name,{win:[b]},n,lambda out:name!='missing SID' or out[0]['ContextState']=='insufficient_keys')
    rid='AD-003';failure=base[win][9];logon=base[win][16]
    for name,rows,n,m in [('unique source',[failure,logon],1,1),('duplicate context',[failure,logon,logon],1,0),
                     ('later logon',[failure,add_ms(logon,11)],1,0),('success',[dict(failure,Keywords='0x8020000000000000')],0,0),
                     ('different mask',[dict(failure,AccessMask='0x200')],0,0)]:
        run(rid,name,{win:rows},n,lambda out:not out or out[0]['MatchedSourceRows']==m)
    rid='COR-001';login=base[sign][0]
    for name,s,b,n in [('strictly after',login,add_ms(vm,1001),1),('equal time',login,add_ms(vm,1000),0),
             ('across five-minute boundary',add_ms(login,299999),add_ms(vm,300000),0),
             ('missing principal',dict(login,ServicePrincipalId=''),add_ms(vm,1001),0),
             ('different tenant',dict(login,AADTenantId=fx.OTHER),add_ms(vm,1001),0)]:
        run(rid,name,{sign:[s],activity:[b]},n)
    rid='COR-002';gateway=base[waf][0];webrow=base[iis][0]
    for name,gs,b,n in [('IIS first',[gateway],webrow,1),('WAF first',[gateway],add_ms(webrow,1040),1),
             ('duplicate second',[gateway,add_ms(gateway,1090)],webrow,1),
             ('two minute boundary',[add_ms(gateway,119999)],add_ms(webrow,120000),0),
             ('invalid shared trace',[dict(gateway,TransactionId='bad')],dict(webrow,TraceId='bad'),0)]:
        run(rid,name,{waf:gs,iis:[b]},n,lambda out:not out or (out[0]['WafSeconds']==1 and out[0]['WafRows']==len(gs)))
    ensure(len(checks)==13 and all(len(v)==5 for v in checks.values()),'Boundary exercise incomplete')
    # Deliberately test where a permissive event backend would accept a value in a multivalue field.
    multi=dict(failure,AccessMask=['0x100','0x200'])
    any_value=select(rules['AD-003'][0],multi)
    scalar_guard=len(multi['AccessMask'])==1 and any_value
    ensure(any_value and not scalar_guard,'expected multi-value policy difference')
    return dict(controlled_cases=sum(map(len,checks.values())),passed=dict(checks),
                attribute_probe={'rule':'AD-003','mask_shape':'two values, one matching',
                'permissive_any_value_model':any_value,'esql_single_value_policy':scalar_guard,
                'caveat':'A mapping which accepts any matching array element must enforce the same single-value guard as the ES query. This probe models array matching, not a measured backend response.'})
