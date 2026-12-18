"""Labeled, isolated synthetic events. Run with Python 3.11+ and PyYAML 6."""
from copy import deepcopy
import json
from replay import normalize,unique,predicates,evaluate,timing,required,us
def sample(kind='serviceaccount',res='secrets',verb='get',ns='test',code=200):
    actor=(dict(username='system:serviceaccount:test:automation',groups=['system:authenticated','system:serviceaccounts:test'])
           if kind=='serviceaccount' else dict(username='operator',groups=['system:authenticated']))
    obj=dict(resource=res,apiVersion='v1')
    if ns:obj['namespace']=ns
    path='/api/v1/'+('namespaces/'+ns+'/' if ns else '')+res
    if verb=='get':
        obj['name']='example';path+='/example'
    a=dict(user=actor,stage='ResponseComplete',verb=verb,auditID='request-a',stageTimestamp='2026-01-03T03:04:59.999Z',
           requestURI=path,responseStatus={'code':code},objectRef=obj)
    if res=='pods':
        a['requestObject']={'spec':{'volumes':[{'name':'alias-a','secret':{'secretName':'test-only'}}],
                  'containers':[{'volumeMounts':[{'name':'alias-a','mountPath':'/directory'}]}]}}
    return a
def tests():
    p=predicates()
    result={}
    def one(name,a,want=(),scope='cluster-a',line=42):
        row=normalize(a,scope,line)
        got=evaluate(row,p)
        required(name not in result and got==want,f'{name} expected {want} but got {got}')
        result[name]=got
    for v in ['get','list']:
        one('approved sync '+v,sample(verb=v),(1,))
        one('approved app with stale rights '+v,sample(verb=v,code=403),(2,))
        for status in (201,400,401,404,429,500,'200',[200],True,None):
            one(v+'_'+repr(status),sample(verb=v,code=status))
    one('authorized cluster inventory',sample('user',verb='list',ns=''),(3,))
    one('service scope overlap',sample(verb='list',ns=''),(1,3))
    one('cluster list denied',sample(verb='list',ns='',code=403),(2,))
    one('human namespaced list',sample('user',verb='list'))
    one('human get',sample('user'))
    one('missing namespace get',sample(ns=''))
    one('wrong resource',sample(res='configmaps'))
    one('watch excluded',sample(verb='watch'))
    one('uppercase verb',sample(verb='GET'))
    one('missing audit key',dict(sample(),auditID=''))
    one('empty source',sample(),scope='')
    one('no row id',sample(),line=0)
    one('wrong stage',dict(sample(),stage='ResponseStarted'))
    one('missing stage clock',dict(sample(),stageTimestamp=None))
    one('impersonation',dict(sample(),impersonatedUser={'username':'x'}))
    for label,actor in [('auth missing',{}),('anonymous',{'username':'system:anonymous','groups':['system:authenticated']}),
         ('invalid service name',dict(sample()['user'],username='system:serviceaccount:test:a:b')),
         ('namespace group mismatch',dict(sample()['user'],username='system:serviceaccount:other:automation')),
         ('array principal',dict(sample()['user'],username=['test'])),('scalar groups',dict(sample()['user'],groups='system:authenticated'))]:
        one(label,dict(sample(),user=actor))
    for k,value in [('namespace',''),('apiGroup','example.org'),('apiVersion','v2'),('name','other'),('subresource','status')]:
        a=sample();a['objectRef'][k]=value;one('changed '+k,a)
    a=sample(verb='list');a['objectRef'].pop('namespace');one('missing namespace cannot create a cluster hit',a)
    pod=sample(res='pods',verb='create',code=201)
    one('approved rollout',pod,(4,))
    one('human pod',sample('user','pods','create',code=201))
    one('denied pod',dict(pod,responseStatus={'code':403}))
    one('not a create',dict(pod,verb='list'))
    one('unknown request body',dict(pod,requestObject=None))
    for suffix in ['?dryRun=All','?dryRun','?dryRun=&fieldManager=test','?%64ryRun=All','/binding']:
        one('dry or not root '+suffix,dict(pod,requestURI=pod['requestURI']+suffix))
    one('unrelated query option',dict(pod,requestURI=pod['requestURI']+'?fieldManager=test'),(4,))
    for label,delta in [('missing reference',{'secret':{}}),('empty name',{'secret':{'secretName':''}}),
         ('mismatched alias',{'name':'alias-b'}),('projected volume',{'secret':None,'projected':{}}),('scalar instead of object',{'secret':'x'})]:
        a=deepcopy(pod);a['requestObject']['spec']['volumes'][0].update(delta);one(label,a)
    a=deepcopy(pod);a['requestObject']['spec']['volumes']*=2;one('ambiguous alias',a)
    a=deepcopy(pod);a['requestObject']['spec']['containers'][0]['volumeMounts'][0].pop('mountPath');one('missing mount path',a)
    a=deepcopy(pod);s=a['requestObject']['spec'];s['initContainers']=s.pop('containers');one('init container',a,(4,))
    a=deepcopy(pod);s=a['requestObject']['spec'];s['containers'][0]['volumeMounts']*=2;one('multiple mounts count one request',a,(4,))
    a=deepcopy(pod);s=a['requestObject']['spec'];s['containers'][0]['volumeMounts']=[];one('unmounted secret',a)
    a=deepcopy(pod);s=a['requestObject']['spec'];s['volumes'][0].update(name='alias-b');s['volumes'].append({'name':'alias-a','emptyDir':{}});one('cross-element false association',a)
    x=normalize(sample(),'c',1)
    group={'repeated reads':([x,x,dict(x,SourceLine=2)],1),'two clusters':([x,dict(x,ClusterKey='z')],2),
           'conflicting result':([x,dict(x,ResultCode=403)],0),'two independent audit IDs':([x,dict(x,AuditId='request-b')],2)}
    for label,(batch,n) in group.items():
        required(len(unique(batch))==n and unique(batch)==unique(batch[::-1])[::-1],label)
    ticks={'right boundary':([(300000000,300000000)],300,0,(1,0,0)),
           'one microsecond too late':([(0,300000001)],300,0,(0,1,0)),
           'late recovered':([(0,300000001)],600,0,(1,0,0)),
           'overlap':([(0,1)],600,0,(1,0,1)),
           'extra latency':([(299000000,299000000)],300,180,(0,1,0))}
    for label,(batch,w,l,want) in ticks.items():
        required(tuple(timing(batch,w,l).values())==want,label)
    return dict(raw_cases=len(result),positive_cases=sum(bool(t) for t in result.values()),labels=result,
                uniqueness=list(group),timing=list(ticks),checks=len(result)+len(group)+len(ticks))
if __name__=='__main__':print(json.dumps(tests(),indent=2,sort_keys=True))
