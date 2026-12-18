"""Control suite for Review 02's COR-009 source adapter. No files or services required."""
import json
from uuid import UUID
from cloud import match, START, iso, require

def gid(number):return str(UUID(int=number))
def base():
    principal=gid(4)
    signin=dict(TenantId=gid(1),AADTenantId=gid(2),AppId=gid(3),ServicePrincipalId=principal,
        ResourceIdentity=gid(5),UniqueTokenIdentifier='SyntheticToken',Id=gid(6),
        Category='ManagedIdentitySignInLogs',ResourceDisplayName='Azure Key Vault',ResultType='0',
        ServicePrincipalName='k8s02',CreatedDateTime=iso(START),TimeGenerated=iso(START+130000000))
    denied=dict(TenantId=gid(1),identity_claim_iss_s='https://sts.windows.net/'+gid(2)+'/',
        identity_claim_appid_g=gid(3),identity_claim_oid_g=principal,identity_claim_aud_g=gid(5),
        identity_claim_uti_s='SyntheticToken',CorrelationId=gid(7),_ResourceId='lab-vault',
        identity_claim_xms_mirid_s='/subscriptions/'+gid(8)+'/resourceGroups/test/providers/Microsoft.Compute/virtualMachines/k8s02',
        ResourceProvider='MICROSOFT.KEYVAULT',Category='AuditEvent',OperationName='SecretList',
        httpStatusCode_d=403,ResultSignature='Forbidden',isRbacAuthorized_b=False,
        ResultType='Success',TimeGenerated=iso(START+174968))
    return signin,denied
def trusted(node,path,ws,a,b):
    if path!=base()[1]['identity_claim_xms_mirid_s'].lower() or ws!=gid(1):return None
    return dict(cluster='cluster',vm='device')
def run():
    s,d=base()
    observations={}
    def test(name,count=0,S=None,D=None,binding=trusted):
        left=enumerate(S if S is not None else [s],1)
        right=enumerate(D if D is not None else [d],1)
        outputs=match(left,right,binding)
        require(len(outputs)==count and len({r['link'] for r in outputs})==count,name)
        observations[name]=count
    test('same token and explicit refusal despite general success',1)
    test('authorized test of a forbidden operation remains visible',1,S=[dict(s,ApprovedSimulation=True)])
    test('missing sign-in',S=[])
    test('missing refusal',D=[])
    test('same source records reread',1,S=[s,s],D=[d,d])
    test('one token used for two distinct operations',2,D=[d,dict(d,CorrelationId=gid(18))])
    test('another sign-in with same token',S=[s,dict(s,Id=gid(21))])
    test('conflicting sign-in re-read',S=[s,dict(s,ResultType='1')])
    test('conflicting resource re-read',D=[d,dict(d,httpStatusCode_d=200)])
    test('no trusted node mapping',binding=lambda *_:None)
    test('no general status field',1,D=[{k:v for k,v in d.items() if k!='ResultType'}])
    for key in s:
        if key!='TimeGenerated':test('missing sign-in '+key,S=[{k:v for k,v in s.items() if k!=key}])
    for key in d:
        if key!='ResultType':test('missing operation '+key,D=[{k:v for k,v in d.items() if k!=key}])
    for k in ('TenantId','AADTenantId','AppId','ServicePrincipalId','ResourceIdentity'):
        test('mismatched '+k,S=[dict(s,**{k:gid(15)})])
    for k,v in dict(Category='ServicePrincipalSignInLogs',ResourceDisplayName='Microsoft Graph',
                    ServicePrincipalName='k8s01',ResultType='1',UniqueTokenIdentifier='synthetictoken').items():
        test('wrong sign-in '+k,S=[dict(s,**{k:v})])
    for k,v in dict(httpStatusCode_d=200,ResultSignature='OK',isRbacAuthorized_b=True,
                    OperationName='SecretGet',Category='Other',ResourceProvider='Other',
                    identity_claim_iss_s='https://untrusted.invalid/'+gid(2)+'/',
                    identity_claim_xms_mirid_s=d['identity_claim_xms_mirid_s'].replace('test/','other/')).items():
        test('wrong operation '+k,D=[dict(d,**{k:v})])
    test('null RBAC',D=[dict(d,isRbacAuthorized_b=None)])
    test('integer RBAC',D=[dict(d,isRbacAuthorized_b=0)])
    test('multivalue sign-in identity rejected',S=[dict(s,ServicePrincipalId=[s['ServicePrincipalId']])])
    test('multivalue denial identity rejected',D=[dict(d,identity_claim_oid_g=[s['ServicePrincipalId']])])
    for delta,expected in [(-1,0),(0,0),(1,1),(299999999,1),(300000000,0),(300000001,0)]:
        test('delta_us '+str(delta),expected,D=[dict(d,TimeGenerated=iso(START+delta))])
    return dict(cases=len(observations),expected_match_counts=observations)
if __name__=='__main__':print(json.dumps(run(),indent=2))

