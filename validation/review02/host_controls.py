"""Independent, synthetic unit checks for the path parser and IP assignment."""
from host import mount_record, device, BRACKET, check

def run():
    uid='11111111-2222-3333-4444-555555555555'
    path='/var/lib/kubelet/pods/'+uid+'/volumes/kubernetes.io~secret/test-name'
    stamp='2026-01-01T10:00:00Z'
    event=dict(ActionType='ProcessCreated', FileName='mount', FolderPath='/usr/bin/mount',
               InitiatingProcessFileName='k3s', InitiatingProcessFolderPath='/usr/lib/lab/k3s',
               ProcessCreationTime=stamp, Timestamp=stamp, DeviceId='device-a',
               DeviceName='vm-a', ReportId=1, ProcessCommandLine='mount '+path)
    def parse(**changes):
        return mount_record(1,dict(event,**changes))

    cases=[
        ('baseline',{},'secret'),
        ('quoted',dict(ProcessCommandLine='mount "'+path+'"'),'secret'),
        ('other class',dict(ActionType='FileCreated'),None),
        ('different program',dict(FileName='umount'),None),
        ('different executable',dict(FolderPath='/tmp/mount'),None),
        ('different parent',dict(InitiatingProcessFileName='other'),None),
        ('parent suffix',dict(InitiatingProcessFolderPath='/srv/not-k3s'),None),
        ('missing timestamp',dict(ProcessCreationTime=''),None),
        ('missing device',dict(DeviceId=''),None),
        ('missing report',dict(ReportId=None),None),
        ('empty command',dict(ProcessCommandLine=''),None),
        ('unfinished quote',dict(ProcessCommandLine='mount "'+path),None),
        ('look-alike program',dict(ProcessCommandLine='unmount '+path),None),
        ('extra path prefix',dict(ProcessCommandLine='mount /tmp'+path),None),
        ('alias traversal',dict(ProcessCommandLine='mount '+path+'/../fake'),None),
        ('wrong UID format',dict(ProcessCommandLine='mount '+path.replace(uid,'short')),None),
        ('similar path token',dict(ProcessCommandLine='mount '+path.replace('~secret','~secret-extra')),None),
        ('other storage',dict(ProcessCommandLine='mount '+path.replace('~secret','~configmap')),None),
        ('projected distinct',dict(ProcessCommandLine='mount '+path.replace('~secret','~projected')),'projected'),
    ]
    for name,change,kind in cases:
        row=parse(**change)
        check((row is None and kind is None) or (row is not None and row['kind']==kind and row['uid']==uid and row['volume']=='test-name'),name)
    t=20*BRACKET
    def resolve(offsets):
        return device({'ip':[(t+dt,'node','id',n) for n,dt in enumerate(offsets)]},'ip',t)
    check(resolve([-BRACKET,BRACKET])==('node','id'),'closed snapshot boundary')
    check(resolve([-BRACKET-1,BRACKET]) is None,'prior snapshot too old')
    check(resolve([-BRACKET,BRACKET+1]) is None,'next snapshot too late')
    check(resolve([0,1]) is None,'tie is not strict bracketing')
    print(f'PASS {len(cases)} parser controls and 4 inventory controls')

if __name__=='__main__':run()
