"""Read the WEB01 disk offline. Return identifiers and digests, never file contents."""
import argparse, csv, gzip, hashlib, io, json, os, re, struct, subprocess
from collections import Counter, defaultdict
from datetime import datetime, timezone, timedelta
from pathlib import Path, PurePosixPath
from diskprep import VHD, SIZE

HERE=Path(__file__).resolve().parent
SCOPE='air-ds-2026-001-v1'
PREFIX='c:/inetpub/mizanpay/uploads/'
SNAPSHOT='2026-12-07T07:31:47.882091Z'
UPLOAD_SHA='9d9ae22693ed162ccfcfd35a8cc60e03f0d07f7f447d49a964dfce058a649f09'
FIRST='2026-12-06T18:46:01Z'
STOP='2026-12-07T00:05:04Z'
OFFSET='237568'
EPOCH=datetime(1970,1,1,tzinfo=timezone.utc)

def check(test,msg):
    if not test:raise ValueError(msg)

def digest(b):
    return hashlib.sha256(b).hexdigest()

def milliseconds(when):
    dt=datetime.fromisoformat(when)
    check(dt.utcoffset()==timedelta(0),'UTC time required')
    return (dt-EPOCH)//timedelta(milliseconds=1)

def verify(image):
    check(image.stat().st_size==SIZE,'Unexpected image length')
    with image.open('rb') as f:
        check(hashlib.file_digest(f,'sha256').hexdigest()==VHD,'Wrong snapshot digest')

def read(tool,image,*args):
    tail=[*args,str(image)] if tool=='ifind' else [*args[:-1],str(image),args[-1]]
    return subprocess.check_output([tool,'-i','raw','-o',OFFSET,'-f','ntfs',*tail],
                                   env=dict(os.environ,TZ='UTC',LC_ALL='C'))

def allocated(image):
    directory=read('ifind',image,'-n','/inetpub/mizanpay/uploads').decode().strip()
    check(directory=='150124','Unexpected upload directory reference')
    lines=read('fls',image,'-u','-r','-p',directory).decode().splitlines()
    for i,line in enumerate(lines,1):
        m=re.fullmatch(r'r/r (\d+)-128-(\d+):\t([^\t]+)',line)
        if not m:continue
        rel=m[3].casefold()
        if ':' in rel or '..' in rel.split('/') or rel.startswith('/'):continue
        yield i, int(m[1]),m[1]+'-128-'+m[2],PREFIX+rel

def content_class(b):
    if re.match(rb'^\s*<%@\s*(?:WebHandler|Page)\b[^>]{0,800}?%>',b.removeprefix(b'\xef\xbb\xbf'),re.I):
        return 'aspnet'
    if len(b)>=64 and b[:2]==b'MZ':
        pos=struct.unpack_from('<I',b,60)[0]
        if 64<=pos<=len(b)-26 and b[pos:pos+4]==b'PE\0\0':
            sections=struct.unpack_from('<H',b,pos+6)[0]
            hdr=struct.unpack_from('<H',b,pos+20)[0]
            magic=struct.unpack_from('<H',b,pos+24)[0]
            if 0<sections<=96 and magic in (0x10b,0x20b) and hdr>=96 and pos+24+hdr+40*sections<=len(b):
                return 'pe'
    return 'other'

def observation(x,day=SNAPSHOT):
    ext=PurePosixPath(x['path']).suffix
    kind='executable' if x['class']=='pe' or ext=='.exe' else 'handler' if ext in ('.ashx','.aspx') else 'other'
    ref=str(x['entry'])+':'+str(x['sequence'])
    key='|'.join((SCOPE,'web01',VHD,ref,x['path'],x['sha256']))
    return dict(Scope=SCOPE,Device='web01',TimeGenerated=day,RecordId=digest(key.encode()),
                Artifact='disk',Location='upload',ItemKind=kind,ContentClass=x['class'],
                State='allocated',Reference=ref,SourceLine=x['line'])

def files(image):
    from concurrent.futures import ThreadPoolExecutor
    items=list(allocated(image))
    check(len(items)==1223 and len(set(t[3] for t in items))==len(items),'Upload inventory')
    def one(spec):
        line,entry,attribute,path=spec
        meta=read('istat',image,str(entry)).decode()
        seq=re.search(r'^Entry: (\d+)\s+Sequence: (\d+)',meta,re.M)
        check(seq and int(seq[1])==entry and '\nAllocated File\n' in meta,'File reference')
        data=read('icat',image,attribute)
        info=dict(path=path,entry=entry,sequence=int(seq[2]),line=line,
                  sha256=digest(data),size=len(data))
        info['class']=content_class(data)
        return info,data
    with ThreadPoolExecutor(max_workers=4) as pool:
        yield from pool.map(one,items)

def uploads(ds):
    src=ds/'Azure Logs/law-mizan-soc/MizanUpload_CL.jsonl.gz'
    data=src.read_bytes()
    check(digest(data)==UPLOAD_SHA,'Upload log hash')
    out=defaultdict(list)
    for i,line in enumerate(gzip.GzipFile(fileobj=io.BytesIO(data)),1):
        r=json.loads(line)
        if not milliseconds(FIRST)<=milliseconds(r['TimeGenerated'])<milliseconds(STOP):continue
        if r.get('Decision')!='accepted':continue
        p=str(r.get('SavedPath','')).casefold()
        if not re.fullmatch(r'/uploads/[a-z0-9._/-]+\.as[ph]x',p) or '..' in p.split('/'):continue
        check(r['Computer'].lower().split('.')[0]=='web01','Untrusted source')
        path='c:/inetpub/mizanpay'+p
        value=r['Sha256'].lower()
        check(re.fullmatch(r'[0-9a-f]{64}',value) is not None,'Digest format')
        # In this export the Size column includes a suffix of the log message.
        n=str(r['Size']).split()[0]
        check(n.isdecimal(),'Invalid byte length')
        out[path].append(dict(line=i,ms=milliseconds(r['TimeGenerated']),utc=r['TimeGenerated'],size=int(n),sha256=value))
    return out

def link(history,files_at_path):
    facts=[]
    matched=[]
    for path,batch in sorted(history.items()):
        h=sorted(batch,key=lambda r:r['ms'])
        check(len({x['line'] for x in h})==len(h),'Duplicate source reference')
        if len({x['sha256'] for x in h})<2:continue
        if len({x['ms'] for x in h})!=len(h) or h[0]['sha256']==h[-1]['sha256']:continue
        if not h[0]['ms']<h[-1]['ms']<milliseconds(SNAPSHOT):continue
        key=digest('|'.join((SCOPE,'web01',path,VHD)).encode())
        def fact(stage,ms,ref):
            facts.append(dict(Scope=SCOPE,Device='web01',Stream='revision',Stage=stage,
                              LinkId=key,RecordId=digest((key+'|'+ref).encode()),EventMs=ms))
        for stage,r in (('initial',h[0]),('latest',h[-1])):
            fact(stage,r['ms'],'upload/'+str(r['line']))
        candidates=[x for x in files_at_path if x['path']==path]
        if len(candidates)!=1:continue
        disk=candidates[0]
        if not (disk['class']=='aspnet' and disk['sha256']==h[-1]['sha256'] and disk['size']==h[-1]['size']):continue
        fact('snapshot',milliseconds(SNAPSHOT),'disk/'+str(disk['entry'])+':'+str(disk['sequence']))
        matched.append(dict(path=path,history=h,entry=disk['entry'],sequence=disk['sequence']))
    return matched,facts

def replay(image,ds,callback=None):
    rows=[]
    for info,data in files(image):
        if callback:callback(info,data)
        rows.append(info)
    subset=[{k:x[k] for k in ('entry','sequence','path','sha256','size')} for x in rows
            if PurePosixPath(x['path']).suffix in ('.aspx','.ashx','.exe')]
    subset.sort(key=lambda x:x['entry'])
    check(len(subset)==24,'Handler and EXE path count')
    ds_paths=uploads(ds)
    matched,facts=link(ds_paths,rows)
    def by(field):
        return dict(sorted(Counter(r[field] for r in rows).items()))
    def view(x):
        return dict(name=PurePosixPath(x['path']).name,entry=x['entry'],sequence=x['sequence'],
                    size=x['size'],sha256=x['sha256'],content=x['class'],line=x['line'])
    specific=[view(x) for x in rows if x['class'] in ('pe','aspnet') or PurePosixPath(x['path']).suffix in ('.ashx','.aspx','.exe')]
    report=dict(snapshot_utc=SNAPSHOT,vhd_sha256=VHD,total=len(rows),unique_sha256=len(by('sha256')),
                bytes=sum(x['size'] for x in rows),types=by('class'),selected=specific,
                accepted_paths=len(ds_paths),accepted_rows=sum(map(len,ds_paths.values())),revisions=matched)
    return report,subset,[observation(x) for x in rows],facts

def write(path,rows):
    if path:
        with path.open('x') as out:json.dump(rows,out,indent=2,sort_keys=True);out.write('\n')

if __name__=='__main__':
    os.umask(0o077)
    cli=argparse.ArgumentParser()
    for arg in ('image','dataset','disk','observations','facts'):
        cli.add_argument('--'+arg,type=Path,required=True)
    a=cli.parse_args()
    verify(a.image)
    result,inventory,obs,facts=replay(a.image,a.dataset)
    for path,rows in ((a.disk,inventory),(a.observations,obs),(a.facts,facts)):write(path,rows)
    print(json.dumps(result,indent=2,sort_keys=True))
