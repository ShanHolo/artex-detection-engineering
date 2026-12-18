"""Verify the WEB01 capture and prepare a sparse read-only image offline. Never mount it."""
import os,subprocess,hashlib,zipfile,threading,sys,json,time,shutil
from pathlib import Path
ZIP='8717b07860a8fb19d73f94100c6d0545ed0ebd185db00b3445b1596d87a88630'
ZST='a81c1eebe53a69fe88bbb831bc6ff32e6b3ee9ac61d788a9ce5e1a1db5f92716'
VHD='d32549d9ee7756a17926751593e7ccee106ace8cff656e33fdcbc1a78f2b83b0'
SIZE=136367309312
def check(ok,why):
    if not ok:raise ValueError(why)
class DigestFile:
    def __init__(self,src):
        self.f=src
        self.end=0
        self.h=hashlib.sha256()
    def read(self,n=-1):
        p=self.f.tell()
        data=self.f.read(n)
        if p<=self.end and p+len(data)>self.end:
            self.h.update(data[self.end-p:])
            self.end=p+len(data)
        return data
    def __getattr__(self,key):
        return getattr(self.f,key)
def feed():
    try:
        with src.open('rb',buffering=8388608) as raw:
            d=DigestFile(raw)
            d.read(1024*1024)
            with zipfile.ZipFile(d) as z:
                m=json.loads(z.read('web01/osdisk-web01.manifest.json'))
                check(m['vhd_logical_bytes']==SIZE and m['vhd_sha256']==VHD and m['archive_sha256']==ZST,'Manifest')
                print('Snapshot',m['snapshot_created_utc'],flush=True)
                compressed=hashlib.sha256()
                with z.open('web01/osdisk-web01.vhd.zst') as f:
                    while block:=f.read(4*1024*1024):
                        compressed.update(block)
                        proc.stdin.write(block)
                check(compressed.hexdigest()==ZST,'Zstandard digest')
                d.seek(d.end)
                while d.read(8388608):pass
                check(d.end==src.stat().st_size and d.h.hexdigest()==ZIP,'ZIP digest')
                print('Verified ZIP and Zstandard member',flush=True)
                completed.append(True)
    finally:
        proc.stdin.close()
if __name__=='__main__':
    src=Path(sys.argv[1])/'Forensics Image/web01.zip'
    dest=Path(sys.argv[2])
    os.umask(0o077)
    check(not dest.exists() and shutil.disk_usage(dest.parent).free>SIZE+2**30,'Use a new private location with adequate free space')
    start=time.monotonic()
    proc=subprocess.Popen(['zstd','-dcq'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,bufsize=8388608)
    completed=[]
    t=threading.Thread(target=feed)
    t.start()
    disk=hashlib.sha256()
    pos=0
    with dest.open('xb') as f:
        while b:=proc.stdout.read(1024*1024):
            pos+=len(b)
            check(pos<=SIZE,'Unexpected image size')
            disk.update(b)
            if b.count(0)==len(b):f.seek(len(b),1)
            else:f.write(b)
            if pos%(4*2**30)==0:print(pos//2**30,'GiB',round(time.monotonic()-start),'s',flush=True)
        f.truncate(pos)
    t.join()
    check(proc.wait()==0 and completed and pos==SIZE and disk.hexdigest()==VHD,'Disk check')
    dest.chmod(0o400)
    print('Verified VHD',pos,disk.hexdigest(),flush=True)
