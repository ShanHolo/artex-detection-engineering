"""Offline digest checks for five pinned upload events. Emits no captured data."""
from pathlib import Path
import datetime as dt
import gzip
import hashlib
import json
import mmap
import re
import struct

import sys
BASE = Path(sys.argv[1]) if __name__ == '__main__' else Path('.')
CAP = BASE / 'Network Logs & PCAPs/20261206T1848Z/pcap-20261206T1848Z-web01.cap'
LOG = BASE / 'Azure Logs/law-mizan-soc/MizanUpload_CL.jsonl.gz'
TARGETS = {
 158:(1216,'b9655b1137d8f51129dd443fa81e4f94508cfef468ffab6e2653c720b39d5907'),
 159:(1290,'7d371e50164821d508c96eca9168479d0875e7240db23e1ce3b4315d0830ea1d'),
 161:(1523,'7460a3195f79c3d4a0d99ca40ec871b28e00399cfd1b0757ecba297da4be3168'),
 168:(1789,'530e482e70bfe388157f7c1a37f62e464ad9e3aa6476c8daf43c2de1864cc827'),
 169:(1929,'5bf05ff71a7b274cd758ea1a387bfd2fecbbf00ef9f838d7e7f2980ee2d00128'),
}

def require(ok, label):
    if not ok: raise ValueError(label)

def selected():
    out = {}
    with gzip.open(LOG,'rb') as f:
        for i,line in enumerate(f, 1):
            if i not in TARGETS: continue
            obj=json.loads(line)
            n,digest=TARGETS[i]
            require(obj['Sha256'].lower()==digest, 'Incorrect log hash')
            require(str(obj['Size']).startswith(f'{n} sha256={digest} decision=accepted '), 'Size or status changed')
            require(re.search(r'(?i)/g\.ashx(?:\s|$)',str(obj['Size'])), 'Upload metadata mismatch')
            when=dt.datetime.fromisoformat(obj['TimeGenerated'].replace('Z','+00:00'))
            trace=obj['TraceId'].lower().encode('ascii')
            require(re.fullmatch(b'[0-9a-f]{32}',trace), 'Expected trace ID')
            out[i]=(int(when.timestamp()), trace)
            if i==max(TARGETS): break
    require(set(out)==set(TARGETS) and len({trace for _,trace in out.values()})==5, 'Incomplete log set')
    return out

def clock(ts,sub=0):
    return dt.datetime.fromtimestamp(ts,dt.timezone.utc).replace(microsecond=sub).isoformat().replace('+00:00','Z')

def packets(data,events):
    require(data[:4]==b'\xd4\xc3\xb2\xa1' and struct.unpack_from('<I',data,20)[0]==1,'Unexpected capture format')
    windows={sec+delta:i for i,(sec,_) in events.items() for delta in range(-4,5)}
    cursor=24
    while cursor < len(data):
        sec,us,n,orig=struct.unpack_from('<IIII',data,cursor)
        frame=cursor+16
        cursor=frame+n
        require(cursor<=len(data),'Truncated capture')
        if sec not in windows or n<54 or n!=orig:continue
        ip=frame+14
        if data[ip-2:ip]!=b'\x08\x00' or data[ip+9]!=6:continue
        if struct.unpack_from('>H',data,ip+6)[0]&0x3fff:continue
        tcp=ip+4*(data[ip]&15)
        limit=ip+struct.unpack_from('>H',data,ip+2)[0]
        if tcp+20>limit or limit>cursor:continue
        start=tcp+4*(data[tcp+12]>>4)
        if start>=limit:continue
        flow=(data[ip+12:ip+20],data[tcp:tcp+4])
        seq=struct.unpack_from('>I',data,tcp+4)[0]
        yield windows[sec],sec,us,start,limit,flow,seq

def validate():
    events=selected()
    found,pending={},{}
    with CAP.open('rb') as f, mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ) as data:
        for i,sec,us,start,end,flow,seq in packets(data,events):
            if (i,flow) in pending:
                stamp,nextseq,delimiter,remaining,file_start,file_end=pending.pop((i,flow))
                require(seq==nextseq,'Overlapping or missing frame')
                require(end-start==remaining,'Expected the rest of one POST in the next frame')
                final=data.find(delimiter,start,end)
                require(final>=start and data[final+len(delimiter):final+len(delimiter)+2] in
                        (b'--',b'\r\n'),'Incomplete multipart boundary')
                n=(file_end-file_start)+(final-start)
                require(n==TARGETS[i][0],'File part size mismatch')
                # Only update a hash with two immutable views over the original
                # capture. No joined body, export, execution or content display.
                digest=hashlib.sha256()
                with memoryview(data) as view:
                    digest.update(view[file_start:file_end])
                    digest.update(view[start:final])
                h=digest.hexdigest()
                require(h==TARGETS[i][1],'Digest mismatch')
                found[i]=dict(line=i,log_utc=clock(events[i][0]),post_utc=stamp,
                              trace_match=True,bytes=n,sha256=h,verified=True)
                continue
            if data[start:start+5]!=b'POST ':continue
            stop=data.find(b'\r\n\r\n',start,end)
            if stop<0:continue
            headers=data[start:stop]
            lower=headers.lower()
            trace=events[i][1]
            if trace not in lower:continue
            require(i not in found and (i,flow) not in pending,'Ambiguous transaction')
            require(re.search(rb'(?m)^[^\r\n:]+:[^\r\n]*\b'+trace+rb'\b',lower),
                    'Trace not in header field')
            boundary=re.search(rb'(?im)^Content-Type:\s*multipart/form-data;\s*boundary="?([A-Za-z0-9._-]+)"?\r?$',headers)
            length=re.search(rb'(?im)^Content-Length:\s*([0-9]+)\r?$',headers)
            require(boundary and length,'HTTP metadata missing')
            first=stop+4
            marker=b'--'+boundary[1]+b'\r\n'
            require(data[first:first+len(marker)]==marker,'Multipart opening mismatch')
            # Inspect only the file part header. It must fit the first packet.
            pos=first
            while True:
                eos=data.find(b'\r\n\r\n',pos,end)
                require(eos>=pos,'Multipart header missing')
                fields=data[pos:eos]
                if re.search(rb'(?i)filename="g\.ashx"',fields):
                    require(b'content-disposition: form-data;' in fields.lower(),'Unexpected part type')
                    break
                pos=data.find(b'\r\n'+marker,eos+4,end)
                require(pos>=0,'File metadata absent')
                pos+=2
            left=int(length[1])-(end-first)
            require(left>0 and eos+4<end,'Unexpected number of frames')
            pending[i,flow]=(clock(sec,us),(seq+end-start)&0xffffffff,
                             b'\r\n--'+boundary[1],left,eos+4,end)
    require(not pending and set(found)==set(TARGETS),'Missing samples')
    return [found[i] for i in sorted(found)]


if __name__=='__main__':
    print(json.dumps(validate(),indent=2))
