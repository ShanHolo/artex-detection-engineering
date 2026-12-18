"""Static, in-memory YARA replay. Never store, import or execute a case file."""
import argparse, hashlib, json, os, re, struct, subprocess, tempfile
from pathlib import Path
from collections import Counter, defaultdict
from contextlib import contextmanager
import yara
from disk import verify, files, digest, check
from reference import reference
from safe_controls import controls

HERE=Path(__file__).resolve().parent
RULES=HERE.parents[1]/'07-malware-forensic-research/yara/artex-web01.yar'
# Separate evaluation of the same buffers using an installed C library.
# Only this scanner is compiled. All input bytes travel over a bounded pipe.
DRIVER=r'''
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <yara.h>
static int hit(YR_SCAN_CONTEXT *s, int msg, void *data, void *user) {
    if(msg==CALLBACK_MSG_RULE_MATCHING) printf("%s ", ((YR_RULE *)data)->identifier);
    return CALLBACK_CONTINUE;
}
int main(int argc, char **argv){
    YR_RULES *rules=NULL;
    if(argc!=2 || yr_initialize()!=ERROR_SUCCESS || yr_rules_load(argv[1], &rules)!=ERROR_SUCCESS) return 1;
    printf("%s\n", YR_VERSION); fflush(stdout);
    uint32_t size;
    while (fread(&size,sizeof(size),1,stdin)==1) {
        if(size>16777216) return 2;
        uint8_t *buf=malloc((size_t)size+1);
        if(!buf || fread(buf,1,size,stdin)!=size) return 3;
        if(yr_rules_scan_mem(rules,buf,size,0,hit,NULL,20)!=ERROR_SUCCESS) return 4;
        free(buf); puts("."); fflush(stdout);
    }
    yr_rules_destroy(rules);
    return yr_finalize()==ERROR_SUCCESS?0:5;
}
'''
@contextmanager
def scanners(prefix):
    py=yara.compile(filepath=str(RULES),error_on_warning=True)
    with tempfile.TemporaryDirectory() as work:
        d=Path(work)
        stream=None
        versions={'yara-python':yara.__version__}
        if prefix:
            source=d/'scanner.c'
            source.write_text(DRIVER)
            inc,lib=prefix/'include',prefix/'lib'
            subprocess.run([prefix/'bin/yarac','--fail-on-warnings',RULES,d/'rules'],check=True)
            subprocess.run(['cc','-std=c11',source,'-I'+str(inc),'-L'+str(lib),'-Wl,-rpath,'+str(lib),'-lyara','-o',d/'scanner'],check=True)
            stream=subprocess.Popen([d/'scanner',d/'rules'],stdin=subprocess.PIPE,stdout=subprocess.PIPE)
            versions['libyara_headers']=stream.stdout.readline().decode().strip()
            check(versions['libyara_headers']==subprocess.check_output([prefix/'bin/yarac','--version']).decode().strip(),'C version')
        def scan(data):
            hits=sorted(m.rule for m in py.match(data=data,timeout=20))
            if stream:
                stream.stdin.write(struct.pack('=I',len(data))+data)
                stream.stdin.flush()
                line=stream.stdout.readline().decode().split()
                check(line and line[-1]=='.' and sorted(line[:-1])==hits,'Different scanner results')
            return hits
        try:
            yield scan,versions
        finally:
            if stream:
                stream.stdin.close()
                check(stream.wait(timeout=30)==0,'C runner failed')
                stream.stdout.close()

def negatives():
    yield from controls()
    # Full symbol lists outside valid PE files or an actual handler directive.
    for rule in RULES.read_text().split('\nrule ')[1:]:
        label=rule.split()[0]
        words=re.findall(r'^\s+\$s\d+ = "([^"]+)"',rule,re.M)
        yield 'glossary/'+label, ('Reference only\nWebHandler\n'+'\n'.join(words)).encode()

def main(image,prefix):
    if image:verify(image)
    summary={'rules_sha256':digest(RULES.read_bytes())}
    known={'mk':'Mimikatz','ep':'EfsPotato','sp':'SigmaPotato','gp':'GodPotato','ps':'PrintSpoofer',
           'jp':'JuicyPotatoNG','pp':'PetitPotam','certify':'Certify','rubeus':'Rubeus'}
    expected={f'{name}.exe':v for name,v in known.items() if name!='pp'}
    expected.update({f'{n}.jpg':known[n] for n in ('pp','mk','sp','gp','ps','jp')})
    expected.update({f'{n}.ashx':'ASHX_Command_Handler' for n in ('e','s','s1','sh')})
    with scanners(prefix) as (scan,versions):
        summary['engines']=versions
        neg=list(negatives())
        check(len(neg)==len({digest(b) for _,b in neg})==52,'Negative corpus')
        for label,b in neg:check(not scan(b),'Unexpected hit in '+label)
        summary['synthetic']={'controls':len(neg),'matches':0}
        if not image:return summary
        all_hashes=set()
        found={}
        for info,data in files(image):
            name=Path(info['path']).name
            all_hashes.add(info['sha256'])
            m=scan(data)
            if not m:continue
            check(name not in found and name in expected and m==['ARTEX_'+expected[name]],'Unexpected positive')
            found[name]=dict(rule=m[0],entry=info['entry'],sha256=info['sha256'])
        check(set(found)==set(expected) and len(all_hashes)==1148,'Different upload sample')
        records=json.loads((HERE/'disk.json').read_text())['selected']
        for k,r in found.items():
            check(any(x['name']==k and x['entry']==r['entry'] and x['sha256']==r['sha256'] for x in records),'Unknown entry')
        summary['uploads']=dict(files=1223,unique=len(all_hashes),paths=len(found),
             distinct_hits=len({r['sha256'] for r in found.values()}),matches=found)
        stats={}
        ref=set()
        for label,b in reference(image,metadata=stats):
            check(not scan(b),'Reference hit in '+label)
            ref.add(digest(b))
        check(stats==json.loads((HERE/'reference-summary.json').read_text()),'Reference selection')
        check(not (ref & all_hashes),'Reference hashes repeated in uploads')
        summary['reference']=dict(files=len(ref),matches=0,overlap=0,corpus_sha256=stats['corpus_sha256'])
        summary['scans_per_engine']=len(neg)+len(ref)+1223
        return summary

if __name__=='__main__':
    os.umask(0o077)
    cli=argparse.ArgumentParser()
    cli.add_argument('--image',type=Path)
    cli.add_argument('--yara-prefix',type=Path)
    args=cli.parse_args()
    print(json.dumps(main(args.image,args.yara_prefix),sort_keys=True,indent=2))
