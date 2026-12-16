"""Offline behavior checks for the three Chapter 01 tuned IIS rules.

Python 3.11+ and PyYAML 6. Only aggregate values leave the replay.
"""
from __future__ import annotations

import argparse
import hashlib
from collections import Counter, defaultdict
from datetime import datetime, timezone, timedelta
import gzip
import json
from pathlib import Path
import re
import runpy
from uuid import UUID

import yaml


CHAPTER = Path(__file__).resolve().parents[3] / "01-web-application-detection"
RULES = CHAPTER / "detections"
CONTEXT = RULES / "AOF-WEB-003/tuned/context.py"
enrich = runpy.run_path(str(CONTEXT))["enrich"]
START = datetime.fromisoformat("2026-12-06T18:46:01Z")
END = datetime.fromisoformat("2026-12-07T00:05:04Z")


def require(ok, label):
    if not ok:
        raise ValueError(label)


def contracts():
    """Compare selection fields to the baseline and check key clauses. No native engine."""
    seen, signatures, selections = set(), {}, {}
    for number in (1, 2, 3):
        base = RULES / f"AOF-WEB-{number:03}"
        src = base / "tuned"
        originals = list(yaml.safe_load_all((base / "sigma.yml").read_text()))
        docs = list(yaml.safe_load_all((src / "sigma.yml").read_text()))
        require(len(originals) == len(docs) == (2 if number == 2 else 1), "document count")
        for a, b in zip(originals, docs):
            new = UUID(b["id"])
            require(new not in seen and str(new) != a["id"], "ID collision")
            require(b["related"] == [{"id": a["id"], "type": "derived"}], "lineage")
            seen.add(new)
        require(originals[0]["detection"] == docs[0]["detection"], "selection changed")
        selections[number] = docs[0]["detection"]["selection"]
        if number == 2:
            corr = docs[1]["correlation"]
            require(corr["rules"] == [docs[0]["name"]], "correlation reference")
            require(corr["type"] == "event_count" and corr["condition"] == {"gte": 1000}
                    and corr["timespan"] == "1m" and corr["group-by"] == ["Computer", "MinuteUTC"],
                    "threshold or group key changed")
            require("MinuteUTC" not in docs[0].get("fields", []),
                    "MinuteUTC must be derived by the target pipeline, not mapped from IIS")
        if number == 3:
            require("s-sitename" in docs[0].get("fields", []), "WEB-003 Sigma site field")
        expected_kql = {
            1: ['scStatus in ("200", "206")', 'iff(scStatus == "206", "Partial Content", "OK")',
                'Computer, sSiteName, cIP', 'scBytes'],
            2: ['isnotempty(Computer)', 'Requests = count()', 'Requests >= 1000',
                'by Computer, MinuteUTC = bin(TimeGenerated, 1m)', 'make_set_if(csUriStem', 'make_set_if(cIP'],
            3: ['scStatus == "200"', 'row_number()', 'MissingIdentityRow', 'Requests = count()',
                'by Computer, sSiteName, csUriStem, Bucket5m = bin(TimeGenerated, 5m), MissingIdentityRow']
        }
        expected_es = {
            1: ['METADATA _index, _id', 'KEEP _index, _id, @timestamp',
                'http.response.status_code IN (200, 206)', '== 206, "Partial Content", "OK"',
                'iis.access.site_name, source.ip', 'http.response.body.bytes'],
            2: ['host.name IS NOT NULL AND host.name != ""', 'Requests = COUNT(*)',
                'Requests >= 1000', 'BY host.name, MinuteUTC = DATE_TRUNC(1 minute, @timestamp)',
                'VALUES(url.path)', 'VALUES(source.ip)'],
            3: ['http.response.status_code == 200', 'METADATA _index, _id', 'MissingIdentityRow',
                'Requests = COUNT(*)', 'BY host.name, iis.access.site_name, url.path, Bucket5m = DATE_TRUNC(5 minutes, @timestamp), MissingIdentityRow']
        }
        for f, required in [('sentinel.kql',expected_kql[number]),('elastic.esql',expected_es[number])]:
            text = ' '.join((src / f).read_text().split())
            sel = selections[number]
            required.append('"'+sel['cs-method']+'"')
            if number != 2:
                required += [sel['cs-uri-stem|contains'], *sel['cs-uri-stem|endswith']]
            if number != 1:
                required += ['FirstEvent', 'LastEvent']
            if number == 3:
                required += ['EvidenceHost', 'EvidenceSite', 'EvidencePath']
            require(all(fragment in text for fragment in required), f"query contracts {base.name}/{f}")
        for f in ('sentinel.kql','elastic.esql','sigma.yml'):
            signatures[base.name+'/'+f] = hashlib.sha256((src / f).read_bytes()).hexdigest()
    signatures["AOF-WEB-003/context.py"] = hashlib.sha256(CONTEXT.read_bytes()).hexdigest()
    return selections, signatures


def source_rows(path, elastic):
    with gzip.open(path) as rows:
        for i, line in enumerate(rows,1):
            obj = json.loads(line)
            if elastic:
                r = obj.get('_source',obj)
                http = r.get('http',{})
                yield (datetime.fromisoformat(r['@timestamp']),r.get('host',{}).get('name'),
                       (r.get('iis',{}).get('access') or {}).get('site_name'),
                       http.get('request',{}).get('method'), r.get('url',{}).get('path'),
                       http.get('response',{}).get('status_code'),r.get('source',{}).get('ip'),
                       (obj['_index'],obj['_id']))
            else:
                yield (datetime.fromisoformat(obj['TimeGenerated']),obj.get('Computer'),obj.get('sSiteName'),obj.get('csMethod'),
                       obj.get('csUriStem'),obj.get('scStatus'),obj.get('cIP'),i)


def bucket(t, minutes):
    return t.replace(second=0, microsecond=0, minute=(t.minute // minutes)*minutes)


def classify(method, path, status, spec):
    return ((method or '').upper() == spec['cs-method']
            and str(status) in {str(s) for s in spec['sc-status']}
            and spec['cs-uri-stem|contains'] in (path or '').lower()
            and (path or '').lower().endswith(tuple(spec['cs-uri-stem|endswith'])))


def period(t):
    return 'before' if t < START else 'after' if t >= END else 'exercise'


def process(rows, selections):
    backups, minutes, handlers = [], defaultdict(list), defaultdict(list)
    for t, host, site, method, path, status, client, uid in rows:
        require(t.tzinfo is not None, "Missing offset")
        t = t.astimezone(timezone.utc)
        if classify(method, path, status, selections[1]):
            kind = 'Partial Content' if str(status) == '206' else 'OK'
            backups.append((t,host,path,kind))
        if (method or '').upper() == selections[2]['cs-method'] and host:
            minutes[host,bucket(t,1)].append((t,path,client))
        if classify(method, path, status, selections[3]):
            fallback = uid if not (host or '').strip(' ') or not (site or '').strip(' ') else None
            handlers[host,site,path,bucket(t,5),fallback].append(t)
    bursts = {key:vals for key,vals in minutes.items() if len(vals)>=1000}
    return backups,bursts,handlers


def summarize(result):
    events, bursts, groups = result
    return {
        '001_http': dict(sorted(Counter(e[-1] for e in events).items())),
        '002_server_minutes': len(bursts),
        '002_requests': sum(map(len,bursts.values())),
        '002_context': [{'utc':k[1].isoformat(), 'rows':len(v),
                         'distinct_nonempty_paths':len({p for _,p,_ in v if p}),
                         'distinct_nonempty_sources':len({s for _,_,s in v if s})}
                        for k,v in sorted(bursts.items(),key=lambda x:x[0][1])],
        '003_rows': sum(map(len,groups.values())),
        '003_summaries': len(groups),
        '003_unkeyed_rows': sum(len(v) for key,v in groups.items() if key[-1] is not None),
        '003_summary_sizes': sorted(map(len,groups.values()))
    }


def compare(result):
    """One IIS host in this exercise. Normalize its FQDN only when comparing exports."""
    events, bursts, groups = result
    host = lambda h: (h or '').split('.')[0].lower()
    return (
        Counter((t,host(h),p,kind) for t,h,p,kind in events),
        Counter((host(h),b,len(v),min(t for t,_,_ in v),max(t for t,_,_ in v))
                for (h,b),v in bursts.items()),
        # Site identifiers are source-specific in this dataset (MizanPay vs W3SVC2).
        # Site remains part of each backend's grouping key; compare shared event keys here.
        Counter((host(h),p,b,len(v),min(v),max(v)) for (h,_s,p,b,_),v in groups.items())
    )


def context_checks():
    config = dict(host='web', site='main', endpoint='web.local', portal='web.local', root='C:/site')
    first = '2026-01-02T03:00:00Z'
    prior = '2026-01-02T02:59:58Z'
    path = '/uploads/test.ashx'
    row = dict(EvidenceHost='web', EvidenceSite='main', EvidencePath=path, FirstEvent=first)
    upload = dict(Computer='web.local', SavedPath=path, TimeGenerated=prior, Decision='accepted', Sha256='a'*64)
    write = dict(DeviceName='web.local', FolderPath='C:/site/UPLOADS', FileName='test.ASHX', TimeGenerated=prior)
    def check(label, expected, rows=(row,), writes=(write,), uploads=(upload,)):
        result = list(enrich(rows, writes=writes, uploads=uploads, **config))
        require(len(result)==len(rows) and all(original.items() <= new.items() for original,new in zip(rows,result)), label)
        for r in result:
            require((r['PriorIISWrite'], r['PriorUploadSHA256']) == expected, label)
    check('optional feeds', (None,None), writes=None, uploads=None)
    check('site, host or path unmapped', (None,None), rows=[row | change for change in
          (dict(EvidenceHost=''),dict(EvidenceSite='other'),dict(EvidenceHost='web2'),
           dict(EvidencePath='/other/../uploads/test.ashx'),dict(EvidencePath='/uploads/test%2eashx'))])
    check('unrelated or later evidence', (False,[]),
          writes=[write | change for change in (dict(DeviceName='other'),dict(FolderPath='C:/other/uploads'),
                  dict(TimeGenerated=first),dict(TimeGenerated='2026-01-02T03:00:01Z'))],
          uploads=[upload | change for change in (dict(Decision='denied'),dict(Computer='other'),
                   dict(SavedPath='/another/uploads/test.ashx'),dict(Sha256='invalid'),dict(TimeGenerated=first))])
    check('versions and repeated hashes', (True,['a'*64,'b'*64]), uploads=[upload,dict(upload,Sha256='B'*64),upload])
    check('flat ES fields', (True,None), writes=[{'host.name':'web.local','file.path':'C:/SITE'+path,
          '@timestamp':prior}], uploads=None)
    return 5


def evidence(root, summaries):
    # Reuse the pinned source checks and END-001 selection from Chapter 05.
    windows = runpy.run_path(str(CHAPTER.parent/'05-endpoint-detection'/'replay.py'))
    selected = windows['read'](root)
    portal = 'web01.corp.mizanchain.com'
    uploads = [r for _,r in windows['lines'](root,'MizanUpload_CL') if
               period(datetime.fromisoformat(r['TimeGenerated'])) == 'exercise']
    report = {}
    for stream,host,site,sensor in [('W3CIISLog',portal,'mizanpay','Defender'),
                                    ('iis.access','web01','w3svc2','Sysmon')]:
        files = selected[sensor,'001','during']
        writes = [dict(DeviceName=f['host'], FolderPath=f['path'], TimeGenerated=f['time'])
                  if sensor=='Defender' else {'host.name':f['host'],'file.path':f['path'],'@timestamp':f['time']}
                  for f in files]
        grouped = [dict(EvidenceHost=(h or '').lower(), EvidenceSite=(s or '').lower(),
                        EvidencePath=path.lower(), FirstEvent=min(times).isoformat(), Requests=len(times))
                   for (h,s,path,_,_),times in summaries[stream].items()]
        results = list(enrich(grouped,host=host,site=site,root=windows['BASE'],endpoint=host,
                              portal=portal,writes=writes,uploads=uploads))
        require(len(results)==25 and sum(r['Requests'] for r in results)==1415,'WEB-003 coverage')
        require(all(r['SiteMapped'] for r in results),'Review the host and site mapping')
        report[stream] = dict(groups_with_prior_write=sum(r['PriorIISWrite'] for r in results),
                              paths_with_prior_write=len({r['EvidencePath'] for r in results if r['PriorIISWrite']}),
                              groups_by_prior_hash_count=dict(sorted(Counter(
                                  str(len(r['PriorUploadSHA256'])) for r in results).items())))
    return report


def replay(root, selections):
    az = root / 'Azure Logs'
    elk = root / 'ELK Logs' / 'ELASTIC-LIVE-20261207'
    rel = 'law-mizan-soc/W3CIISLog.jsonl.gz'
    stream = 'logs-iis.access-mizan'
    sums = {p.removeprefix('./'):h for h,p in (s.split(None,1) for s in
            (az/'SHA256SUMS').read_text().splitlines() if s.strip())}
    md = json.loads((elk/'manifest.json').read_text())['streams']
    files = [(az/rel,sums[rel]),(elk/'events'/(stream+'.ndjson.gz'),md[stream]['sha256'])]
    report = {'start_inclusive_utc':START.isoformat(),'end_exclusive_utc':END.isoformat()}
    data, summaries = {}, {}
    previous = json.loads((CHAPTER/'replay-results.json').read_text())
    for i,(name,(path,digest)) in enumerate(zip(['W3CIISLog','iis.access'],files)):
        with path.open('rb') as f:
            require(hashlib.file_digest(f,'sha256').hexdigest()==digest, 'Manifest '+name)
        periods = {k:[] for k in ['before','exercise','after']}
        for row in source_rows(path,i):
            periods[period(row[0])].append(row)
        s = {}
        for label, rows in periods.items():
            parsed = process(rows,selections)
            metrics = summarize(parsed)
            baseline = previous[name]['matches']['run' if label=='exercise' else label]
            counts = [len(parsed[0]),len(parsed[1]),metrics['003_rows']]
            require(counts==baseline,'Coverage '+name+'/'+label)
            s[label] = {'baseline_counts':baseline,**metrics}
            if label=='exercise':
                data[name]=compare(parsed)
                summaries[name]=parsed[2]
        report[name] = s
    left, right = data.values()
    require(left[:2] == right[:2], 'WEB-001 events or WEB-002 groups differed')
    a, b = [{key[:4]:key[4:] for key in side[2]} for side in (left,right)]
    require(len(a) == sum(left[2].values()) == sum(right[2].values()) and a.keys() == b.keys(),
            'WEB-003 key or count mismatch')
    shifts = [[abs((x-y).total_seconds()) for x,y in zip(a[k],b[k])] for k in a]
    report['digests_verified'] = 2
    report['003_context'] = evidence(root,summaries)
    report['comparison'] = {
        '001_time_host_path_status_equal':True,
        '002_host_minute_count_first_last_equal':True,
        '003_source_local_site_grouping_and_shared_event_keys_equal':True,
        '003_groups_identical_bounds':sum(not any(pair) for pair in shifts),
        '003_nonzero_first_delta_seconds_absolute':sorted(x for x,_ in shifts if x),
        '003_nonzero_last_delta_seconds_absolute':sorted(y for _,y in shifts if y),
    }
    return report


def cases(sel):
    t = datetime.fromisoformat('2026-01-02T03:00:00Z')
    hand = '/uploads/app.ashx'
    def row(method='POST', status=200, path=hand, host='host', site='portal', ms=0, client='test', count=1):
        return [(t+timedelta(milliseconds=ms),host,site,method,path,status,client)] * count
    def backup(**kw):
        return row(**{'method':'GET','path':'/backups/db.sql',**kw})
    tests = [
        ('restore_approved',True,backup(),(1,0,0,0,0)),
        ('partial_approved',True,backup(status='206',host=None,client=None),(0,1,0,0,0)),
        ('wrong_method',False,backup(method='POST'),(0,0,0,0,0)),
        ('backup_mixed',False,backup(method='get',path='/BACKUPS/x.BaK'),(1,0,0,0,0)),
        ('two_backups',False,backup(path='/backups/d.sql.gz')+backup(path='/backups/d.sql.zip',status=206),(1,1,0,0,0)),
        ('status_denied',False,backup(status=403),(0,0,0,0,0)),
        ('suffix_wrong',True,backup(path='/backups/d.sql.txt'),(0,0,0,0,0)),
        ('missing_path',False,backup(path=None),(0,0,0,0,0)),
        ('load_test',True,row(count=1000,path='/api'),(0,0,1,0,0)),
        ('below',True,row(count=999,path='/api'),(0,0,0,0,0)),
        ('above',False,row(count=1001,path='/api'),(0,0,1,0,0)),
        ('split_sources',False,row(count=600,path='/api')+row(count=400,path='/api2',client=None),(0,0,1,0,0)),
        ('split_minutes',False,row(count=600,path='/api',ms=59999)+row(count=400,path='/api',ms=60000),(0,0,0,0,0)),
        ('split_hosts',False,row(count=500,path='/api')+row(count=500,path='/api',host='other'),(0,0,0,0,0)),
        ('missing_host_volume',False,row(count=1000,path='/api',host=''),(0,0,0,0,0)),
        ('handler_authorized',True,row(count=5),(0,0,0,5,1)),
        ('ordinary_website',True,row(path='/other/a.aspx'),(0,0,0,0,0)),
        ('group_crossing',False,row(ms=299999)+row(ms=300000),(0,0,0,2,2)),
        ('handler_mixed_case',False,row(method='post',path='/UPLOADS/SITE.AsPx'),(0,0,0,1,1)),
        ('literal_paths',False,row()+row(path=hand.upper()),(0,0,0,2,2)),
        ('missing_handler_host',False,row(count=2,host=None),(0,0,0,2,2)),
        ('blank_handler_host',False,row(count=2,host=' '),(0,0,0,2,2)),
        ('host_split',False,row()+row(host='other'),(0,0,0,2,2)),
        ('site_split_same_host_path_bucket',False,row()+row(site='other-portal'),(0,0,0,2,2)),
        ('missing_handler_site',False,row(count=2,site=None),(0,0,0,2,2)),
        ('blank_handler_site',False,row(count=2,site=' '),(0,0,0,2,2)),
        ('handler_wrong_status',False,row(status='206'),(0,0,0,0,0)),
        ('empty_fields',False,row(method=None,status=None,path=None,host=None),(0,0,0,0,0)),
        ('unordered',False,row(ms=20000)+row(ms=1000),(0,0,0,2,1)),
        ('both_signals',False,row(count=1000),(0,0,1,1000,1)),
    ]
    controls=[]
    for label,benign,rows,want in tests:
        rows=[(*r,i) for i,r in enumerate(rows,1)]
        a,b,g=process(rows,sel)
        ok=sum(k[-1]=='OK' for k in a)
        got=(ok,len(a)-ok,len(b),sum(map(len,g.values())),len(g))
        require(got==want, label)
        if label=='unordered':
            v=next(iter(g.values()))
            require(min(v)==t+timedelta(seconds=1) and max(v)==t+timedelta(seconds=20),label)
        if benign:
            controls.append({'control':label,'matches':bool(a or b or g)})
    return {'scenarios':len(tests),'passed':len(tests),'authorized_controls':controls,
            'authorized_controls_matching':sum(c['matches'] for c in controls)}


if __name__=='__main__':
    args=argparse.ArgumentParser()
    args.add_argument('--dataset',type=Path)
    opt=args.parse_args()
    sel,files=contracts()
    result={'scope':'Offline Sigma selection model and static native query contracts. No SIEM execution.',
            'sha256':files,'synthetic':cases(sel),'context_checks':context_checks()}
    if opt.dataset:
        result['dataset']=replay(opt.dataset,sel)
    print(json.dumps(result,indent=2,sort_keys=True))
