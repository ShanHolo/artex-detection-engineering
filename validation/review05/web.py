"""Case-specific byte counters. Disclose only totals, never paths, IPs or queries."""
from argparse import ArgumentParser
from collections import defaultdict
from datetime import datetime
import gzip
from hashlib import file_digest
import json
from pathlib import Path
import re
from urllib.parse import unquote

PIN = {
    'MizanIIS_CL': 'f75aa78a2d295fb9e3be7d8d7430eaf6f18111dc861e731623d29803dbc7d165',
    'AGWAccessLogs': 'e96f07b1c422d767e54fb65201d98ed367250b9685fc7f13e2a85f3857e4581a'
}
WORKSTATION = re.compile('ws0[1-7]', re.I)
START = datetime.fromisoformat('2026-12-06T18:46:01Z')
END = datetime.fromisoformat('2026-12-07T00:05:04Z')


def records(root, source):
    path = root / 'Azure Logs' / 'law-mizan-soc' / (source + '.jsonl.gz')
    with path.open('rb') as f:
        if file_digest(f, 'sha256').hexdigest() != PIN[source]:
            raise ValueError('Source hash mismatch')
    with gzip.open(path) as f:
        for line in f:
            r = json.loads(line)
            t = datetime.fromisoformat(r['TimeGenerated'])
            if START <= t < END:
                yield r


def traced(rows, key):
    out = {}
    for row in rows:
        k = row[key].lower()
        if not k or k == '-' or k in out:
            raise ValueError('Missing or repeated transaction')
        out[k] = row
    return out


def replay(root):
    backup = '/backups/mizanpay_db_2026-11-30.sql'
    post, sql_iis, get_iis, sql_edge, get_edge = [], [], [], [], []
    names = defaultdict(set)
    for r in records(root, 'MizanIIS_CL'):
        if r['Status'] != 200:
            continue
        path = r['UriStem'].lower()
        if r['Method'] == 'GET' and path == backup:
            sql_iis.append(r)
        if r['Method'] == 'GET' and path.endswith('/f.ashx') and WORKSTATION.search(unquote(r['UriQuery'])):
            get_iis.append(r)
        if (r['Method'] == 'POST' and path.endswith('/put.ashx')
                and '2026-12-06T22:30:39' <= r['TimeGenerated'] < '2026-12-06T23:25:06'
                and r['TraceId'] in ('', None, '-')):
            post.append(r)
            for name in WORKSTATION.findall(unquote(r['UriQuery'])):
                names[r['ClientIp']].add(name.lower())
    if (len(names) != 7 or len(set.union(*names.values())) != 7
            or any(len(v) != 1 for v in names.values()) or any(r['ClientIp'] not in names for r in post)):
        raise ValueError('Ambiguous client to name mapping')
    for r in records(root, 'AGWAccessLogs'):
        if r['HttpStatus'] != 200 or r['HttpMethod'] != 'GET':
            continue
        path = r['RequestUri'].split('?')[0].lower()
        if path == backup:
            sql_edge.append(r)
        if path.endswith('/f.ashx') and WORKSTATION.search(unquote(r['RequestQuery'])):
            get_edge.append(r)
    for left, right in [(sql_iis, sql_edge), (get_iis, get_edge)]:
        if traced(left, 'TraceId').keys() != traced(right, 'TransactionId').keys():
            raise ValueError('Trace coverage mismatch')
    # A name alone would also include a 301-byte response before staging began.
    first = min(r['TimeGenerated'] for r in post)
    other = [r for r in get_edge if r['TimeGenerated'] < first]
    get_edge = [r for r in get_edge if r['TimeGenerated'] >= first]
    return dict(excluded_earlier_gets=len(other), excluded_bytes=sum(r['SentBytes'] for r in other),
                first_post=first, last_post=max(r['TimeGenerated'] for r in post),
                sql_gets=len(sql_edge), sql_iis_bytes=sorted(r['BytesSent'] for r in sql_iis),
                sql_gateway_bytes=sorted(r['SentBytes'] for r in sql_edge),
                upload_clients=len(names), uploads=len(post),
                iis_received_bytes=sum(r['BytesRecv'] for r in post),
                retrievals=len(get_edge), gateway_sent_bytes=sum(r['SentBytes'] for r in get_edge),
                retrieval_first=min(r['TimeGenerated'] for r in get_edge),
                retrieval_last=max(r['TimeGenerated'] for r in get_edge))


if __name__ == '__main__':
    parser = ArgumentParser()
    parser.add_argument('--dataset', type=Path, required=True)
    print(json.dumps(replay(parser.parse_args().dataset), indent=2, sort_keys=True))
