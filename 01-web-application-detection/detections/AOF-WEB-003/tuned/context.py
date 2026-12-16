"""Optional AOF-WEB-003 enrichment for one verified IIS site and its upload feed."""
from collections import defaultdict
from datetime import datetime
import argparse
import json
import re
import sys


def instant(s):
    t = datetime.fromisoformat(s)
    if t.utcoffset() is None:
        raise ValueError('An event time with UTC offset is required')
    return t


def relative(s):
    # Avoid guessing IIS rewrite, decoding or traversal semantics.
    if not s or not s.startswith('/') or any(c in s for c in '%\\:?#'):
        return None
    if any(part in ('', '.', '..') for part in s[1:].split('/')):
        return None
    return s.lower()


def enrich(rows, *, host, site, root, endpoint, portal, writes=None, uploads=None):
    """Stream original summaries plus evidence strictly before the first POST."""
    host, site, root, endpoint, portal = (s.lower() for s in (host, site, root, endpoint, portal))
    root = root.replace('\\', '/').rstrip('/')
    if not all(s.strip() for s in (host, site, root, endpoint, portal)):
        raise ValueError('A complete single-site mapping is required')
    files, versions = defaultdict(list), defaultdict(list)
    for r in writes or ():
        # Rows come from END-001. Accept the projected KQL or flat ES|QL fields.
        if (r.get('DeviceName') or r.get('host.name') or '').lower() != endpoint:
            continue
        path = (r.get('FolderPath') or r.get('file.path') or '').replace('\\', '/').lower()
        leaf = (r.get('FileName') or '').lower()
        if leaf and not path.endswith('/' + leaf):
            path = path.rstrip('/') + '/' + leaf
        if path.startswith(root + '/') and (key := relative(path[len(root):])):
            files[key].append(instant(r.get('TimeGenerated') or r['@timestamp']))
    for r in uploads or ():
        if r.get('Decision') != 'accepted' or (r.get('Computer') or '').lower() != portal:
            continue
        digest = (r.get('Sha256') or '').lower()
        if (key := relative(r.get('SavedPath'))) and re.fullmatch('[0-9a-f]{64}', digest):
            versions[key].append((instant(r['TimeGenerated']), digest))
    for row in rows:
        key = relative(row.get('EvidencePath'))
        mapped = bool(key and (row.get('EvidenceHost'), row.get('EvidenceSite')) == (host, site))
        prior, hashes = None, None
        if mapped:
            first = instant(row['FirstEvent'])
            if writes is not None:
                prior = any(t < first for t in files[key])
            if uploads is not None:
                hashes = sorted({h for t, h in versions[key] if t < first})
        yield dict(row, SiteMapped=mapped, PriorIISWrite=prior, PriorUploadSHA256=hashes)


if __name__ == '__main__':
    args = argparse.ArgumentParser(description=__doc__)
    for name in ('host', 'site', 'root', 'endpoint', 'portal'):
        args.add_argument('--' + name, required=True)
    for name in ('writes', 'uploads'):
        args.add_argument('--' + name, type=argparse.FileType('r', encoding='utf-8'))
    options = vars(args.parse_args())
    for name in ('writes', 'uploads'):
        if options[name] is not None:
            options[name] = map(json.loads, options[name])
    for result in enrich(map(json.loads, sys.stdin), **options):
        print(json.dumps(result))
