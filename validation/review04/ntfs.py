"""WEB01 upload execution evidence for COR-014. Python 3.11+, local inputs only."""
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zipfile import ZipFile
import argparse
import hashlib
import json
import re
import runpy
import struct
import sys

KAPE = Path('Forensics Triage/Mizan-web01-kape-20261207.zip')
KAPE_SHA = '2e59b53c30cf5169fc3fb7b48b7955d7e63c0ed3a272ee101b9fd86f8e22f678'
CURRENT = 'results/Windows.NTFS.MFT.json'
HISTORY = 'results/Windows.Forensics.Usn.json'
CACHE = 'uploads/auto/C%3A/Windows/AppCompat/Programs/Amcache.hve'
PREFETCH = 'uploads/auto/C%3A/Windows/Prefetch/'
ROOT = 'c:/inetpub/mizanpay/uploads/'
OWNER = 'web01.corp.mizanchain.com'
SCOPE = 'air-ds-2026-001-v1'
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
WINDOW = (datetime.fromisoformat('2026-12-06T18:46:01Z'), datetime.fromisoformat('2026-12-07T00:05:04Z'))
FINAL = {'FILE_CREATE', 'DATA_EXTEND', 'CLOSE'}
EDIT = {'FILE_DELETE','RENAME_OLD_NAME','RENAME_NEW_NAME','HARD_LINK_CHANGE','DATA_OVERWRITE',
        'DATA_EXTEND','DATA_TRUNCATION','FILE_CREATE','REPARSE_POINT_CHANGE'}


def require(test, label):
    if not test:
        raise ValueError(label)


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def utc(text):
    return datetime.fromisoformat(text)


def at(dt):
    return (dt - EPOCH) // timedelta(microseconds=1)


def stamp(t):
    return (EPOCH + timedelta(microseconds=t)).isoformat(timespec='microseconds').replace('+00:00','Z')


def path_of(name):
    """The host, volume and root are fixed by the verified archive."""
    s = str(name).replace('\\','/').removeprefix('//./').casefold()
    if (s.startswith(ROOT) and s.endswith('.exe') and ':' not in s[2:]
            and not set(s.split('/')) & {'', '.', '..'}):
        return s


def mam(src):
    """Expand the bounded MAM04 XPRESS-Huffman stream used by this Prefetch collection."""
    require(src[:4] == b'MAM\x04', 'compression')
    size = struct.unpack_from('<I', src, 4)[0]
    require(84 <= size <= 8*1024*1024, 'length')
    out = bytearray()
    pos = 8

    def pull(n):
        nonlocal pos
        require(0 <= n <= len(src)-pos, 'truncated stream')
        pos += n
        return int.from_bytes(src[pos-n:pos], 'little')

    def bits(n):
        nonlocal queue, avail
        avail -= n
        x = (queue >> avail) & ((1 << n)-1)
        if avail < 16:
            queue = ((queue & 65535) << 16) | pull(2)
            avail += 16
        return x

    while len(out) < size:
        stop = min(size, len(out) + 65536)
        table = [{} for _ in range(16)]
        lengths = []
        for _ in range(256):
            byte = pull(1)
            lengths.extend([byte & 15, byte >> 4])
        key = 0
        for n, s in sorted((n, s) for s, n in enumerate(lengths) if n):
            code = key >> (15-n)
            require(code not in table[n] and key < 32768, 'oversubscribed prefix code')
            table[n][code] = s
            key += 1 << (15-n)
        require(key == 32768, 'incomplete prefix code')
        queue, avail = pull(2) << 16 | pull(2), 32
        while len(out) < stop:
            code = 0
            for n in range(1,16):
                code = code*2 + bits(1)
                if code in table[n]:
                    break
            sym = table[n][code]
            if sym < 256:
                out.append(sym)
                continue
            n, length = (sym-256) >> 4, sym & 15
            if length == 15:
                length += pull(1)
                if length == 270:
                    length = pull(2)
            length += 3
            dist = (1 << n) + bits(n)
            require(0 < dist <= len(out) and len(out)+length <= size, 'invalid back reference')
            for _ in range(length):
                out.append(out[-dist])
    return bytes(out)


def prefetch(blob, basename):
    """Version 31, 296-byte header. Resolve the matching file metric on the captured C: volume."""
    b = mam(blob)
    require(b[:8] == b'\x1f\0\0\0SCCA' and struct.unpack_from('<I', b, 12)[0] == len(b),
            'unexpected Prefetch header')
    name = b[16:76].decode('utf-16le').split('\0')[0].casefold()
    require(name == basename, 'Prefetch name')
    start, n, _, _, pool, plen, vol, nv, vlen = struct.unpack_from('<9I', b, 84)
    require(start == 296 and nv == 1 and start + 32*n <= pool and pool+plen <= vol
            and vol+vlen <= len(b), 'unexpected Prefetch bounds')
    offset, chars, created, serial = struct.unpack_from('<IIQI', b, vol)
    require(offset+chars*2 <= vlen, 'volume bounds')
    volume = b[vol+offset:vol+offset+chars*2].decode('utf-16le').casefold()
    require(volume == f'\\volume{{{created:016x}-{serial:08x}}}', 'unexpected volume name')
    files = []
    for i in range(n):
        off, ln, flags, ref = struct.unpack_from('<IIIQ', b, start+32*i+12)
        require(off+ln*2 <= plen, 'metric bounds')
        s = b[pool+off:pool+off+2*ln].decode('utf-16le').casefold()
        if s.startswith(volume+'\\') and s.endswith('\\'+name):
            files.append(('c:'+s[len(volume):].replace('\\','/'), ref & ((1 << 48)-1), ref >> 48, i))
    require(len(files) == 1, 'ambiguous executable metric')
    times = [t//10 - 11644473600000000 for t in struct.unpack_from('<8Q', b, 128) if t]
    require(len(times) == len(set(times)) and times == sorted(times, reverse=True), 'Prefetch slot order')
    return files[0], times


def hive_rows(b):
    """Read allocated values under InventoryApplicationFile in the captured base hive."""
    require(b[:4] == b'regf', 'invalid registry hive')
    u16 = lambda s, off: struct.unpack_from('<H', s, off)[0]
    u32 = lambda s, off: struct.unpack_from('<I', s, off)[0]

    def cell(index):
        pos = 4096 + index
        require(pos + 4 <= len(b) and index % 8 == 0, 'bad registry cell')
        size = -struct.unpack_from('<i', b, pos)[0]
        require(8 <= size <= len(b)-pos and size % 8 == 0, 'unallocated registry cell')
        return b[pos+4:pos+size]

    def children(index, level=0):
        s = cell(index)
        mode, n = s[:2], u16(s, 2)
        require(level < 4 and mode in (b'lf', b'lh', b'li', b'ri'), 'registry index')
        step = 8 if mode in (b'lf', b'lh') else 4
        require(n * step + 4 <= len(s), 'registry count')
        for i in range(n):
            key = u32(s, 4+i*step)
            if mode == b'ri':
                yield from children(key, level+1)
            else:
                yield key

    def keys(index):
        s = cell(index)
        require(s[:2] == b'nk', 'registry parent')
        n = u32(s, 20)
        if n:
            refs = list(children(u32(s, 28)))
            require(len(refs) == len(set(refs)) == n, 'registry child count')
            for ref in refs:
                child = cell(ref)
                require(child[:2] == b'nk' and u32(child, 16) == index, 'registry child')
                name = child[76:76+u16(child, 72)].decode('latin1' if u16(child, 2) & 32 else 'utf-16le')
                yield name.casefold(), ref

    def values(index):
        s = cell(index)
        if not (n := u32(s, 36)):
            return
        arr = cell(u32(s, 40))
        require(n*4 <= len(arr), 'registry value count')
        for i in range(n):
            value = cell(u32(arr, 4*i))
            require(value[:2] == b'vk', 'registry value')
            name = value[20:20+u16(value, 2)].decode('latin1' if u16(value, 16)&1 else 'utf-16le')
            if name not in ('FileId','LowerCaseLongPath','OriginalFileName','Size','Name'):
                continue
            size, kind = u32(value, 4), u32(value, 12)
            raw = value[8:8+(size&0x7fffffff)] if size>>31 else cell(u32(value, 8))[:size]
            require(len(raw) == size & 0x7fffffff, 'registry data')
            if kind == 1:
                yield name, raw.decode('utf-16le').rstrip('\0')
            elif kind in (4, 11):
                yield name, int.from_bytes(raw, 'little')

    key = u32(b, 36)
    for name in ('root','inventoryapplicationfile'):
        key = dict(keys(key))[name]
    for _, index in keys(key):
        row = dict(values(index))
        if '/uploads/' in row.get('LowerCaseLongPath','').casefold().replace('\\','/'):
            yield dict(row, key_cell=index)



def observations(z, members):
    """Only keep narrow metadata fields. Never unpack or return executable data."""
    mft, usn = defaultdict(list), defaultdict(list)
    refs, by_id, totals = defaultdict(set), defaultdict(set), {}
    for member in (CURRENT, HISTORY):
        h = hashlib.sha256()
        with z.open(member) as f:
            for i, line in enumerate(f, 1):
                h.update(line)
                if b'.exe"' not in line.lower():
                    continue
                x = json.loads(line)
                path = path_of(x.get('OSPath'))
                if member == CURRENT:
                    if path and x['InUse'] and not x['IsDir']:
                        mft[path].append(dict(line=i, entry=x['EntryNumber'], size=x['FileSize'],
                                              parent=x['ParentEntryNumber'], born=at(utc(x['Created0x10']))))
                elif path:
                    ident = x['MFTId'], x['Sequence'], x['ParentMFTId'], x['ParentSequence']
                    refs[path].add(ident)
                    by_id[ident[:2]].add(path)
                    usn[path].append(dict(line=i, when=at(utc(x['Timestamp'])), reason=set(x['Reason']),
                                          usn=x['Usn'], ref=ident))
        totals[member] = i
        members[member] = h.hexdigest()
    valid = {}
    for path, rows in usn.items():
        if len(mft[path]) != 1 or len(refs[path]) != 1:
            continue
        ref = next(iter(refs[path]))
        if len(by_id[ref[:2]]) != 1:
            continue
        candidate = stable(mft[path][0], rows)
        if candidate:
            valid[path] = candidate
    return valid, totals


def stable(current, rows):
    """Require one non-conflicting lifetime in the serialized export."""
    if not rows or len({r['ref'] for r in rows}) != 1:
        return
    entry, sequence, parent, pseq = rows[0]['ref']
    if (not all(n > 0 for n in (entry, sequence, parent, pseq, current['size']))
            or (current['entry'], current['parent']) != (entry, parent)):
        return
    rows = sorted(rows, key=lambda x: x['usn'])
    if len({r['usn'] for r in rows}) < len(rows):
        return
    first = rows[0]
    if first['when'] != current['born'] or 'FILE_CREATE' not in first['reason']:
        return
    matches = [r for r in rows if FINAL <= r['reason']]
    if len(matches) != 1:
        return
    close = matches[0]
    if not at(WINDOW[0]) <= first['when'] <= close['when'] < at(WINDOW[1]):
        return
    for r in rows:
        if r['reason'] & {'FILE_DELETE','RENAME_OLD_NAME','RENAME_NEW_NAME','HARD_LINK_CHANGE','REPARSE_POINT_CHANGE'}:
            return
        if r['usn'] > close['usn'] and r['reason'] & EDIT:
            return
    return dict(entry=entry, sequence=sequence, size=current['size'], mft=current['line'],
                create_line=first['line'], close_line=close['line'], when=close['when'])


def defender(dataset, repo):
    """Reuse the pinned Chapter 04 reader and the END-003 predicate."""
    sys.dont_write_bytecode = True
    ep = runpy.run_path(str(repo/'04-endpoint-detection/replay.py'))
    starts, temp = defaultdict(list), defaultdict(list)
    for i, x in ep['lines'](dataset, 'DeviceProcessEvents'):
        if x.get('ActionType') != 'ProcessCreated' or x.get('DeviceName','').casefold() != OWNER:
            continue
        dt = ep['utc'](x['ProcessCreationTime'])
        if not WINDOW[0] <= dt < WINDOW[1]:
            continue
        name = (x.get('FileName') or '').casefold()
        raw = (x.get('FolderPath') or '').casefold().replace('\\','/')
        if raw == 'c:/windows/temp/'+name:
            temp[raw].append(dict(line=i, at=at(dt), size=x.get('FileSize'), sha256=x.get('SHA256')))
        path = path_of(raw)
        if (not path or path.rsplit('/',1)[1] != name
                or '003' not in ep['classify'](False, '', x['FileName'], x['FolderPath'])):
            continue
        starts[path].append(dict(line=i, at=at(dt), size=x.get('FileSize'), sha256=x.get('SHA256'),
                                  sha1=x.get('SHA1'), identity=(x.get('DeviceId'), x.get('ProcessUniqueId'))))
    return starts, temp, ep['HASHES']['DeviceProcessEvents']


def exact(current, disks, starts):
    """Return one first process only if the physical reference and all version checks agree."""
    if len(disks) != 1 or not starts:
        return
    disk = disks[0]
    if not all(type(disk.get(k)) is int and disk[k] == current[k] for k in ('entry','sequence','size')):
        return
    sha = disk.get('sha256')
    if not isinstance(sha, str) or not re.fullmatch('[a-f0-9]{64}', sha):
        return
    if (len({x['identity'] for x in starts}) != len(starts)
            or any(not all(x['identity']) or x['size'] != disk['size'] or x['sha256'] != sha
                   or x['at'] < current['when'] for x in starts)):
        return
    ordered = sorted(starts, key=lambda x: x['at'])
    if len(ordered) > 1 and ordered[0]['at'] // 1000 == ordered[1]['at'] // 1000:
        return
    return ordered[0]


def correlate(current, disk_rows, starts):
    disks = defaultdict(list)
    for row in disk_rows:
        path = path_of(row.get('path'))
        if path:
            disks[path].append(row)
    groups, rows = [], []
    for path, meta in sorted(current.items()):
        link = digest(json.dumps([SCOPE, OWNER, 'C:', path, meta['entry'], meta['sequence'],
                                  meta['close_line']], separators=(',',':')).encode())
        def emit(stage, when, ref):
            rows.append(dict(Scope=SCOPE, Device='web01', Stream='file', Stage=stage, LinkId=link,
                             RecordId=ref, EventMs=when//1000))

        emit('close', meta['when'], 'WEB01:USN:'+str(meta['close_line']))
        first = exact(meta, disks[path], starts.get(path, []))
        info = {k:v for k,v in meta.items() if k != 'when'}
        info.update(file=path.rsplit('/',1)[-1], closed=stamp(meta['when']), matched=bool(first))
        if first:
            emit('process', first['at'], 'DeviceProcessEvents:'+str(first['line']))
            info.update(start=stamp(first['at']), process_line=first['line'], starts=len(starts[path]),
                        span_ms=first['at']//1000-meta['when']//1000)
        groups.append(info)
    return rows, groups


def support(z, current, starts, temp, members):
    """Additional forensic context. Neither artifact changes eligibility."""
    names = {p.rsplit('/',1)[1] for p in current}
    metric_rows, elsewhere = [], []
    namespf = [n for n in z.namelist() if n.startswith(PREFETCH) and n.lower().endswith('.pf')]
    for fn in sorted(namespf):
        base = fn.rsplit('/',1)[1].rsplit('-',1)[0].casefold()
        if base not in names:
            continue
        blob = z.read(fn)
        members[fn] = digest(blob)
        (path, entry, seq, index), slots = prefetch(blob, base)
        if path not in current:
            versions = {(x['sha256'], x['size']) for p, rows in starts.items() if p.endswith('/'+base)
                        for x in rows if x['sha256']}
            same = [x for x in temp.get(path, []) if (x['sha256'],x['size']) in versions]
            elsewhere.append(dict(prefetch=fn.rsplit('/',1)[1], windows_temp=path=='c:/windows/temp/'+base,
                                  same_version_lines=[x['line'] for x in same], slots=len(slots)))
            continue
        c = current[path]
        require(not (entry or seq) or (entry,seq) == (c['entry'],c['sequence']), 'mismatched Prefetch FRN')
        edges = [(i, s['line'], slot-s['at']) for i,slot in enumerate(slots,1) for s in starts[path]
                 if abs(slot-s['at']) <= 100_000]
        left, right = Counter(i for i,_,_ in edges), Counter(j for _,j,_ in edges)
        matches = [dict(slot=i, process_line=j, at=stamp(slots[i-1]), delta_us=delta)
                   for i,j,delta in edges if left[i] == right[j] == 1]
        metric_rows.append(dict(prefetch=fn.rsplit('/',1)[1], metric_index=index,
                                frn=[entry,seq] if entry else None, slots=len(slots), matches=matches))

    hive = z.read(CACHE)
    members[CACHE] = digest(hive)
    am = []
    for row in hive_rows(hive):
        path = path_of(row.get('LowerCaseLongPath'))
        if path not in current or path.rsplit('/',1)[1] != row.get('Name','').casefold():
            continue
        hits = [s['line'] for s in starts[path] if s['sha1'] and s['size'] == row.get('Size')
                and row.get('FileId') == '0000'+s['sha1']]
        if hits:
            am.append(dict(name=row['Name'], original_name=row.get('OriginalFileName'), cell=row['key_cell'],
                           size=row['Size'], process_lines=hits))
    return dict(prefetch_total=len(namespf), other_paths=elsewhere, prefetch=metric_rows,
                paired_slots=sum(len(x['matches']) for x in metric_rows), amcache_inventory=am,
                base_hive_sequence=list(struct.unpack_from('<II', hive, 4)), registry_logs_replayed=False)


def read(dataset, repo):
    starts, temp, dpe_sha = defender(dataset, repo)
    path = dataset / KAPE
    with path.open('rb') as f:
        require(hashlib.file_digest(f, 'sha256').hexdigest() == KAPE_SHA, 'unexpected WEB01 collection')
    members = {}
    with ZipFile(path) as z:
        require(len(z.namelist()) == len(set(z.namelist())), 'duplicate archive member name')
        current, totals = observations(z, members)
        optional = support(z, current, starts, temp, members)
    report = dict(archive_sha256=KAPE_SHA, process_sha256=dpe_sha, members_sha256=members,
                  export_lines=totals, eligible_closes=len(current), optional=optional,
                  process_starts=sum(map(len, starts.values())))
    return current, starts, report



def controls():
    """Generate local fragments with one changed binding at a time."""
    t = at(WINDOW[0]) + 1_000_000
    ref = (17,2,9,1)
    mft = dict(line=1, entry=17, parent=9, born=t, size=8192)
    opened = dict(line=10, usn=100, when=t, reason={'FILE_CREATE'}, ref=ref)
    closed = dict(line=11, usn=200, when=t+1000, reason=FINAL, ref=ref)
    rows = [opened,closed]
    checks = []

    def probe(name, cur=mft, hist=rows, match=False):
        require(bool(stable(cur,hist)) == match, 'USN control '+name)
        checks.append(name)

    probe('create through close', match=True)
    probe('unordered export', hist=rows[::-1], match=True)
    probe('later read close', hist=rows + [dict(closed, usn=300, reason={'CLOSE'})], match=True)
    probe('missing close', hist=rows[:1])
    probe('no data extension', hist=[opened,dict(closed,reason={'FILE_CREATE','CLOSE'})])
    probe('two closes', hist=rows+[dict(closed, usn=300)])
    probe('duplicate USN', hist=rows+[closed])
    probe('new sequence', hist=[opened,dict(closed,ref=(17,3,9,1))])
    probe('reused parent', hist=[opened,dict(closed,ref=(17,2,9,2))])
    probe('other MFT', cur=dict(mft,entry=18))
    probe('other parent', cur=dict(mft,parent=18))
    probe('other birth', cur=dict(mft,born=t-1000))
    probe('time reversal', hist=[opened,dict(closed,when=t-1000)])
    for flag in sorted(EDIT-{'FILE_CREATE'}):
        probe('later '+flag, hist=rows+[dict(closed,usn=300,reason={flag})])

    path = ROOT+'group/sample.exe'
    vhd = dict(path=path, entry=17, sequence=2, size=8192, sha256='a'*64)
    first = dict(line=42, identity=('one','one'), size=8192, sha256='a'*64, at=t+2000)
    second = dict(first, line=43, identity=('one','two'), at=t+3000)

    def test(name, disk=None, events=None, match=False):
        facts, groups = correlate({path:stable(mft,rows)}, [vhd] if disk is None else disk,
                                  {path:[first] if events is None else events})
        require(groups[0]['matched'] == match and len(facts) == (2 if match else 1), 'binding control '+name)
        if match:
            require(groups[0]['process_line'] == 42, 'first process')
        checks.append(name)

    test('same file', match=True)
    test('earliest of two starts', events=[second,first], match=True)
    test('duplicate disk row', disk=[vhd,vhd])
    test('no disk row', disk=[])
    test('other disk path', disk=[dict(vhd,path='c:/windows/temp/sample.exe')])
    test('other disk sequence', disk=[dict(vhd,sequence=3)])
    test('other disk entry', disk=[dict(vhd,entry=18)])
    test('other disk size', disk=[dict(vhd,size=8193)])
    test('other disk hash', disk=[dict(vhd,sha256='b'*64)])
    test('wrong hash format', disk=[dict(vhd,sha256='a')])
    test('missing process', events=[])
    test('duplicate process identity', events=[first,first])
    test('two versions same path', events=[first,dict(second,sha256='b'*64)])
    test('size conflict', events=[dict(first,size=42)])
    test('start before close', events=[dict(first,at=t)])
    test('first time tie', events=[first,dict(second,at=t+2001)])
    for name in ('c:/windows/temp/sample.exe', ROOT+'../sample.exe', ROOT+'sample.exe:other.exe',
                 ROOT+'sample.exe.tmp', 'd:/inetpub/mizanpay/uploads/sample.exe'):
        require(path_of(name) is None, 'path control')
        checks.append('reject '+name)
    return checks


def finish(cur, starts, report, disks):
    rows, groups = correlate(cur, disks, starts)
    checks = controls()
    report.update(checks=checks, passed=len(checks), groups=groups, facts=len(rows),
                  linked_starts=sum(g.get('starts',0) for g in groups),
                  complete_below_300s=sum(g['matched'] and 0 <= g['span_ms'] < 300000 for g in groups))
    return report, rows


def replay(dataset, repo, disk):
    return finish(*read(dataset, repo), json.loads(disk.read_text(encoding='utf-8')))


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    for key in ('dataset','repo','disk'):
        cli.add_argument('--'+key, type=Path, required=True)
    cli.add_argument('--facts', type=Path)
    args = cli.parse_args()
    result, output = replay(args.dataset, args.repo, args.disk)
    if args.facts:
        args.facts.write_text(json.dumps(output,indent=2,sort_keys=True)+'\n', encoding='utf-8')
    print(json.dumps(result,indent=2,sort_keys=True))

