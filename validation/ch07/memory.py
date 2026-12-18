"""WEB01 acquisition-wide counts of fixed, case-folded names. No surrounding text is returned."""
from argparse import ArgumentParser
from collections import Counter
import hashlib
import json
from pathlib import Path
import re

IMAGE = Path('Memory Dumps/web01-PhysicalMemory.raw')
SIZE = 20_397_948_928
SHA256 = '243adb4fcd120176a80831e472d14c9b6f0b609901bc894653e60d11bd0b716c'
HANDLERS = ('g', 'e', 'put', 's')
PROGRAMS = ('certify', 'jp', 'mk', 'ps', 'gp', 'rubeus', 'ep', 'sp')
ENCODINGS = ('ascii', 'utf-16-le')
PAD = 512
BLOCK = 8 * 1024 * 1024
HANDLER = re.compile(r'(?<![a-z0-9_])(put|g|e|s)\.ashx$')
TERMINAL = re.compile(r'^(?:[\x00-\x20\x7f-\uffff]|[?#"<>:;,\'\)\]\}])')
CACHE_NAME = re.compile(r'^\.[0-9a-f]{6,16}\.compiled(?=[^a-z0-9_.-])')
MARKER = re.compile(r'(?:^|[/\\])uploads[/\\]kyc[/\\]cus-777777[/\\]$')
APP_NAME = re.compile(r'(?<![a-z0-9])app_web_(put|g|e|s)\.ashx$')
FLATTENED = re.compile(r'uploads_kyc_cus_777777_(put|g|e|s)_ashx$')
PROGRAM = re.compile(r'^[/\\]('+'|'.join(PROGRAMS)+r')\.exe')
ANCHORS = [(w, enc, w.encode(enc)) for w in ('ashx', 'cus-777777', 'w3wp.exe') for enc in ENCODINGS]


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def classify(word, left, right, counts):
    end = bool(TERMINAL.match(right))
    if word == 'ashx':
        item = HANDLER.search(left)
        if item and end:
            name = item[1]+'.ashx'
            counts['filename/'+name] += 1
            if MARKER.search(left[:item.start()]):
                counts['customer_path/'+name] += 1
        if item and CACHE_NAME.match(right):
            counts['cache_name/'+item[1]+'.ashx'] += 1
        item = APP_NAME.search(left)
        if item and re.match(r'^\.[a-z0-9_]{5,16}\.[a-z0-9_-]{5,16}\.dll(?=[^a-z0-9_.-])', right):
            counts['app_web_name/'+item[1]+'.ashx'] += 1
        item = FLATTENED.search(left)
        if item and end:
            counts['flattened_name/'+item[1]+'.ashx'] += 1
    elif word == 'cus-777777':
        if MARKER.search(left+right[:1]):
            counts['customer_directory'] += 1
            match = PROGRAM.match(right)
            if match and TERMINAL.match(right[match.end():]):
                counts['upload_path/'+match[1]+'.exe'] += 1
    elif word == 'w3wp.exe' and end and not re.search(r'[a-z0-9_-]w3wp\.exe$', left):
        counts['worker_name'] += 1


def scan_window(buf, low, high, counters):
    # Own each anchor by its first byte. Both sides include overlap, even at
    # odd offsets for UTF-16LE. The scanner never prints the decoded context.
    for word, encoding, literal in ANCHORS:
        i = buf.find(literal, low)
        while 0 <= i < high:
            width = 2 if encoding == 'utf-16-le' else 1
            j = i + len(literal)
            start = max(i-PAD, i % width)
            left = buf[start:j].decode(encoding, 'replace')
            right = buf[j:j+PAD].decode(encoding, 'replace')
            classify(word, left, right, counters[encoding])
            i = buf.find(literal, i+1)


def scan(reader, block=BLOCK):
    check(block >= PAD, 'Block too small')
    digest, size = hashlib.sha256(), 0
    counters = {e: Counter() for e in ENCODINGS}
    prev = b''
    current = reader.read(block)
    while current:
        digest.update(current)
        size += len(current)
        nxt = reader.read(block)
        scan_window((prev + current + nxt[:PAD]).lower(), len(prev), len(prev)+len(current), counters)
        prev, current = current[-PAD:], nxt
    return dict(bytes=size, sha256=digest.hexdigest(),
                counts={e:dict(sorted(c.items())) for e,c in counters.items()})


def verify(result):
    check(result['bytes'] == SIZE and result['sha256'] == SHA256, 'Unexpected WEB01 image')


def controls():
    from io import BytesIO
    examples = [
        ('/uploads/kyc/CUS-777777/G.ashx?','customer_path/g.ashx'),
        ('\\Uploads\\Kyc\\cus-777777\\put.ashx\x00','customer_path/put.ashx'),
        (' e.ashx.1a2b3c4d.compiled\x00','cache_name/e.ashx'),
        (' ASP.uploads_kyc_cus_777777_s_ashx\x00', 'flattened_name/s.ashx'),
        (' App_Web_g.ashx.a3e15bc7.13be9e10.dll\x00', 'app_web_name/g.ashx'),
        ('\\uploads\\kyc\\CUS-777777\\JP.EXE\x00', 'upload_path/jp.exe'),
        ('/Uploads/kyc/CUS-777777/ep.exe ', 'upload_path/ep.exe'),
        (' w3wp.exe ', 'worker_name'),
    ]
    n = 0
    for enc in ENCODINGS:
        for i, (phrase, label) in enumerate(examples):
            raw = b'\x00'*(PAD-7-2*i)+phrase.encode(enc)+b'\x00'*32
            hit = scan(BytesIO(raw), PAD)
            check(hit['counts'][enc].get(label) == 1, 'Required positive missed')
            check(scan(BytesIO(raw), PAD*3) == hit, 'Chunk split drift')
            n += 1
        for wrong in ('tag.ashx ', 'g.ashx.bak ', 'put.ashxx ', '/uploads/kyc/cus-7777777/jp.exe.old ',
                      '/wrong/mk.exe ', 'xw3wp.exe ', 'e.ashx.1.compiled ', '/uploads/kyc/cus-7777777/'):
            hit = scan(BytesIO((' '+wrong+' ').encode(enc)), PAD)
            check(not any(hit['counts'].values()), 'Near-match admitted')
            n += 1
    return n


def main():
    parser = ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--dataset', type=Path)
    mode.add_argument('--controls', action='store_true')
    args = parser.parse_args()
    passed = controls()
    if args.controls:
        print(json.dumps({'controls': passed}))
        return
    with (args.dataset/IMAGE).open('rb') as src:
        result = scan(src)
    verify(result)
    print(json.dumps(dict(controls=passed, **result), indent=2))


if __name__ == '__main__':
    main()
