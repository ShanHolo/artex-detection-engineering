"""Offline unit checks for disk.content_class and disk.link. No volume or export reads."""
from collections import Counter
import json
import struct
import sys

sys.dont_write_bytecode = True
import disk


def check(ok, label):
    if not ok:
        raise ValueError(label)


def header(*, sections=1, magic=0x10b, optional=96, room=None, pointer=64):
    """Inert byte array with just the fields inspected by the classifier. No program code."""
    extent = 64 + 24 + optional + sections*40 if room is None else room
    buf = bytearray(max(90, extent))
    buf[:2] = b'MZ'
    struct.pack_into('<I', buf, 60, pointer)
    buf[64:68] = b'PE\x00\x00'
    for pos, value in ((70,sections), (84,optional), (88,magic)):
        struct.pack_into('<H', buf, pos, value)
    return bytes(buf[:extent])


def classification():
    tests = Counter()

    def case(group, label, blob, wanted='other'):
        check(disk.content_class(blob) == wanted, group+' '+label)
        tests[group] += 1

    for label, blob in [
        ('page', b'<%@ Page %>'), ('handler', b'<%@WebHandler %>'),
        ('mixed case', b'\t\n<%@ wEbHaNdLeR\n%>'),
        ('UTF-8 BOM', b'\xef\xbb\xbf  <%@ PAGE %>'),
        ('body limit', b'<%@ Page'+b' '*800+b'%>')]:
        case('directive', label, blob, 'aspnet')
    for label, blob in [
        ('empty', b''), ('extension alone', b'example.aspx'),
        ('marker alone', b'<%@'), ('unterminated', b'<%@ Page'),
        ('unrelated directive', b'<%@ Import %>'),
        ('longer identifier', b'<%@ WebHandlerExtra %>'),
        ('missing word boundary', b'<%@ Page2 %>'),
        ('embedded marker', b'text <%@ Page %>'),
        ('premature angle bracket', b'<%@ Page > %>'),
        ('over body limit', b'<%@ Page'+b' '*801+b'%>')]:
        case('directive', label, blob)

    for label, blob in [
        ('PE32 fields', header()), ('PE32+ fields', header(magic=0x20b)),
        ('max sections', header(sections=96)), ('extra space', header()+bytes(12))]:
        case('header', label, blob, 'pe')
    for label, blob in [
        ('missing DOS signature', b'XX'+header()[2:]), ('signature alone', b'MZ'),
        ('short DOS header', header(room=63)), ('offset before header', header(pointer=63)),
        ('offset beyond input', header(pointer=0xffffffff)),
        ('incomplete optional magic', header(room=89)),
        ('other signature', header()[:64]+b'PX'+header()[66:]),
        ('no sections', header(sections=0)), ('too many sections', header(sections=97)),
        ('small optional header', header(optional=95)),
        ('unknown magic', header(magic=0)), ('short final entry', header()[:-1]),
        ('missing second entry', header(sections=2, room=len(header())))]:
        case('header', label, blob)
    return tests


def histories():
    counts = Counter()
    path = disk.PREFIX+'unit/sample.ashx'
    elsewhere = disk.PREFIX+'another/sample.ashx'
    now = disk.milliseconds(disk.SNAPSHOT)
    a = dict(line=10, ms=now-3000, sha256='a'*64, size=17)
    b = dict(line=11, ms=now-2000, sha256='b'*64, size=23)
    c = dict(line=12, ms=now-1000, sha256='c'*64, size=31)
    file = dict(path=path, entry=5, sequence=2, sha256=b['sha256'], size=b['size'])
    file['class'] = 'aspnet'

    def case(label, batch, files, count):
        matched, facts = disk.link({path:batch}, files)
        stages = ['initial','latest','snapshot'][:count]
        check([x['Stage'] for x in facts] == stages, label+' stages')
        check(len(matched) == int(count == 3), label+' matched')
        if count:
            ordered = sorted(batch, key=lambda x:x['ms'])
            check([x['EventMs'] for x in facts] == [ordered[0]['ms'],ordered[-1]['ms'],now][:count],
                  label+' chronology')
            check(len({x['RecordId'] for x in facts}) == count, label+' distinct records')
            check(len({x['LinkId'] for x in facts}) == 1, label+' common path')
            check(all((x['Scope'], x['Device'], x['Stream']) == (disk.SCOPE,'web01','revision')
                      for x in facts), label+' scope')
            if matched:
                check(matched[0]['history'] == ordered and matched[0]['path'] == path
                      and (matched[0]['entry'],matched[0]['sequence']) == (5,2), label+' history')
        counts[{0:'excluded',2:'incomplete',3:'complete'}[count]] += 1
        return facts

    complete = case('changed version', [a,b], [file], 3)
    check(case('input order', [b,a], [file], 3) == complete, 'unstable order')
    case('same content repeated at end', [a,b,dict(c,sha256=b['sha256'],size=b['size'])], [file], 3)
    case('three versions', [b,c,a], [dict(file,sha256=c['sha256'],size=c['size'])], 3)
    case('ignore other file', [a,b], [dict(file,path=elsewhere),file], 3)
    case('just before snapshot', [a,dict(b,ms=now-1)], [file], 3)
    case('empty history', [], [file], 0)
    case('no earlier upload', [b], [file], 0)
    case('no later upload', [a], [file], 0)
    case('same bytes', [a,dict(b,sha256=a['sha256'],size=a['size'])], [file], 0)
    case('reverted version', [a,b,dict(c,sha256=a['sha256'],size=a['size'])],
         [dict(file,sha256=a['sha256'],size=a['size'])], 0)
    case('tie', [a,dict(b,ms=a['ms'])], [file], 0)
    case('interior tie', [a,b,dict(c,ms=b['ms'])], [file], 0)
    case('snapshot tie', [a,dict(b,ms=now)], [file], 0)
    case('future change', [a,dict(b,ms=now+1)], [file], 0)
    case('missing snapshot', [a,b], [], 2)
    case('same basename in different directory', [a,b], [dict(file,path=elsewhere)], 2)
    case('duplicate allocated rows', [a,b], [file,file], 2)
    case('conflicting references', [a,b], [file,dict(file,sequence=3)], 2)
    case('earlier version on disk', [a,b,c], [file], 2)
    case('different hash', [a,b], [dict(file,sha256=c['sha256'])], 2)
    case('different size', [a,b], [dict(file,size=b['size']+1)], 2)
    for wrong in ('pe','other',''):
        case('incorrect content class', [a,b], [dict(file, **{'class':wrong})], 2)

    for batch in ([a,b,b], [a,dict(b,line=a['line'])]):
        try:
            disk.link({path:batch}, [file])
        except ValueError as exc:
            check(str(exc) == 'Duplicate source reference', 'wrong rejection')
            counts['duplicate_rejected'] += 1
        else:
            raise ValueError('duplicate log identity accepted')

    first, last = dict(a,line=20), dict(b,line=21)
    matched, facts = disk.link({path:[a],elsewhere:[last]}, [file])
    check(not matched and not facts, 'separate histories combined')
    counts['separate_paths'] += 1
    matched, facts = disk.link({path:[a,b],elsewhere:[first,last]},
                               [file,dict(file,path=elsewhere,entry=6)])
    check(len(matched) == 2 and sorted(Counter(x['LinkId'] for x in facts).values()) == [3,3]
          and len({x['RecordId'] for x in facts}) == 6, 'unrelated paths merged')
    counts['separate_paths'] += 1
    return counts


def tests():
    classes, links = classification(), histories()
    return dict(content_class=classes, link=links, passed=sum(classes.values())+sum(links.values()))


if __name__ == '__main__':
    print(json.dumps(tests(), sort_keys=True))
