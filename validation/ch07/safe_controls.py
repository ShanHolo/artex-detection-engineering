"""Small, deterministic YARA specificity checks. All data stay in memory.

controls() yields unique (family/name, bytes) pairs in the order below. An
unexpected match merits manual review. These hand-picked fixtures say nothing
about background frequency or the false-positive rate in a production estate.
"""
from collections import Counter
from hashlib import sha256
from io import BytesIO
from struct import pack
from zipfile import ZIP_STORED, ZipFile, ZipInfo


def _archive():
    """A fixed, uncompressed archive with a single ordinary text member."""
    data = BytesIO()
    member = ZipInfo('README.txt', date_time=(2020, 1, 1, 0, 0, 0))
    member.create_system = 3
    member.compress_type = ZIP_STORED
    member.external_attr = 0o100644 << 16
    with ZipFile(data, 'w') as archive:
        archive.writestr(member, b'Health page inventory\r\n/monitor/ping.ashx\r\n/status.aspx\r\n')
    return data.getvalue()


def controls():
    """Yield inert synthetic data only. Do not write, compile or load samples."""
    def wide(text):
        return text.encode('utf-16le')

    # Directives are incomplete templates. They have no handlers or code bodies.
    yield 'handler/health.ashx', (
        b'<%@ WebHandler Language="C#" Class="Portal.Health" %>\r\n'
        b'// heartbeat display fixture, response type text/plain\r\n')
    yield 'handler/metrics.ashx', (
        b'<%@ WebHandler Language="VB" Class="Monitoring.Metrics" %>\n'
        b"' Uptime, queue length and request counts\n")
    yield 'handler/image.ashx', (
        b"\xef\xbb\xbf<%@ WebHandler\n Class='Images.Thumbnail'\n Language='C#' %>\n"
        b'// size: 96 x 96, media type: image/png')
    yield 'handler/receipt.ashx', wide(
        '<%@ WebHandler Language="C#" Class="Reports.Receipt" %>\r\n'
        '// Print preview for a sample document')
    yield 'handler/locale.ashx', (
        "<%@ wEbHaNdLeR LaNgUaGe='C#' ClAsS='Demo.Locale' %>\n"
        "// Idioma de la interfaz · español\n").encode('utf-8')
    yield 'handler/cache.ashx', (
        b'<%@ WebHandler Class="Portal.CacheStatus" Language="C#" %>\r\n'
        b'// System.Web.IHttpHandler interface reference only.\r\n'
        b'// Content-Type: application/json')

    # Static markup only. No server scripts or active forms.
    yield 'page/status.aspx', (
        b'<%@ Page Language="C#" %>\n<html><title>Status</title>'
        b'<body><p>Services available</p></body></html>')
    yield 'page/trace.aspx', (
        b'<%@ Page Language="VB" Trace="false" %>\r\n'
        b'<h1>Diagnostics</h1><pre>Responses: 64\nErrors: 0</pre>')
    yield 'page/attachment.aspx', (
        b"<%@ Page Language='C#' %>\n"
        b'<p>File attachments are disabled on this site.</p>'
        b'<p>Contact the document team for help.</p>')
    yield 'page/import.aspx', (
        b'<%@ Page Language="C#" %>\n<%@ Import Namespace="System.IO" %>\n'
        b'<h1>Read-only storage report</h1><p>Volume ready.</p>')
    yield 'page/error.aspx', wide(
        '\ufeff<%@ Page Language="C#" %>\r\n'
        '<h1>Page unavailable</h1><p>Request reference 0042</p>')
    yield 'page/help.aspx', (
        b'<%@ pAgE lAnGuAgE="C#" %>\n'
        b'<p>Static help for <code>Health.ashx</code> and <code>Trace.aspx</code></p>')

    # Isolated API names in comments, reference lists and diagnostic messages.
    yield 'source/context.cs.txt', (
        b'// IHttpHandler documentation\n// ProcessRequest(HttpContext context)\n'
        b'// IsReusable property. No implementation in this excerpt.')
    yield 'source/process.xml', (
        b'<doc><member name="T:System.Diagnostics.ProcessStartInfo">'
        b'<summary>Reference index.</summary></member></doc>')
    yield 'source/redirect.txt', wide(
        'Property index\r\nRedirectStandardOutput\tBoolean\r\n'
        'StandardOutputEncoding\tEncoding\r\n')
    yield 'source/file.cs.txt', (
        b'// Reference topics for file properties\n'
        b'// System.IO.FileInfo\n// Length, DirectoryName, CreationTimeUtc')
    yield 'source/codec.csv', (
        b'Topic,ReturnType\r\nConvert.FromBase64String,Byte[]\r\n'
        b'Encoding.UTF8.GetString,String\r\n')
    yield 'source/response.log', (
        b'Sample renderer warning: Response.Write was called after headers were sent.\n'
        b'Component: System.Web.HttpResponse\n')

    # Documentation and telemetry mention filenames or tool names as text.
    yield 'docs/triage.md', (
        b'# Training note\nAn .ashx or .aspx extension alone cannot identify a web shell.\n'
        b'Check the approved site manifest and change record.\n')
    yield 'docs/markup.html', (
        b'<p>Example directive</p><pre>&lt;%@ WebHandler Language="C#" '
        b'Class="Status" %&gt;</pre><p>The example has no implementation.</p>')
    yield 'docs/access.log', (
        b'#Fields: date time cs-method cs-uri-stem sc-status\r\n'
        b'2025-01-03 04:00:00 GET /health.ashx 200\r\n'
        b'2025-01-03 04:01:00 GET /info.aspx 304\r\n')
    yield 'docs/glossary.txt', (
        b'Index of security case studies\nCertify ........ p. 12\n'
        b'Rubeus ......... p. 40\nMimikatz ....... p. 91\n')
    yield 'docs/policy.txt', wide(
        'Software review board\r\nCertify release records before publication.\r\n')
    yield 'docs/observability.json', (
        b'{"group":"web","route":"report.ashx","counter":"process start count",'
        b'"unit":"events","value":12}')

    # Four layouts for each product. Each contains just one product marker.
    for family, spelling, symbol in (
        ('Certify', 'cErTiFy', 'Certify.Program'),
        ('Rubeus', 'rUbEuS', 'Rubeus.Program'),
        ('Mimikatz', 'mImIkAtZ', 'mimikatz.pdb'),
    ):
        slug = family.lower()
        yield f'inventory/{slug}.csv', (
            f'File,Disposition\r\n{family}.exe,training-reference-only\r\n').encode('ascii')
        yield f'index/{slug}.txt', wide('Reference index\r\n' + symbol + '\r\n')
        yield f'catalog/{slug}.json', (
            '{"course":"awareness","label":"' + spelling + '"}').encode('ascii')
        # Invalid DOS header: e_lfanew points beyond EOF, with no PE signature.
        yield f'invalid-mz/{slug}.bin', (
            b'MZ' + bytes(58) + pack('<I', 4096) + wide(family) + bytes(2))

    # Contextual benign byte patterns. Truncated formats are labelled accordingly.
    yield 'benign/site-inventory.zip', _archive()
    yield 'benign/metrics.bin', (
        b'METR' + pack('<I', 4) + b''.join(pack('<II', i, v)
                                           for i, v in enumerate((248, 0, 115, 64))))
    yield 'benign/encoding-table.bin', bytes(range(256))
    yield 'benign/event-fragment.bin', (
        b'EVT0' + wide('Site Monitor\x00Health.ashx\x00Healthy\x00') + bytes(16))
    yield 'benign/database-header-fragment.bin', (
        b'SQLite format 3\x00' + b'\x10\x00\x01\x01\x00\x40\x20\x20' + bytes(76))
    yield 'benign/image-header-fragment.bin', (
        b'GIF89a' + pack('<HH', 32, 32) + bytes(3))


def summary():
    """Fingerprint length-prefixed UTF-8 labels and raw bytes in iteration order."""
    seen_labels, seen_data = set(), set()
    counts = Counter()
    digest = sha256()
    for label, blob in controls():
        if not isinstance(label, str) or not isinstance(blob, bytes) or not blob:
            raise ValueError('Expected a nonempty bytes value and a string label')
        if label in seen_labels or blob in seen_data:
            raise ValueError('Duplicate label or data')
        seen_labels.add(label)
        seen_data.add(blob)
        counts[label.split('/', 1)[0]] += 1
        for item in (label.encode('utf-8'), blob):
            digest.update(pack('>I', len(item)))
            digest.update(item)
    return dict(counts), len(seen_labels), digest.hexdigest()


if __name__ == '__main__':
    families, total, fingerprint = summary()
    print(families)
    print(total, fingerprint)
