"""Exercise disk preparation with small synthetic ZIP and Zstandard inputs."""
from contextlib import redirect_stdout
from hashlib import sha256
from io import StringIO
import json
import os
from pathlib import Path
import stat
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from zipfile import ZipFile

import diskprep


class DiskPreparationTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        self.archive = root / 'synthetic.zip'
        self.output = root / 'output'
        self.output.mkdir()
        self.dest = self.output / 'image.raw'
        self.enterContext(redirect_stdout(StringIO()))

    def prepare(self, content, expected, *, valid_archive=True):
        compressed = subprocess.run(['zstd', '-cq'], input=content, capture_output=True,
                                    check=True).stdout
        manifest = {
            'vhd_logical_bytes': len(expected),
            'vhd_sha256': sha256(expected).hexdigest(),
            'archive_sha256': sha256(compressed).hexdigest(),
            'snapshot_created_utc': '2026-01-01T00:00:00Z',
        }
        with ZipFile(self.archive, 'w') as archive:
            archive.writestr('web01/osdisk-web01.manifest.json', json.dumps(manifest))
            archive.writestr('web01/osdisk-web01.vhd.zst', compressed)
        archive_digest = sha256(self.archive.read_bytes()).hexdigest() if valid_archive else '0' * 64
        with patch.multiple(diskprep, ZIP=archive_digest, ZST=manifest['archive_sha256'],
                            VHD=manifest['vhd_sha256'], SIZE=len(expected)):
            diskprep.prepare(self.archive, self.dest)

    def test_failed_image_verification_allows_retry(self):
        expected = bytes(1024*1024) + b'verified image'
        with self.assertRaisesRegex(ValueError, 'Disk check'):
            self.prepare(bytes(1024*1024) + b'corrupted data', expected)
        self.assertEqual(list(self.output.iterdir()), [])

        self.prepare(expected, expected)
        self.assertEqual(self.dest.read_bytes(), expected)
        self.assertEqual(stat.S_IMODE(self.dest.stat().st_mode), 0o400)
        self.assertEqual(list(self.output.iterdir()), [self.dest])

    def test_failed_archive_verification_discards_output(self):
        content = b'synthetic image'
        with self.assertRaisesRegex(ValueError, 'ZIP digest'):
            self.prepare(content, content, valid_archive=False)
        self.assertEqual(list(self.output.iterdir()), [])

    def test_oversized_image_discards_output(self):
        with self.assertRaisesRegex(ValueError, 'Unexpected image size'):
            self.prepare(b'synthetic image', b'short')
        self.assertEqual(list(self.output.iterdir()), [])

    def test_existing_destination_is_preserved(self):
        self.dest.write_bytes(b'existing file')
        with self.assertRaisesRegex(ValueError, 'Use a new private location'):
            self.prepare(b'synthetic image', b'synthetic image')
        self.assertEqual(self.dest.read_bytes(), b'existing file')
        self.assertEqual(list(self.output.iterdir()), [self.dest])

    def test_destination_created_during_conversion_is_preserved(self):
        link = os.link

        def publish(staged, destination):
            self.assertFalse(self.dest.exists())
            self.dest.write_bytes(b'concurrent output')
            link(staged, destination)

        with patch.object(diskprep.os, 'link', side_effect=publish):
            with self.assertRaises(FileExistsError):
                self.prepare(b'synthetic image', b'synthetic image')
        self.assertEqual(self.dest.read_bytes(), b'concurrent output')
        self.assertEqual(list(self.output.iterdir()), [self.dest])


if __name__ == '__main__':
    unittest.main()
