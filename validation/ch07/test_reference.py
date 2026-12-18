"""Control selection tests. No image, extracted files or running services required."""
import unittest
from unittest.mock import patch

import reference as ref


class ReferenceTests(unittest.TestCase):
    def test_candidate_scope(self):
        def label(name, size, framework=False):
            return ref.classify(ref.Entry(name, "11-128-1", size), framework)

        self.assertEqual(label("one.exe", 8192), "system32-exe")
        self.assertEqual(label("two.dll", 1048576), "system32-dll")
        self.assertIsNone(label("too-small.exe", 8191))
        self.assertIsNone(label("too-large.dll", 1048577))
        self.assertIsNone(label("nested/one.exe", 8192))
        self.assertIsNone(label("uploads/item.exe", 8192))
        self.assertIsNone(label("uploads/item.aspx", 4096, True))
        self.assertIsNone(label("framework/v4.0.30319/uploads/item.aspx", 4096, True))
        root = "framework64/v4.0.30319/asp.netwebadminfiles/"
        self.assertEqual(label(root + "one.aspx", 1024, True), "framework-aspx")
        self.assertEqual(label(root + "two.ashx", 1024, True), "framework-ashx")
        self.assertIsNone(label(root + "large.aspx", 131073, True))

    def test_unnamed_allocated_data_only(self):
        names = [("one.EXE", "11-128-1"), ("two.exe:other.exe", "12-128-1"),
                 ("three.exe", "13-48-2"), ("../outside.exe", "14-128-1")]
        rows = [f"0|/{n}|{a}|r/rrwxrwxrwx|0|0|8192|0|0|0|0" for n, a in names]
        with patch.object(ref.subprocess, "run") as call:
            call.return_value.stdout = "\n".join(rows).encode()
            self.assertEqual(list(ref.entries("example", "5")), [ref.Entry("one.exe", "11-128-1", 8192)])
            self.assertIn("-u", call.call_args.args[0])

    def test_bad_headers(self):
        self.assertFalse(ref.is_pe(b""))
        self.assertFalse(ref.is_pe(b"MZ" + bytes(126)))
        self.assertFalse(ref.is_pe(b"MZ" + bytes(58) + b"\xff" * 4))

    def test_unique_and_ordered(self):
        groups = {label: [ref.Entry(f"{label}-{i}", f"{i}-128-1", 8192) for i in range(3)]
                  for label in ref.LABELS}
        groups["framework-ashx"] = []

        def fixture(groups):
            stats = {"groups": {}}

            def read(entry):
                return b"duplicate" if entry.name.startswith("framework-") else entry.name.encode()

            with patch.object(ref, "TARGET", 2), patch.object(ref, "is_pe", return_value=True):
                output = list(ref.selection(groups, read, stats))
            return output, stats

        rows, stats = fixture(groups)
        self.assertEqual((rows, stats), fixture({k: list(reversed(v)) for k, v in groups.items()}))
        self.assertEqual(len(set(data for _, data in rows)), 5)
        self.assertEqual(stats["groups"]["framework-aspx"]["duplicates"], 2)

    def test_insufficient_controls_fail(self):
        groups = {label: [] for label in ref.LABELS}
        with self.assertRaisesRegex(ValueError, "Insufficient"):
            list(ref.selection(groups, lambda _: b"", {"groups": {}}))

    def test_reject_bad_attribute(self):
        with patch.object(ref.subprocess, "Popen") as run:
            with self.assertRaisesRegex(ValueError, "attribute"):
                ref.read_entry("example", ref.Entry("a", "11-48-1", 8192))
            run.assert_not_called()


if __name__ == "__main__":
    unittest.main()

