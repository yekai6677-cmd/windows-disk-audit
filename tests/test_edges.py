"""Regression checks for the command-line contract, docs and Windows inventory."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch, MagicMock

from test_validate import TABLE, HEADER, REQUEST, FINGERPRINT, run_cli

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import scan
import validate


class Edges(unittest.TestCase):
    def blocked(self, text, *args):
        r = run_cli(text, *args)
        self.assertEqual(r.returncode, 2)
        self.assertFalse(r.stdout)
        self.assertIn(b"BLOCKED:", r.stderr)

    def test_negative_unknown(self):
        self.blocked(TABLE.replace("1 MiB | 授权", "-未知（原因） | 授权"), *REQUEST)

    def test_unknown_gain(self):
        t = TABLE.replace("1 MiB | 授权", "未知（原因） | 授权")
        self.assertEqual(run_cli(t).returncode, 0)
        self.blocked(t, *REQUEST)

    def test_unlisted_action(self):
        self.blocked(TABLE.replace("永久删除", "删除"))

    def test_bold(self):
        t = TABLE.replace("永久删除", "**永久删除**").replace("低", "**低**")
        self.assertEqual(run_cli(t, *REQUEST).returncode, 0)

    def test_encoded_action(self):
        t = TABLE.replace("永久删除", "&#27704;久删除")
        self.assertEqual(run_cli(t, *REQUEST).returncode, 0)

    def test_root(self):
        self.assertEqual(run_cli(TABLE.replace("a.bin", "D:\\")).returncode, 0)

    def test_separator(self):
        self.blocked(TABLE.replace("a.bin |", "a.bin\\|"))

    def test_wrong_receipt(self):
        self.blocked(TABLE, "--preflight", FINGERPRINT, "--approved", "A1")

    def test_missing_cli_value(self):
        self.blocked(TABLE, "--request")

    def test_unrecognized_option(self):
        self.blocked(TABLE, "--bogus")

    def test_short_option(self):
        self.blocked(TABLE, "--req", "A1")

    def test_case_duplicate(self):
        self.blocked(TABLE.replace("A2", "a1"))

    def test_no_items(self):
        self.blocked(HEADER)

    def test_headers(self):
        for name in ("SKILL.md", "README.md"):
            self.assertIn("| " + " | ".join(validate.FIELDS) + " |",
                          (ROOT / name).read_text(encoding="utf8"))

    def test_readme(self):
        text = (ROOT / "README.md").read_text(encoding="utf8")
        start = text.index("| 编号 | 路径 |")
        table = text[start:].split("\n\n")[0]
        self.assertEqual(run_cli(table, "--request", "A01").returncode, 0)
        self.blocked(table, "--request", "A02")
        self.blocked(table, "--request", "A03")

    def test_documented_flow(self):
        first = run_cli(TABLE.replace("\n", "\r\n"), *REQUEST)
        receipt = first.stdout.decode().split()[1]
        self.assertEqual(run_cli(TABLE, "--preflight", receipt, "--approved", "A1").returncode, 0)


class Inventory(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.file = self.root / "private.txt"
        self.file.write_bytes(b"abc")

    def cli(self, *args, status=2):
        r = subprocess.run([sys.executable, "-B", str(ROOT/"scripts/scan.py"), *args],
                           capture_output=True, timeout=15)
        self.assertEqual(r.returncode, status)
        self.assertFalse(r.stderr)
        return json.loads(r.stdout)

    def test_missing(self):
        self.assertIn("error", self.cli(self.root/"absent"))

    def test_file(self):
        self.assertIn("error", self.cli(self.file))

    def test_relative(self):
        self.assertIn("error", self.cli("."))

    def test_stream(self):
        self.assertIn("error", self.cli(str(self.file)+":stream"))

    def test_network(self):
        self.assertIn("error", self.cli(r"\\invalid\share"))

    def test_drive_type(self):
        with patch.object(scan, "drive_type", return_value=4):
            with self.assertRaises(ValueError):
                scan.scan(self.root)

    def test_counts(self):
        counts = self.cli(self.root, status=0)["counts"]
        self.assertEqual(counts, dict(files=1, errors=0, linked_or_offline=0,
                         extra_hardlinks=0, hardlinked_files=0, sparse_or_compressed=0))

    def test_hardlinks(self):
        for name in ("a","b"):
            q = self.root/name
            q.mkdir()
            os.link(self.file, q/"link")
        result = scan.scan(self.root)
        self.assertEqual(result["logical_bytes"], 3)
        self.assertEqual(result["counts"]["extra_hardlinks"], 2)

    def test_junction(self):
        target = self.root/"target"
        target.mkdir()
        subprocess.run(["cmd.exe", "/d", "/c", "mklink", "/J", str(self.root/"junction"),
                        str(target)], check=True, capture_output=True)
        self.assertEqual(scan.scan(self.root)["counts"]["linked_or_offline"], 1)

    def test_offline(self):
        fake = MagicMock()
        items = [MagicMock(), MagicMock()]
        for item, flag in zip(items, (0x1000, 0x400000)):
            item.name = "placeholder"
            item.stat.return_value.st_file_attributes = flag
        fake.__enter__.return_value = items
        with patch.object(scan.os, "scandir", return_value=fake):
            result = scan.scan(self.root)
        self.assertEqual(result["counts"]["linked_or_offline"], 2)
        self.assertEqual(result["logical_bytes"], 0)
        for item in items:
            item.is_dir.assert_not_called()

    def test_diagnostic_limit(self):
        for i in range(7):
            (self.root / str(i)).mkdir()
        real = os.scandir
        def limited(path):
            if Path(path) != self.root:
                raise PermissionError(13, "Denied")
            return real(path)
        with patch.object(scan.os, "scandir", limited):
            result = scan.scan(self.root, summary=True)
        self.assertEqual(result["counts"]["errors"], 7)
        self.assertEqual(len(result["errors_sample"]), 5)
        self.assertNotIn("path", result["errors_sample"][0])

    def test_denied(self):
        sub = self.root/"private-folder"
        sub.mkdir()
        real = os.scandir
        def limited(path):
            if Path(path) == sub:
                raise PermissionError(13, "Denied")
            return real(path)
        with patch.object(scan.os, "scandir", limited):
            r = scan.scan(self.root)
        self.assertEqual(r["counts"]["errors"], 1)
        self.assertEqual(r["errors_sample"][0]["type"], "PermissionError")

    def test_summary(self):
        r = self.cli("--summary", self.root, status=0)
        self.assertNotIn("private", str(r))
        self.assertNotIn("largest", r)
        self.assertNotIn("top", r)
        self.assertEqual(r["logical_bytes"], 3)

    def test_prefixed(self):
        self.assertEqual(self.cli("\\\\?\\" + str(self.root), status=0)["logical_bytes"], 3)
