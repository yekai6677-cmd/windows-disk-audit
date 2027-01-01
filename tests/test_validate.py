"""50 CLI regressions from v1.0.4. Inputs are synthetic, no disk operations."""
import hashlib
from pathlib import Path
import subprocess
import sys
import unittest

CLI = Path(__file__).resolve().parents[1] / "scripts" / "validate.py"
FIELDS = "编号|路径|风险等级|依据与影响|当前大小|建议操作及保留对象|预计净释放|前置条件".split("|")
ITEM = ["A1", "a.bin", "低", "已比对哈希，保留原件", "1 MiB",
        "永久删除副本，保留 b.bin", "1 MiB", "授权且复核"]


def row(fields):
    return "| " + " | ".join(fields) + " |\n"


HEADER = row(FIELDS) + row(["---"] * 8)
TABLE = HEADER + row(ITEM) + row(ITEM).replace("A1", "A2").replace("a.bin", "c.bin")
FINGERPRINT = hashlib.sha256(TABLE.strip().encode()).hexdigest()
RECEIPT = hashlib.sha256((FINGERPRINT + ":a1").encode()).hexdigest() + ":a1"
REQUEST = ("--request", "A1")
CHECK = ("--preflight", RECEIPT, "--approved", "A1")


def run_cli(table, *args):
    return subprocess.run(
        [sys.executable, "-B", "-X", "utf8", str(CLI), *args],
        input=table.encode(), capture_output=True, timeout=15,
    )


class Checklist(unittest.TestCase):
    def test_read_only(self):
        result = run_cli(TABLE)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.decode().strip(), "READ_ONLY_OK " + FINGERPRINT)

    def test_request(self):
        result = run_cli(TABLE, *REQUEST)
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = result.stdout.decode().splitlines()
        self.assertEqual(lines[0], "REQUEST_OK " + RECEIPT)
        self.assertTrue(lines[1].endswith(" A1"))

    def test_preflight(self):
        result = run_cli(TABLE, *CHECK)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.decode().strip(), "PREFLIGHT_OK " + FINGERPRINT + " A1")


def add_rejection(name, table, args):
    def test(self):
        result = run_cli(table, *args)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(result.stdout, b"")
        self.assertIn(b"BLOCKED:", result.stderr)

    setattr(Checklist, "test_reject_" + name, test)


invalid = {
    "empty": "",
    "no_items": HEADER,
    "missing_column": HEADER + row(ITEM[:-1]),
    "extra_column": HEADER + row(ITEM + ["x"]),
    "renamed_id": TABLE.replace("编号", "序号"),
    "duplicate_id": TABLE.replace("A2", "A1"),
    "bad_risk": TABLE.replace("低", "安全"),
    "merged_header": TABLE.replace("依据与影响", "操作"),
    "bad_size": TABLE.replace("1 MiB", "一个"),
    "ditto": TABLE.replace("a.bin", "同上"),
    "placeholder": TABLE.replace("a.bin", "—"),
    "invisible": TABLE.replace("a.bin", "\u200b"),
}
for i in range(8):
    invalid[f"blank_field_{i+1}"] = HEADER + row(ITEM[:i] + [""] + ITEM[i+1:])

for case, data in invalid.items():
    add_rejection("request_" + case, data, REQUEST)
    add_rejection("preflight_" + case, data, CHECK)

add_rejection("missing_approval", TABLE, ("--preflight", RECEIPT))
add_rejection("missing_receipt", TABLE, ("--approved", "A1"))
add_rejection("outside_scope", TABLE, ("--preflight", RECEIPT, "--approved", "A2"))
add_rejection("changed_path", TABLE.replace("a.bin", "new.bin"), CHECK)
add_rejection("unknown_id", TABLE, ("--request", "A3"))
add_rejection("protected", TABLE.replace("永久删除", "保留"), REQUEST)
add_rejection("extreme_risk", TABLE.replace("低", "极高"), REQUEST)


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Checklist)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if result.testsRun != 50 or result.skipped or result.expectedFailures or not result.wasSuccessful():
        sys.exit("Required: 50 passes, no skips or expected failures")
    print("PASS 50/50")
