"""Windows release gate. Require both suites, with no skipped cases."""
import sys
import unittest
from pathlib import Path

if __name__ == "__main__":
    folder = str(Path(__file__).resolve().parent)
    suite = unittest.TestSuite()
    for name, required in (("test_validate.py", 50), ("test_edges.py", 30)):
        cases = unittest.defaultTestLoader.discover(folder, pattern=name)
        if cases.countTestCases() != required:
            sys.exit(f"{name}: expected {required} tests, got {cases.countTestCases()}")
        suite.addTests(cases)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if result.testsRun != 80 or not result.wasSuccessful() or result.skipped or result.expectedFailures:
        sys.exit("Release blocked: require 80 passes without skips or expected failures")
    print("PASS 80/80")
