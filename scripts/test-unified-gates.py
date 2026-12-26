"""Regression checks for the release orchestrator, including intentionally broken inputs."""
import json
from pathlib import Path
import runpy
import sys
import tempfile
import unittest

api = runpy.run_path(str(Path(__file__).with_name("run-unified-gates.py")))


class GateTests(unittest.TestCase):
    def test_plan(self):
        self.assertEqual(len(api["jobs"]("focused", None)), 33)
        rows = json.loads(api["PLAN"].read_bytes())
        for invalid in [rows[:-1], rows + rows[:1], rows[:-1] + [{"script": "scripts/test-no-such-test.mjs"}],
                        rows[:-1] + [{"script": "../outside.py"}]]:
            with self.assertRaises(ValueError):
                api["focused"](invalid)

    def test_nested_receipts(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/"result.json"
            good = {"id": "a", "state": "pass"}
            for rows in [[], [good, good], [dict(good, state="skipped")], [dict(good, state="fail")]]:
                path.write_text(json.dumps({"results": rows}))
                with self.assertRaises(ValueError):
                    api["verify_receipt"](path, 1)
            path.write_text(json.dumps({"results": [good]}))
            self.assertEqual(api["verify_receipt"](path, 1), 1)

    def test_child_failure(self):
        with tempfile.TemporaryDirectory() as folder:
            for i, (code, expected) in enumerate([("exit(7)", 7), ("import time;time.sleep(5)", 124)]):
                self.assertEqual(api["execute"]([sys.executable, "-c", code], Path(folder)/str(i), 1), expected)


if __name__ == "__main__":
    unittest.main()
