"""Negative controls for current decisions over immutable historical receipts."""
from pathlib import Path
import runpy
import unittest

gate = runpy.run_path(str(Path(__file__).with_name("run-release-gates.py")))


class Decisions(unittest.TestCase):
    def setUp(self):
        self.raw = dict(state="historical-disagreement", exit=1, historicalDisagreement=dict(
            id="RWT11", expected="partial", coverage="rejected", status="fail"))
        self.v1 = dict(knownHistoricalDisagreement=True, conformance=[
            dict(id=f"RVC{i:02}", expected="v1 rejects historical RWT11 non-string beside valid source"
                 if i == 2 else "", status="pass") for i in range(1, 12)])
        self.rows = [dict(id=str(i), status="pass", original="skip", fidelity="installed-cli")
                     for i in range(101)]
        self.child = dict(exit=0, counts={"skip":101}, challengeCases=[
            dict(id=r["id"], status="skip") for r in self.rows])

    def test_protocol(self):
        gate["current_protocol"](self.raw, self.v1)
        self.assertEqual((self.raw["state"], self.raw["exit"]), ("pass", 1))
        self.assertEqual(self.raw["historicalDisagreement"]["status"], "fail")

    def test_missing_or_changed_proof(self):
        for key, value in (("expected","changed"), ("status","fail"), ("id","RVC01")):
            self.setUp()
            self.v1["conformance"][1][key] = value
            with self.assertRaises(ValueError):
                gate["current_protocol"](self.raw, self.v1)
        self.setUp()
        self.raw["historicalDisagreement"]["coverage"] = "partial"
        with self.assertRaises(ValueError):
            gate["current_protocol"](self.raw, self.v1)

    def test_unrelated_failure(self):
        self.raw["state"] = "fail"
        gate["current_protocol"](self.raw, self.v1)
        self.assertEqual(self.raw["state"], "fail")

    def test_pair_incomplete(self):
        for records in (self.rows[:-1], self.rows[:-1]+self.rows[:1],
                        [dict(r, fidelity="native-original") for r in self.rows]):
            with self.assertRaises(ValueError):
                gate["current_pair"](self.child, records)

    def test_pair_outcomes(self):
        for status, expected in (("skip","skipped"), ("fail","fail"), ("pass","pass")):
            self.setUp()
            self.rows[0]["status"] = status
            gate["current_pair"](self.child, self.rows)
            self.assertEqual(self.child["state"], expected)
            self.assertEqual(self.child["originalCounts"], {"skip":101})


if __name__ == "__main__":
    unittest.main()
