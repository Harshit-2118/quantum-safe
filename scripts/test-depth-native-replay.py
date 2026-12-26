"""Regression controls for the supplemental development replay."""
from pathlib import Path
import hashlib
import runpy
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
api = runpy.run_path(str(HERE / "depth-native-replay.py"))
go = runpy.run_path(str(HERE / "go-depth-scan.py"))


def source(code):
    return dict(path="example.py", source=code)


class Controls(unittest.TestCase):
    def test_profile(self):
        code = 'import hashlib as lib\nlib.new(settings["digest"], data)'
        valid = '{"digest":"sha512"}'
        def check(data, text=code):
            return api["profile"]([source(text), dict(path="config.json", source=data)])
        self.assertEqual(check(valid)["facts"][0]["family"], "SHA-512")
        self.assertEqual(check('{"digest":"sha256","digest":"sha512"}')["status"], "rejected")
        for data in ('{}', '{"digest":true}', '{"digest":"unsupported"}'):
            self.assertFalse(check(data)["facts"])
        for text in (code.replace("import hashlib", "import fake"),
                     code.replace("lib.new", "lib = fake\nlib.new"),
                     code.replace('"digest"', "dynamic"),
                     code.replace("settings", "different")):
            self.assertFalse(check(valid, text)["facts"])

    def test_lexical(self):
        rows = api["contexts"]([source('def f():\n    "😀"; do_it()\n')])
        self.assertEqual(rows, [["example.py", 2, 11, "declared-body"]])
        self.assertFalse(api["contexts"]([source('# def f(): do_it()\n')]))
        self.assertFalse(api["contexts"]([source('def f(x=do_it()): pass')]))

    def test_no_tool(self):
        with patch("shutil.which", return_value=None):
            self.assertIsNone(api["build_go"](None))

    def test_go_configuration_owner(self):
        raw = b"x"
        digest = hashlib.sha256(raw).hexdigest()
        fact = dict(start=dict(line=1,column=1,byteOffset=0), end=dict(line=1,column=2,byteOffset=1),
                    family="HMAC",api="crypto/hmac.New",role="factory",certainty="definite",
                    evidence="source-only",context="application-or-unknown",configuration={"digest":"SHA-256"})
        report = dict(version=1,status="parsed",files=[dict(ordinal=1,sha256=digest,status="parsed",
                      reasonCodes=[],observations=[fact])])
        files = [(digest,raw,"x")]
        go["validate"](report, files)
        for cfg in ({"digest":"unsupported"}, {"ServerName":"unknown"}):
            fact["configuration"] = cfg
            with self.assertRaises(ValueError):
                go["validate"](report, files)


if __name__ == "__main__":
    unittest.main()
