"""Development-only configuration regression. Fixture strings are parsed, never executed."""
from pathlib import Path
import runpy

extract = runpy.run_path(str(Path(__file__).resolve().parents[1] / "src/lib/recovery-python.py"))["extract"]
sample = """import hashlib as h
class Derive:
    cost = 2**14
    block = 8
    jobs = 2
    limit = 0
    def derive(self, password, salt, n=None, r=None):
        n = n or self.cost
        r = r or self.block
        return h.scrypt(password, salt=salt, n=n, r=r, p=self.jobs, maxmem=self.limit)
"""


def settings(source):
    result = extract(source)
    rows = [r for r in result["facts"] if r["operation"] == "configuration" and r["family"] == "scrypt"]
    for row in rows:
        assert row["provider"] == "hashlib" and row["evidenceTier"] == "source-only"
        assert row["uncertainty"] == "effective-setting-unresolved"
        assert source[row["start"]:row["end"]].startswith(source[row["anchorStart"]:row["anchorEnd"]] + " = ")
    names = [source[r["anchorStart"]:r["anchorEnd"]] for r in rows]
    assert len(names) == len(set(names))
    return set(names)


all_four = {"cost", "block", "jobs", "limit"}
assert settings(sample) == all_four
assert settings("# 🐍\r\n" + sample.replace("\n", "\r\n")) == all_four
assert settings(sample.replace("p=self.jobs", "p=2")) == all_four - {"jobs"}
assert settings(sample.replace("n=n,", "n=n or self.cost,")) == all_four
assert settings(sample.replace("2**14", "2**99999999")) == all_four - {"cost"}
assert settings(sample.replace("jobs = 2", "jobs = True")) == all_four - {"jobs"}
assert settings(sample.replace("jobs = 2", "jobs = 2\n    jobs = 5")) == all_four - {"jobs"}
assert settings(sample + "class Other(Derive):\n    block = 7\n") == all_four - {"block"}
negatives = [
    ("import hashlib", "import other"),
    ("h.scrypt", "other.scrypt"),
    ("def derive", "@wrapper\n    def derive"),
    ("def derive(self,", "def derive(self, h,"),
    ("n = n or self.cost", "n = self.cost\n        n = 3"),
    ("n = n or self.cost", "if n: n = self.cost"),
    ("n = n or self.cost", "alias = self"),
    ("n = n or self.cost", "setattr(self, name, value)"),
    ("n = n or self.cost", "use(n := self.cost)"),
    ("password, salt=salt", "*args, salt=salt"),
    ("salt=salt", "**opts"),
    ("salt=salt", "unknown=salt"),
    ("p=self.jobs", "p=self.jobs, p=4"),
    ("h.scrypt", "h.pbkdf2_hmac"),
    ("return h.scrypt", "h.scrypt = mock\n        return h.scrypt"),
    ("class Derive:", "class Derive(External):"),
]
for before, after in negatives:
    actual = settings(sample.replace(before, after))
    assert not actual, (before, after, actual)
print("scrypt configuration regression passed", 8 + len(negatives))
