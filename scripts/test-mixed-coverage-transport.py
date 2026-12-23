"""Transport disproof controls for the EMX runner; fixture processes are never run."""
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
from unittest.mock import patch

path = Path(__file__).with_name("test-mixed-coverage.py")
spec = importlib.util.spec_from_file_location("emx", path)
emx = importlib.util.module_from_spec(spec)
spec.loader.exec_module(emx)

def refuse(fn):
    try:
        fn()
    except emx.Unusable:
        return
    raise AssertionError("an invalid transport was accepted")

count = 0
def reject(fn):
    global count
    refuse(fn)
    count += 1

for raw in (b"", b"{", b'{"a":"\xff"}', b'{"a": NaN}', b'{"a":0,"a":1}', b" " * (emx.LIMIT + 1)):
    reject(lambda: emx.decode(raw))
assert emx.decode(b'{"value":"\xc3\xa9"}') == {"value": "é"}

def rows(*values):
    return emx.rows_from({"results": list(values)}, ("EMX01",), {"id", "passed"})

for values in ((), ({"id": "EMX01", "passed": True},) * 2,
               ({"id": "EMX02", "passed": True},),
               ({"id": "EMX01", "passed": True, "unexpected": True},)):
    reject(lambda: rows(*values))
assert set(rows({"id": "EMX01", "passed": True})) == {"EMX01"}

with patch.object(emx.subprocess, "run", side_effect=subprocess.TimeoutExpired(["test"], 1)):
    reject(lambda: emx.command(["fixture-never-executed"]))
with patch.object(emx.subprocess, "run", side_effect=OSError):
    reject(lambda: emx.command(["fixture-never-executed"]))
with tempfile.TemporaryDirectory() as tmp:
    dest = Path(tmp) / "report.json"
    with patch.object(emx, "command", return_value=(2, b"", b"")):
        reject(lambda: emx.read_report(dest, "inventory", [], b"{}", b"", 0))
    with patch.object(emx, "command", return_value=(0, b"", b"")):
        reject(lambda: emx.read_report(dest, "inventory", [], b'{"summary":{"incomplete":false}}', b"", 2))
        reject(lambda: emx.read_report(dest, "inventory", [], b"", b"", 2))
        assert emx.read_report(dest, "inventory", [], b'{"summary":{"incomplete":true}}', b"", 2)

web = {"results": [{"id": ident, "passed": True, "sourceTls": {}} for ident in sorted(emx.WEB)]}
import json
with patch.object(emx, "command", return_value=(1, json.dumps(web).encode(), b"")):
    reject(lambda: emx.load_web([]))
with patch.object(emx, "command", return_value=(0, json.dumps(web).encode(), b"")):
    assert set(emx.load_web([])) == emx.WEB

# Verify one row cannot satisfy two truth sites and wrong consumer scope is a failure.
fixture = {"scope": {"nodeTls": [
    {"path": "a.ts", "line": 1, "trust": "enabled"},
    {"path": "a.ts", "line": 1, "trust": "enabled"},
]}}
tls = {"scope": "local-project", "boundaries": dict(readinessCredit="none", observedNegotiation="not-observed",
        certificateAttribution="not-observed", deploymentProof="not-observed"),
       "observations": [{"input": 1, "line": 1, "consumer": "node.https.request", "role": "client",
                         "settings": [{"name": "trust-chain", "value": "enabled"}]}]}
assert emx.tls_checks(tls, fixture, {"a.ts": 1}) == (1, 0)
try:
    emx.tls_checks({**tls, "scope": "web-upload"}, fixture, {"a.ts": 1})
except emx.Mismatch:
    count += 1
else:
    raise AssertionError("wrong TLS scope passed")

site={"id":"one","path":"a.py","line":3,"dataFlow":{"operation":"token-decoding"},
      "review":{"decisionApplied":False}}
fixture={"scope":{},"expect":[dict(path="a.py",line=3,operation="token-decoding",count=1,select={},fields={})]}
ordinary={"summary":{"totalFindings":2},"inventory":[{"locations":[site,{**site,"id":"extra","line":10}]}],
          "migrationActions":[]}
assert emx.inspect_inventory(ordinary,fixture,{"a.py":"a.py"})[1:]==(0,1)
count += 1
print(f"EMX transport: {count} negative controls and positive counterparts passed")
