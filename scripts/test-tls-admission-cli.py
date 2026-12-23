"""Offline integration controls against actual CLI/CPython, no fixture execution."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

DIRECT=b"import requests as r\nr.get('https://example.invalid',verify=True)\n"
TAG="PrivateAdmissionControl"
BASE=Path(__file__).resolve().parents[1]

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli-command",default='["node","node_modules/tsx/dist/cli.mjs","scripts/cli.ts"]')
    args=parser.parse_args()
    runner=json.loads(args.cli_command)
    def run(files, *, py=sys.executable, extra=(), status=2, dirs=(), text=False):
        with tempfile.TemporaryDirectory(prefix="qs-admission-") as tmp:
            folder=Path(tmp)
            for directory in dirs:
                (folder/directory).mkdir(parents=True)
            for name,src in files:
                dest=folder/name
                dest.parent.mkdir(parents=True,exist_ok=True)
                dest.write_bytes(src)
            cmd=runner+[tmp,"--source-tls","--source-tls-project","--format","text" if text else "json",
                        *([] if py is None else ["--python-syntax",py]),*extra]
            p=subprocess.run(cmd,cwd=BASE,timeout=40,capture_output=True,text=True)
            assert p.returncode==status and p.stdout.strip(),p.stderr
            assert TAG.lower() not in (p.stdout+p.stderr).lower()
            if text: return p.stdout
            return json.loads(p.stdout)
    good=[(TAG+".py",DIRECT)]
    report=run(good,status=0)
    source=report["sourceTls"]
    assert source["admission"]["python"]["analyzed"]==1
    assert source["observations"] and not report["summary"]["incomplete"]
    print("RC01 pass: confirmed direct and accounted admission")
    assert run([("noop.py",b"pass\n")],status=0)["sourceTls"]["observations"]==[]
    print("RC02 pass: valid candidate with zero supported observations")
    empty=run([])
    assert empty["sourceTls"]["admission"]["python"]["admitted"]==0
    assert empty["sourceTls"]["coverage"]["python"]["mode"]=="not-inspected"
    print("RC03 pass: empty project, historical empty inventory exit")
    off=run(good,py=None)
    assert off["sourceTls"]["admission"]["python"]["skipped"]==1
    assert "parser-not-enabled" in off["sourceTls"]["coverage"]["python"]["reasons"]
    print("RC04 pass: disabled Python syntax")
    bad=run(good+[("bad.py",b"\xff\n")])
    assert bad["sourceTls"]["admission"]["python"]["skipped"]==1 and bad["sourceTls"]["observations"]
    print("RC05 pass: invalid UTF-8 input and unrelated direct survives")
    fail=run(good+[("syntax.py",b"def :\n")])
    assert fail["sourceTls"]["admission"]["python"]["failed"]==1 and fail["sourceTls"]["observations"]
    print("RC06 pass: exact parse failure among admitted files")
    disabled=run(good,py="/no-such-interpreter-"+TAG)
    assert disabled["sourceTls"]["admission"]["python"]["notParsed"]==1
    assert "analysis-failed" in disabled["sourceTls"]["coverage"]["python"]["reasons"]
    print("RC07 pass: interpreter unavailable, closed privacy and accounting")
    restricted=run(good+[("binary.py",b"\x00")],extra=("--redact",))
    assert restricted["sourceTls"]["admission"]["python"]["skipped"]==1
    assert "projectGraph" not in restricted["sourceTls"] and "observations" not in restricted["sourceTls"]
    print("RC08 pass: binary input and count-only redacted contract")
    many=[(f"a{i:03}.py",DIRECT if i%16==0 else b"pass\n") for i in range(129)]
    first=run(many)["sourceTls"]
    counts=first["admission"]["python"]
    assert (counts["discovered"],counts["admitted"],counts["skipped"])==(129,128,1)
    assert first["observations"] and "graph-budget" in first["projectGraph"]["python"]["reasons"]
    print("RC09 pass: 129 candidates, valid admitted partial and direct rows")
    assert run(list(reversed(many)))["sourceTls"]==first
    print("RC10 pass: reverse creation order")
    omitted=run(good+[("a.py",b"from helper import send\nsend(False)\n"),
                       ("helper.py",b"import requests as r\ndef send(v):\n return r.get('https://example.invalid',verify=v)\n")],
                extra=("--exclude","helper.py"))
    assert omitted["sourceTls"]["admission"]["python"]["skipped"]==1
    assert not any(row.get("invocation",{}).get("input") for row in omitted["sourceTls"]["observations"])
    print("RC11 pass: explicitly skipped provider cannot create cross-file authority")
    assert "confirmed analyzed" in run(good,status=0,text=True)
    print("RC12 pass: human accounting")
    long_lines=run(good+[("ell.py",b"#"+b"e"*2001+b"\n")])
    assert long_lines["sourceTls"]["admission"]["python"]["skipped"]==1
    print("RC13 pass: scanner line omissions not parsed as complete TLS")
    deep="/".join("d"+str(i) for i in range(26))
    depth=run(good+[(deep+"/buried.py",DIRECT)])
    assert "input-budget" in depth["sourceTls"]["coverage"]["python"]["reasons"]
    assert depth["sourceTls"]["admission"]["python"]["discovered"]==1
    print("RC14 pass: depth cut excludes unenumerated files and marks partial")
    crowd=[("z/"+f"entry{i:04}.txt",b"") for i in range(4096)]
    cap=run(good+crowd)
    assert "input-budget" in cap["sourceTls"]["coverage"]["python"]["reasons"]
    assert cap["sourceTls"]["admission"]["python"]["discovered"]==1
    print("RC15 pass: streaming directory cap, no order-dependent directory prefix")
    if sys.platform.startswith("linux"):
        forged=run(good+[("pkg/__init__.py",b""),
             ("pkg\\provider.py",b"import requests as r\ndef fetch(check):\n return r.get(url,verify=check)\n"),
             ("pkg/app.py",b"from .provider import fetch\nfetch(False)\n")])
        assert forged["sourceTls"]["admission"]["python"]["skipped"]==1
        assert not any(row.get("invocation",{}).get("input") for row in forged["sourceTls"]["observations"])
        print("RC16 pass: real POSIX backslash file cannot impersonate a virtual provider")

if __name__=="__main__":
    main()
