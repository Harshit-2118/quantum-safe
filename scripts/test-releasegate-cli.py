"""Exercise real scanner CLI partial reports with inert, offline fixtures."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
DIRECT = b"import requests as r\nr.get('https://example.invalid',verify=True)\n"
PROVIDER = b"import requests as r\ndef get(check):\n return r.get(url,verify=check)\n"
CANARY = "RG_INPUT_CANARY7"

def omitted_without_authority(section):
    return ("input-omitted" in section["coverage"]["python"]["reasons"] and
            "input-budget" not in section["coverage"]["python"]["reasons"] and
            "local-unsupported" in section["projectGraph"]["python"]["reasons"] and
            bool(section["observations"]) and
            not any(row.get("invocation",{}).get("input") for row in section["observations"]))

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli-command",default='["node","node_modules/tsx/dist/cli.mjs","scripts/cli.ts"]')
    args = parser.parse_args()
    runner=json.loads(args.cli_command)
    assert isinstance(runner,list) and runner and all(isinstance(v,str) for v in runner)
    def run(root, *extra, expect=2, valid=True):
        cmd=runner+[str(root),"--source-tls","--source-tls-project","--python-syntax",sys.executable,"--format","json",*extra]
        result=subprocess.run(cmd,cwd=ROOT,capture_output=True,text=True,timeout=45)
        assert result.returncode==expect,(result.returncode,result.stderr)
        assert CANARY.lower() not in (result.stdout+result.stderr).lower()
        if not valid:
            assert not result.stdout.strip(), "a rejected invocation cannot masquerade as a partial report"
            return
        report=json.loads(result.stdout)
        assert report["summary"]["incomplete"] is (expect==2)
        return report

    with tempfile.TemporaryDirectory(prefix="qs-releasegate-cli-") as location:
        base=Path(location)
        project=base/"bytes";project.mkdir()
        # Sparse zero-filled configuration inputs are never parsed as code.
        # Together the files retain only 64 bytes and force the later
        # eligible source to run into the aggregate inventory byte budget.
        for i in range(12):
            with (project/f"a{i:02}.json").open("wb") as f:
                f.truncate(2*1024*1024-(64 if i==11 else 0))
        (project/("zz_"+CANARY+".py")).write_bytes(DIRECT+b"\n#"+b"x"*96)
        full=run(project)
        tls=full["sourceTls"]
        assert "input-budget" in tls["coverage"]["python"]["reasons"]
        assert tls["admission"]["python"]["discovered"]==1
        assert tls["admission"]["python"]["skipped"]==1
        assert not tls["observations"]
        restricted=run(project,"--redact")
        assert restricted["sourceTls"]["admission"]==tls["admission"]
        assert "projectGraph" not in restricted["sourceTls"]
        print("RGC01 pass: aggregate byte exhaustion distinguishes enumeration from admission")

        project=base/"pruned";project.mkdir()
        (project/"excluded").mkdir()
        (project/"excluded"/(CANARY+".py")).write_bytes(PROVIDER)
        (project/"direct.py").write_bytes(DIRECT)
        (project/"lib.py").write_bytes(PROVIDER)
        (project/"caller.py").write_bytes(b"from lib import get\nget(False)\n")
        whole=run(project,expect=0)["sourceTls"]
        assert any(row.get("invocation",{}).get("input") for row in whole["observations"])
        partial=run(project,"--exclude","excluded")["sourceTls"]
        # This portable opaque-directory fixture checks the same fail-closed
        # policy without requiring symlink creation or elevated privileges.
        assert omitted_without_authority(partial)
        print("RGC02 pass: named excluded directory is omitted, not a depleted budget")

        if os.name=="posix":
            # A competing package-shaped path is never traversed or attributed.
            inbound=base/"offroot";inbound.mkdir()
            (inbound/(CANARY+".py")).write_bytes(PROVIDER)
            (project/"alias").symlink_to(inbound,target_is_directory=True)
            linked=run(project)["sourceTls"]
            assert omitted_without_authority(linked)
            print("RGC03 pass: symlink has no authority and never enters the virtual graph")
        else:
            print("RGC03 skipped: OS symlink operation unverified; RGC02 checks portable omission authority without privileges")

        project=base/"contract";project.mkdir()
        (project/"valid.py").write_bytes(DIRECT)
        (project/(CANARY+".py")).write_bytes(b"def bad(\n")
        valid_partial=run(project)["sourceTls"]
        assert valid_partial["admission"]["python"]["failed"]==1 and valid_partial["observations"]
        run(project,"--exclude","../"+CANARY,valid=False)
        print("RGC04 pass: source syntax partial has valid JSON; invalid CLI has none")

if __name__=="__main__":
    main()
