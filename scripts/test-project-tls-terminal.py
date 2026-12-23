"""Offline physical-PTY checks for the explicit local pair disclosure."""
import argparse
import errno
import json
import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import time

def pty_run(command, env):
    import pty
    master,slave=pty.openpty()
    out=bytearray()
    try:
        with subprocess.Popen(command,stdin=slave,stdout=slave,stderr=slave,env=env) as child:
            os.close(slave);slave=-1
            end=time.monotonic()+40
            while True:
                if time.monotonic()>end:
                    child.kill()
                    raise RuntimeError("Local terminal test timed out")
                if not select.select([master],[],[],0.05)[0]:
                    if child.poll() is not None:
                        break
                    continue
                try:
                    block=os.read(master,8192)
                except OSError as exc:
                    if exc.errno!=errno.EIO:
                        raise
                    break
                if not block:
                    break
                out.extend(block)
            return child.wait(timeout=2),out.decode("utf-8").replace("\r\n","\n")
    finally:
        os.close(master)
        if slave!=-1: os.close(slave)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--cli-command",default='["node","node_modules/tsx/dist/cli.mjs","scripts/cli.ts"]')
    args=p.parse_args()
    if not sys.platform.startswith("linux"):
        p.error("This real PTY test requires Linux")
    command=json.loads(args.cli_command)
    assert isinstance(command,list) and command and all(isinstance(item,str) for item in command)
    guard_keys={"CI","GITHUB_ACTIONS","GITLAB_CI","TF_BUILD","BUILDKITE","TEAMCITY_VERSION","JENKINS_URL","CIRCLECI"}
    env={key:value for key,value in os.environ.items() if key not in guard_keys}
    with tempfile.TemporaryDirectory(prefix="qs-project-terminal-") as tmp:
        root=Path(tmp)/"src";pkg=root/"privatepkg"
        pkg.mkdir(parents=True)
        (pkg/"__init__.py").touch()
        (pkg/"provider.py").write_text("import requests as r\ndef ask(flag):\n    return r.get('https://example.invalid', verify=flag)\n")
        (pkg/"caller.py").write_text("from .provider import ask\nask(False)\n")
        cli=command+[str(root),"--source-tls","--source-tls-project","--python-syntax",sys.executable]
        report=subprocess.run(cli+["--format","json"],env=env,text=True,capture_output=True,timeout=40)
        assert report.returncode==0,"Project fixture did not scan completely"
        assert "privatepkg" not in report.stdout
        item=next(row for row in json.loads(report.stdout)["sourceTls"]["observations"] if row.get("invocation",{}).get("input"))
        invokes=item["invocation"]
        selector=f"{item['input']}:{item['line']}:{item['column']}@{invokes['input']}:{invokes['line']}:{invokes['column']}"
        lookup=cli+["--lookup-tls-pair",selector]
        status,out=pty_run(lookup,env)
        assert status==0 and 'Current provider: "privatepkg/provider.py":' in out and 'Current caller: "privatepkg/caller.py":' in out
        assert "example.invalid" not in out and "{\"schemaVersion\"" not in out
        redirected=subprocess.run(lookup,env=env,text=True,capture_output=True,timeout=40)
        assert redirected.returncode==2 and "privatepkg" not in redirected.stdout+redirected.stderr
        status,out=pty_run(lookup,{**env,"CI":"1"})
        assert status==2 and "privatepkg" not in out
        target=Path(tmp)/"not-written.json"
        status,out=pty_run(lookup+["--output",str(target)],env)
        assert status==2 and not target.exists() and "privatepkg" not in out
        (pkg/"unresolved.py").write_text("from .not_here import action\naction()\n")
        status,out=pty_run(lookup,env)
        assert status==2 and "privatepkg" not in out
    print("Project TLS real Linux PTY: one private pair, redirects/CI/exports/stale-partial refused")
if __name__=="__main__":
    main()
