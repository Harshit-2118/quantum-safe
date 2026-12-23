"""Portable adverse controls for scoped evidence identity and native transport."""
import json
from pathlib import Path
import runpy
import tempfile

HERE=Path(__file__).resolve().parent
ID=runpy.run_path(str(HERE/"coverage-identity.py"))
allow=ID["ALLOWLIST"]
files=("scripts/a.py","scripts/b.json","scripts/c.py",allow)

def fails(fn):
    try:
        fn()
    except (ValueError,FileNotFoundError):
        return
    raise AssertionError("invalid execution identity accepted")

with tempfile.TemporaryDirectory() as tmp:
    root=Path(tmp)
    dirs=[root/"one",root/"two"]
    for d in dirs:
        (d/"scripts/fixtures").mkdir(parents=True)
        for f in files[:-1]:(d/f).write_bytes(b"inert fixture\n")
        (d/allow).write_bytes(("\n".join(files)+"\n").encode("ascii"))
    one,two=[ID["scoped_tree"](d) for d in dirs]
    assert one==two
    for f in files[:-1]:
        p=dirs[1]/f
        p.write_bytes(b"Inert fixture\n")
        assert ID["scoped_tree"](dirs[1])["contentSha256"]!=one["contentSha256"]
        p.write_bytes(b"inert fixture\n")
        assert ID["scoped_tree"](dirs[1])==one
    req=ID["request"]
    r=req(one,{"python":{"engine":"CPython","argv":["fixture"]}})
    assert r==req(two,{"python":{"argv":["fixture"],"engine":"CPython"}})
    assert r!=req(two,{"python":{"argv":["else"],"engine":"CPython"}})
    assert r!=req(two,{"python":{"argv":["fixture"],"engine":"adapter"}})
    assert r!=req(two,{"node":{"argv":["fixture"],"engine":"CPython"}})
    (dirs[1]/"scripts/b.json").write_bytes(b"inert fixture\r\n")
    assert ID["scoped_tree"](dirs[1])!=one
    for path in ("../other.py","scripts/../a.py","scripts/holdout.py","scripts/nothing.py","C:/x"):
        fails(lambda:ID["safe"](dirs[0],path))
    link=dirs[0]/"scripts/x.py"
    try:
        link.symlink_to(dirs[1]/"scripts/a.py")
    except OSError:
        print("Skipped OS symlink control: creating symlinks unavailable")
    else:
        fails(lambda:ID["safe"](dirs[0],"scripts/x.py"))
    for names in ((*files,files[0]),tuple(reversed(files)),files[:-1]):
        (dirs[1]/allow).write_bytes(("\n".join(names)+"\n").encode("ascii"))
        fails(lambda:ID["scoped_tree"](dirs[1]))
print("Coverage execution identity controls passed")

# Runner receipt shape, wrong lanes, stale hashes, duplicate IDs and false green.
L=runpy.run_path(str(HERE/"run-development-evidence.py"))
fixture={"path":"scripts/x.json","sha256":"a"*64}
harness={"path":"scripts/x.py","sha256":"b"*64}
meta=dict(id="EMX04",fixture=fixture,harness=harness,language="mixed")
checks={"projection":"pass","inventory":"pass","restricted":"pass","web":"pass"}
ok=dict(id="EMX04",status="pass",missed=0,unexpectedDefinite=0,checks=checks,reason="")
collect=L["collect"]
assert collect([meta],[ok],0,skip_exit=2,scope="mixed")[0]["status"]=="pass"
for busted in ([],[ok,ok],[dict(ok,id="EMX06")],[dict(ok,reason="fake",scope="unrelated")],
               [dict(ok,checks={})],[dict(ok,checks={**checks,"web":"not-applicable"})],
               [dict(ok,missed=1)],[dict(ok,unexpectedDefinite=True)]):
    fails(lambda:collect([meta],busted,0,scope="mixed"))
for code in (1,2,9,None):
    fails(lambda:collect([meta],[ok],code,scope="mixed"))
pym=dict(meta,language="python")
py={k:v for k,v in ok.items() if k not in ("checks","reason")}
fails(lambda:collect([pym],[py],0,scope="python"))
py.update(fixtureSha256="z"*64,harnessSha256="b"*64)
fails(lambda:collect([pym],[py],0,scope="python"))
assert collect([pym],[dict(py,fixtureSha256="a"*64)],0,scope="python")[0]["status"]=="pass"
print("Coverage result transport controls passed")
