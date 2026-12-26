"""Label-free replay: use the unchanged historical extraction runner and frozen adapters.
No labels or target execution. Current candidate must preserve old measurement scripts.
"""
import argparse,hashlib,pathlib,subprocess,sys
P=pathlib.Path
OLD=("extraction-replay.py","extraction-evaluate.py","extraction-verify.py","extraction-cli-proof.py","extraction-dossier.py")
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("handoff","base","tree","out"):p.add_argument("--"+n,type=P,required=True)
    p.add_argument("--phase",choices=["base","final"],required=True)
    p.add_argument("--python",default=sys.executable)
    a=p.parse_args();b=a.base.resolve();t=a.tree.resolve()
    assert all(sha(b/"scripts"/n)==sha(t/"scripts"/n) for n in OLD),"historical measurement script changed"
    command=[sys.executable,"-I","-B",str(b/"scripts/extraction-replay.py"),"--handoff",str(a.handoff.resolve()),"--base",str(b),"--tree",str(t),"--phase",a.phase,"--out",str(a.out.resolve()),"--python",a.python]
    return subprocess.run(command,check=False).returncode
if __name__=="__main__":sys.exit(main())
