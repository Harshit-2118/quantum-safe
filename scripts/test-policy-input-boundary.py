"""Execute scanner-owned CLI on inert originals, then mutate one validated report field.
Pass an explicit reviewed executable argv prefix; never instantiate a target runtime.
"""
import argparse
import copy
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

MARK="PrivatePolicyChallenge_eb781c"
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--root",type=Path,default=Path(__file__).resolve().parents[1])
    p.add_argument("--runner",default='["node","node_modules/tsx/dist/cli.mjs"]')
    p.add_argument("--fidelity",choices=("installed-native","alternate-draft7"),required=True)
    p.add_argument("--policy-diff",action="store_true")
    p.add_argument("--output",type=Path)
    a=p.parse_args()
    root=a.root.resolve()
    if a.output and a.output.resolve().is_relative_to(root):p.error("put result outside scanner tree")
    argv=json.loads(a.runner)
    if not isinstance(argv,list) or not argv or not all(isinstance(t,str) and t for t in argv):p.error("expected explicit argv prefix")
    def run(script,*rest):
        return subprocess.run([*argv,"scripts/"+script,*map(str,rest)],cwd=root,
                              capture_output=True,timeout=60,encoding="utf-8")
    def assert_exit(proc,code,label):
        if proc.returncode!=code:
            raise SystemExit(f"{label}: expected {code}; actual {proc.returncode}; not a confirmed result")
    with TemporaryDirectory(prefix="policy-input-") as td:
        stage=Path(td);src=stage/"project";src.mkdir()
        (src/(MARK+".py")).write_text("import jwt\nimport requests\n"
            "jwt.decode(encoded, key, options={'verify_exp': True})\n"
            "jwt.decode(other, key, options={'verify_exp': False})\n"
            "requests.get('https://example.invalid/', verify=True)\n",encoding="utf-8")
        common=("--format","json","--python-syntax",sys.executable)
        plain=run("cli.ts",src,*common)
        protected=run("cli.ts",src,*common,"--redact","--source-tls")
        assert_exit(plain,0,"ordinary scanner")
        assert_exit(protected,0,"restricted scanner")
        one=json.loads(plain.stdout)
        two=json.loads(protected.stdout)
        assert len([r for bucket in one["inventory"] for r in bucket["locations"]])>=2
        assert two.get("sourceTls",{}).get("version")=="tls-source-1"
        a1=stage/"ordinary.json";a2=stage/"restricted.json"
        b1=stage/(MARK+"-ordinary.json");b2=stage/(MARK+"-restricted.json")
        for path,report in ((a1,one),(a2,two)):
            path.write_text(json.dumps(report),encoding="utf-8")
        bad_one=copy.deepcopy(one)
        flat=[r for bucket in bad_one["inventory"] for r in bucket["locations"]]
        assert flat[0]["id"]!=flat[1]["id"]
        flat[1]["id"]=flat[0]["id"]
        bad_two=copy.deepcopy(two)
        bad_two["sourceTls"]["observations"]=[{"secret":MARK}]
        for path,report in ((b1,bad_one),(b2,bad_two)):
            path.write_text(json.dumps(report),encoding="utf-8")
        flag=["--policy-diff"] if a.policy_diff else []
        outcomes=[]
        for id,ok,bad in (("PD-A22",a1,b1),("PD-H07",a2,b2)):
            exposed=stage/(MARK+"-out.json")
            original=run("compare-reports.ts",ok,ok,*flag)
            assert_exit(original,0,"valid report self-compare")
            result=run("compare-reports.ts",ok,bad,*flag,"--output",exposed)
            assert_exit(result,2,"invalid report comparator refusal")
            assert "validation" in result.stderr and not result.stdout.strip() and not exposed.exists()
            assert MARK not in (original.stdout+original.stderr+result.stdout+result.stderr)
            outcomes.append(dict(id=id,validExit=original.returncode,invalidExit=result.returncode,leaked=False,
                                 wroteOutput=False,status="pass"))
        evidence={"fidelity":a.fidelity,"policyDiff":a.policy_diff,"cases":outcomes}
        if a.output:a.output.write_text(json.dumps(evidence,indent=2,sort_keys=True)+"\n",encoding="utf-8")
        print(json.dumps(evidence,sort_keys=True))
if __name__=="__main__":main()
