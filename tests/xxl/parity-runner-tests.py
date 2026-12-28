"""24 targeted development parity assertions through public CLI entrypoints.
Synthetic target files are inert parser inputs, never executed.
"""
import argparse
import json
import pathlib
import sys
import tempfile
from collections import Counter

ROOT=pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"scripts"))
from parity_runner import (canonical,sha,run_one,run_bounded,safe_env,local_tools,unique_json,point_cp)

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--installed",action="store_true")
    ap.add_argument("--runtime-root",type=pathlib.Path,default=ROOT)
    ap.add_argument("--output",type=pathlib.Path,required=True)
    ap.add_argument("--only",action="append",default=[])
    ap.add_argument("--timeout",type=float,default=60)
    args=ap.parse_args()
    runtime=args.runtime_root.resolve()
    tests={}
    with tempfile.TemporaryDirectory(prefix="qs-parity-controls-") as td:
        tmp=pathlib.Path(td)
        node,python,identity=local_tools(ROOT,runtime,tmp)
        if args.installed:
            from parity_runner import tsx_identity
            if runtime!=ROOT:raise ValueError("installed-runtime-root")
            identity.update(tsx_identity(ROOT))
        source_rows={}
        def add(fid,rel,code):
            full="expansion/control/"+rel
            dst=tmp/full;dst.parent.mkdir(parents=True,exist_ok=True)
            data=code.encode("utf-8")
            with dst.open("xb") as f:f.write(data)
            row={"id":fid,"path":full,"repo":"synthetic/control","sha256":sha(data),"bytes":len(data)}
            source_rows[fid]=row
            return fid
        digest=lambda ids:sha(canonical([source_rows[i] for i in ids]))
        def invoke(command,mode,ids,**kwargs):
            return run_one(tmp,[source_rows[i] for i in ids],command,mode,source_root=ROOT,runtime_root=runtime,
                node=node,python=python,identity=identity,manifest_sha=digest(ids),timeout=args.timeout,**kwargs)
        def select(receipt,fid):
            return next(f for f in receipt["files"] if f["fileId"]==fid)
        def valid(r):return r["failure"] is None and r["exit"] in (0,2) and r["sourceDigestBefore"]==r["sourceDigestAfter"]
        def bound(f,callee=None):
            return [p for p in f["predictions"] if p["evidenceTier"]=="bound-static" and (callee is None or p.get("callee")==callee)]
        def case(id,expected,condition,observed):
            if not args.only or id in args.only:
                tests[id]={"id":id,"state":"pass" if condition else "fail","expected":expected,"observed":observed}
        def stats(r):return {"exit":r["exit"],"failure":r["failure"],"summary":r["summary"],"files":[{"id":f["fileId"],"status":f["status"],"parser":f["parserStatus"],"predictions":len(f["predictions"]),"bound":len(bound(f)),"reasons":f["reasons"]} for f in r["files"]]}
        py=add("P01","main.py","import hashlib\nhashlib.sha256(b'example')\n")
        js=add("J01","main.js",'import { createHash } from "node:crypto";\ncreateHash("sha256");\n')
        ts=add("T01","alias.ts",'import { createHash as digest } from "node:crypto";\ndigest("sha256");\n')
        opaque=add("J02","opaque.js",'function test(x) { return x.createHash("sha256"); }\n')
        uni=add("J03","unicode-α😀.js",'import { createHash } from "node:crypto";\n// 😀\ncreateHash("sha256");\n')
        dep=add("J04","node_modules/example/index.js",'import { createHash } from "node:crypto";\ncreateHash("sha256");\n')
        text=add("X01","notes.txt","not a source file\n")
        mixed=[py,js,ts,opaque,uni,dep,text]
        auto=invoke("default-scan","project",mixed)
        explicit=invoke("default-python-syntax","project",mixed)
        apy=select(auto,py);epy=select(explicit,py)
        case("03-01","explicit Python syntax bound hashlib call",valid(explicit) and bool(bound(epy,"hashlib.sha256")),{"file":epy["status"],"bound":len(bound(epy,"hashlib.sha256"))})
        case("03-02","automatic Python remains regex-only",valid(auto) and apy["parserStatus"]=="unsupported-language" and apy["status"]=="partial" and not bound(apy),{"parser":apy["parserStatus"],"predictions":len(apy["predictions"]),"bound":len(bound(apy))})
        case("03-03","Node literal bound to native crypto",valid(auto) and bool(bound(select(auto,js),"node:crypto.createHash")),{"bound":len(bound(select(auto,js),"node:crypto.createHash"))})
        case("03-04","TypeScript import alias bound to native crypto",valid(auto) and bool(bound(select(auto,ts),"node:crypto.createHash")),{"bound":len(bound(select(auto,ts),"node:crypto.createHash"))})
        case("03-05","mixed root counts admitted Python and JS/TS without conflating syntax",valid(auto) and valid(explicit) and auto["summary"]["reportedFiles"]==explicit["summary"]["reportedFiles"]==5 and apy["seenBytes"]==epy["seenBytes"]==source_rows[py]["bytes"] and select(auto,ts)["seenBytes"]==source_rows[ts]["bytes"],{"automatic":auto["summary"],"explicit":explicit["summary"]})
        case("03-06","opaque receiver cannot establish native binding",valid(auto) and not bound(select(auto,opaque)),{"nativeRows":len(select(auto,opaque)["predictions"]),"bound":len(bound(select(auto,opaque)))})
        case("03-07","Unicode filename admitted and native point mapped to original codepoints",valid(auto) and select(auto,uni)["seenBytes"]==source_rows[uni]["bytes"] and any(type(p["point"]) is int for p in bound(select(auto,uni))),{"seen":select(auto,uni)["seenBytes"],"boundPoints":len([p for p in bound(select(auto,uni)) if type(p["point"]) is int])})
        case("03-08","dependency directory omitted by product admission",valid(auto) and "excluded-by-native-policy" in select(auto,dep)["reasons"] and select(auto,dep)["seenBytes"]==0 and not select(auto,dep)["predictions"],{"file":select(auto,dep)["status"],"reasons":select(auto,dep)["reasons"]})
        omit=add("P02","omit.py","import hashlib\nhashlib.sha256(b'ignored')\n")
        excl=invoke("default-python-syntax","project",[py,omit],extra=("--exclude","omit.py"))
        case("03-09","explicit exclude suppresses exactly the selected file",valid(excl) and select(excl,omit)["seenBytes"]==0 and "excluded-by-native-policy" in select(excl,omit)["reasons"] and select(excl,py)["seenBytes"]==source_rows[py]["bytes"],stats(excl))
        small=[add("C%02d"%i,"capacity/f%02d.js"%i,'import { createHash } from "node:crypto";\ncreateHash("sha256");\n') for i in range(65)]
        cap=invoke("default-scan","project",small)
        # Native CLI itself reports aggregate incomplete and at least one
        # project-limit syntax state. Opaque path identities are not rederived.
        limit_count=cap["summary"].get("withheldSyntaxStatusCounts",{}).get("project-limit",sum(f["parserStatus"]=="project-limit" for f in cap["files"]))
        case("03-10","65 JS files exceed native graph cap; incomplete not complete",valid(cap) and cap["exit"]==2 and cap["summary"]["reportedFiles"]==65 and cap["summary"]["incomplete"] is True and limit_count>=1,{"exit":cap["exit"],"files":cap["summary"]["reportedFiles"],"limit":limit_count,"privacy":cap["summary"]["privacyWithheld"]})
        one=invoke("default-scan","isolated",[js]);two=invoke("default-scan","isolated",[js])
        case("03-11","repeated invocation yields same redacted files/summary independent of volatile raw digest",valid(one) and valid(two) and one["files"]==two["files"] and one["summary"]==two["summary"] and one["runId"]==two["runId"],{"equalFiles":one["files"]==two["files"],"equalSummary":one["summary"]==two["summary"],"equalRunId":one["runId"]==two["runId"]})
        broken=add("J05","broken.js",'import { createHash } from "node:crypto";\ncreateHash("sha256";\n')
        malformed=invoke("default-scan","isolated",[broken])
        case("03-12","malformed syntax not complete or bound",valid(malformed) and malformed["exit"]==2 and select(malformed,broken)["status"]=="partial" and not bound(select(malformed,broken)),stats(malformed))
        # Direct product admission probes: source command receives explicit files
        # and an inert out-of-root sentinel that must not be consulted.
        stage=tmp/"direct";stage.mkdir()
        (stage/"chosen.js").write_text('import { createHash } from "node:crypto";\ncreateHash("sha256");\n')
        (stage/"ignored.js").write_text('import { createHmac } from "node:crypto";\ncreateHmac("sha256","sentinel");\n')
        (tmp/"outside.js").write_text('// inert outside sentinel\n')
        loader=[] if runtime==ROOT else ["--disable-warning=MODULE_TYPELESS_PACKAGE_JSON","--import","./scripts/test-phase1-writer-loader.mjs"]
        env=safe_env(ROOT,runtime,node,python,tmp)
        def direct(*options):
            return run_bounded([str(node),*loader,"scripts/recovery-inventory.mjs","--root",str(stage),*options],
                cwd=ROOT,env=env,timeout=args.timeout)
        escape=direct("--file","../outside.js")
        case("04-01","source command rejects out-of-root traversal before a report",escape["exit"]==2 and not escape["stdout"],{"exit":escape["exit"],"stdoutBytes":len(escape["stdout"])})
        only=direct("--file","chosen.js")
        try: only_files=unique_json(only["stdout"])["files"]
        except Exception: only_files=[]
        case("04-02","explicit list does not auto-discover sibling",only["exit"]==0 and len(only_files)==1 and only_files[0]["path"]=="chosen.js",{"exit":only["exit"],"reportedFiles":len(only_files)})
        isopy=invoke("source-inventory","isolated",[py])
        pyp=select(isopy,py)["predictions"]
        case("04-03","isolated source inventory returns exact hashlib call as source-only",valid(isopy) and any(p["provider"]=="hashlib" and p["operation"]=="digest" and p["evidenceTier"]=="source-only" for p in pyp),{"status":select(isopy,py)["status"],"facts":len(pyp)})
        reexport=add("J06","relay.js",'export { createHash as relay } from "node:crypto";\n')
        consumer=add("J07","use.js",'import { relay } from "./relay.js";\nrelay("sha256");\n')
        sr_proj=invoke("source-inventory","project",[reexport,consumer])
        sr_iso=invoke("source-inventory","isolated",[consumer])
        project_facts=select(sr_proj,consumer)["predictions"];iso_facts=select(sr_iso,consumer)["predictions"]
        case("04-04","admitted named re-export produces source-only project fact; isolated no guessed sibling",valid(sr_proj) and valid(sr_iso) and any(p["provider"]=="node:crypto" and p["family"]=="SHA-256" for p in project_facts) and not iso_facts and select(sr_proj,consumer)["status"]=="partial",{"project":len(project_facts),"isolated":len(iso_facts),"projectStatus":select(sr_proj,consumer)["status"]})
        ijs=invoke("source-inventory","isolated",[js]);jfacts=select(ijs,js)["predictions"]
        case("04-05","native source-only authority never promoted to verified binding",valid(ijs) and bool(jfacts) and all(p["evidenceTier"]=="source-only" and p["uncertainty"]=="provider-runtime-unverified" for p in jfacts),{"facts":len(jfacts),"tiers":sorted(set(p["evidenceTier"] for p in jfacts))})
        case("04-06","hash construction recorded as configuration, not actual digest invocation",valid(ijs) and any(p["role"]=="digest-configuration" and p["origin"]=="configuration" for p in jfacts) and not any(p["role"]=="digest" for p in jfacts),{"roles":sorted(set(p["role"] for p in jfacts)),"origins":sorted(set(p["origin"] for p in jfacts))})
        missing=invoke("source-inventory","isolated",[py],python_enabled=False)
        case("04-07","absent interpreter yields explicit unavailable and not successful zero",valid(missing) and missing["exit"]==2 and select(missing,py)["status"]=="unavailable" and "python-syntax-unavailable" in select(missing,py)["reasons"] and not select(missing,py)["predictions"],stats(missing))
        bad_source=invoke("source-inventory","isolated",[broken])
        case("04-08","malformed source partial parser result with no operation",valid(bad_source) and bad_source["exit"]==2 and select(bad_source,broken)["status"]=="partial" and "syntax-error" in select(bad_source,broken)["reasons"] and not select(bad_source,broken)["predictions"],stats(bad_source))
        unsupported=invoke("source-inventory","isolated",[text])
        case("04-09","unsupported extension explicitly reported as unavailable",valid(unsupported) and unsupported["exit"]==2 and "language-unsupported" in select(unsupported,text)["reasons"] and select(unsupported,text)["status"]=="unavailable",stats(unsupported))
        redact=direct("--file","chosen.js","--redact")
        try: restricted=unique_json(redact["stdout"])
        except Exception: restricted={}
        case("04-10","restricted source report retains aggregate taxonomy only",redact["exit"]==0 and restricted.get("scope")=="restricted-source-only" and "groups" in restricted and b"chosen.js" not in redact["stdout"] and b"sha256" not in redact["stdout"] and b"anchorStart" not in redact["stdout"],{"exit":redact["exit"],"scope":restricted.get("scope"),"groups":len(restricted.get("groups",[]))})
        coords='// 😀\r\nimport { createHash } from "node:crypto";\r\ncreateHash("sha256");\r\n'
        coordinate=add("J08","coords.js",coords)
        tc=invoke("source-inventory","isolated",[coordinate]);cf=select(tc,coordinate)["predictions"]
        expected=coords.index("createHash(",coords.index("from "))
        case("04-11","astral CRLF source coordinate exact and end-exclusive",valid(tc) and any(p["start"]==expected and p["anchorStart"]==expected and coords[p["anchorStart"]:p["anchorEnd"]]=="createHash" and coords[p["end"]-1]==")" for p in cf),{"facts":len(cf),"expectedStart":expected,"exact":sum(p["start"]==expected and p["anchorStart"]==expected for p in cf)})
        second=invoke("source-inventory","isolated",[coordinate])
        case("04-12","source facts sorted and repeat output exactly identical",valid(tc) and valid(second) and tc["stdoutSha256"]==second["stdoutSha256"] and cf==sorted(cf,key=lambda p:(p["start"],p["end"],p["id"])) and cf==select(second,coordinate)["predictions"],{"equalOutput":tc["stdoutSha256"]==second["stdoutSha256"],"facts":len(cf),"sorted":cf==sorted(cf,key=lambda p:(p["start"],p["end"],p["id"]))})
    if args.only and set(args.only)!=set(tests):raise ValueError("unknown test")
    with args.output.open("x",encoding="utf-8") as out:
        for t in sorted(tests):out.write(json.dumps(tests[t],ensure_ascii=False,sort_keys=True,separators=(",",":"))+"\n")
    print(json.dumps({"tests":len(tests),"states":dict(Counter(x["state"] for x in tests.values())),"failures":[k for k,v in tests.items() if v["state"]!="pass"]}))
    return int(any(x["state"]!="pass" for x in tests.values()))
if __name__=="__main__":raise SystemExit(main())
