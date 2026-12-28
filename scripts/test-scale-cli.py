"""Local inert Phase 4 integration assertions, never runs target programs."""
import argparse,hashlib,json,os,sys,subprocess,tempfile
from pathlib import Path
from collections import Counter

ROOT=Path(__file__).resolve().parents[1]
PRIVATE="SYNTHETIC-PRIVATE-MARKER-34761"
LOADER=["node","--disable-warning=MODULE_TYPELESS_PACKAGE_JSON","--import","./scripts/test-phase1-writer-loader.mjs"]

def sha(b):return hashlib.sha256(b).hexdigest()
def canonical(x):return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=False)
def normalized(x):
    x=json.loads(json.dumps(x));x.pop("generatedAt",None);return x
def locs(x):return [l for a in x["inventory"] for l in a["locations"]]
def require(x):
    if not x:raise AssertionError("invariant")
def main():
    p=argparse.ArgumentParser()
    p.add_argument("--installed",action="store_true");p.add_argument("--baseline",required=True,type=Path);p.add_argument("--output",required=True,type=Path);p.add_argument("--timeout",type=int,default=120)
    p.add_argument("--case",action="append");a=p.parse_args()
    global LOADER
    if a.installed: LOADER=["node","--import","./node_modules/tsx/dist/loader.mjs"]
    base=a.baseline.resolve();tests=[];receipts=[]
    with tempfile.TemporaryDirectory(prefix="scale-cli-controls-") as tmp:
        work=Path(tmp);hom=work/"home";hom.mkdir()
        transient=work/"temp";transient.mkdir()
        def env(root):
            return {**{k:os.environ[k] for k in ("SYSTEMROOT","WINDIR") if k in os.environ},"PATH":os.environ.get("PATH",os.defpath),"HOME":str(hom),"TMPDIR":str(transient),
                    "TSX_DISABLE_CACHE":"1","TEMP":str(transient),"TMP":str(transient),"LANG":"C.UTF-8","TZ":"UTC","PYTHONDONTWRITEBYTECODE":"1",
                    "QS_PHASE1_RUNTIME":str(root),"QS_PHASE1_SOURCE_ROOT":str(root),"GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":os.devnull}
        def run(root,cmd,id):
            q=subprocess.run(cmd,cwd=root,env=env(root),capture_output=True,timeout=a.timeout)
            require(len(q.stdout)<=24*1024**2 and len(q.stderr)<=2*1024**2)
            receipts.append({"id":"invoke-"+id,"lane":"candidate" if root==ROOT else "baseline","exit":q.returncode,"stdoutSha256":sha(q.stdout),"stderrSha256":sha(q.stderr),"stdoutBytes":len(q.stdout),"stderrBytes":len(q.stderr)})
            return q
        def cli(root,fixture,extras,id,text=False):
            args=LOADER+["scripts/cli.ts",str(fixture),"--format","text" if text else "json"]+extras
            return run(root,args,id)
        def parsed(q):return json.loads(q.stdout)
        def fixture(name,files):
            d=work/name;d.mkdir()
            for rel,data in files.items():
                f=d/rel;f.parent.mkdir(parents=True,exist_ok=True);f.write_bytes(data.encode() if isinstance(data,str) else data)
            return d
        def check(id,expected,fn,mode="adapter"):
            if a.case and id not in a.case:return
            try:observed=fn(); require(observed is not None); tests.append({"id":id,"state":"pass","expected":expected,"observed":observed,"mode":"installed" if a.installed and mode=="adapter" else mode})
            except (AssertionError,ValueError,KeyError,TypeError,OSError,subprocess.SubprocessError) as e:tests.append({"id":id,"state":"fail","expected":expected,"observed":type(e).__name__,"mode":"installed" if a.installed and mode=="adapter" else mode})
        py=["--python-syntax",sys.executable]
        scale=["--scale-project"]
        agg=scale+["--scale-summary"]
        small=fixture("small",{"a.py":"import hashlib\nh = hashlib.sha256(b'x')\n","a.js":"import crypto from 'node:crypto'; const h=crypto.createHash('sha256');\n","b.ts":"import { createHash as h } from 'node:crypto'; h('sha256');\n","plain.txt":"safe text\n"})
        malformed=fixture("malformed",{"broken.js":b"\xff","valid.js":"import crypto from 'node:crypto'; crypto.createHash('sha256');\n"})
        long=fixture("long",{"a.js":"//"+"x"*2100+"\nimport crypto from 'node:crypto'; crypto.createHash('sha256');\n","b.js":"import crypto from 'node:crypto'; crypto.createHash('sha256');\n"})
        overfiles={f"f{i:03}.js":"export const inert = 1;\n" for i in range(63)}
        overfiles[f"{PRIVATE}.js"]="import crypto from 'node:crypto'; crypto.createHash('sha256'); // "+PRIVATE+"\n"
        overfiles["provider.js"]="import {createHash} from 'node:crypto'; export function make(){ return createHash('sha512'); }\n"
        over=fixture("opaque",overfiles)
        dist=fixture("distcase",{"dist/hidden.js":"import crypto from 'node:crypto'; crypto.createHash('sha256');\n","a.ts":"export const a=1;\n","ignored.txt":"x\n"})
        deep=fixture("deep",{"/".join(["d"]*26+["late.js"]):"export const value=1;\n"})
        # All calls are intentionally counted once; reuse only for distinct field assertions.
        cache={}
        def get(k,root,fix,args,text=False):
            if k not in cache:cache[k]=cli(root,fix,args,k,text=text)
            return cache[k]
        A=lambda:parsed(get("mixed-aggregate",ROOT,small,agg+py))
        B=lambda:parsed(get("opaque-aggregate",ROOT,over,agg))
        O=lambda:parsed(get("opaque-normal",ROOT,over,scale))
        L=lambda:parsed(get("legacy-normal",ROOT,small,py))
        # actual schema and JS runtime validator exercise same aggregate without reading fixtures
        def schema():
            report=A(); inp=work/"aggregate.json";inp.write_text(canonical(report))
            js="""import fs from 'node:fs';import {createRequire} from 'node:module';import {assertScaleSummary} from './src/lib/project-scale-report.mjs';const require=createRequire(import.meta.url),Ajv=require('ajv');const a=new Ajv();const x=JSON.parse(fs.readFileSync(process.argv[1],'utf8'));const s=JSON.parse(fs.readFileSync('schemas/scale-coverage-1.0.schema.json','utf8'));assertScaleSummary(x);if(!a.validate(s,x))process.exit(1);const bad={...x,secret:'sentinel'};if(a.validate(s,bad))process.exit(2);"""
            q=run(ROOT,["node","--input-type=module","-e",js,str(inp)],"actual-schema");require(q.returncode==0)
            return {"version":report["version"],"schema":"Ajv supplied kit + runtime validator; rejects extra field"}
        check("09-01","versioned actual aggregate schema and extra field rejection",schema,"native")
        def mixed():
            x=A(); require(all(x["languages"][l]["graphAnalyzed"]==1 for l in ("python","javascript","typescript")));return {l:x["languages"][l]["graphAnalyzed"] for l in ("python","javascript","typescript","other")}
        check("09-02","separate Python JS TS graph counts",mixed)
        def readparse():
            x=parsed(get("malformed",ROOT,malformed,agg));require(x["totals"]["read"]==2 and x["totals"]["parsed"]<2 and x["incomplete"]);return x["totals"]
        check("09-03","physical read is not parsed, invalid UTF8 incomplete",readparse)
        def graphad():
            x=B();require(x["totals"]["graphAdmitted"]==65);return x["totals"]["graphAdmitted"]
        check("09-04","65 graph-admitted through actual CLI",graphad)
        def graphan():
            x=B();require(x["totals"]["graphAnalyzed"]==65 and not x["incomplete"]);return x["totals"]["graphAnalyzed"]
        check("09-05","65 graph-analyzed, no limit fallback",graphan)
        def fallback():
            x=parsed(get("long",ROOT,long,agg));require(x["totals"]["graphAnalyzed"]==0 and x["totals"]["textOnly"]>=1 and x["incomplete"]);return x["totals"]
        check("09-06","omitted long line and conservative fallback visible",fallback)
        def opaque():
            x=B();require(x["privacyWithheld"] and x["totals"]["withheld"]==65);return x["totals"]["withheld"]
        check("09-07","legacy spill privacy withheld count",opaque)
        def skips():
            x=parsed(get("dist",ROOT,dist,agg));require(x["totals"]["skipped"]==1 and x["resources"]["skippedDirectories"]==1);return {"skipped":1,"excludedDirectories":1}
        check("09-08","excluded subtree not enumerated and unsupported file skipped",skips)
        def reasons():
            x=parsed(get("long",ROOT,long,agg));require(x["reasons"].get("line-limit",0)>0 and x["incomplete"]);return x["reasons"]
        check("09-09","closed explicit long line reason",reasons)
        def manual():
            q=get("help",ROOT,small,["--help"]);require(q.returncode==0 and b"--scale-summary" in q.stdout and b"--scale-project" in q.stdout and A()["kind"]=="scale-coverage");return "documented flags exercised"
        check("09-10","manual aggregate command and help",manual)
        def tamper():
            inp=work/"aggregate.json";inp.write_text(canonical(A()))
            js="""import fs from 'node:fs';import {assertScaleSummary} from './src/lib/project-scale-report.mjs';const x=JSON.parse(fs.readFileSync(process.argv[1],'utf8'));const edits=[r=>r.totals.graphAnalyzed++,r=>r.languages.python.parsed=99,r=>r.totals.withheld++,r=>r.reasons['unknown-secret']=1,r=>r.percent=101,r=>r.resources.entriesRead=5000];let n=0;for(const edit of edits){const q=structuredClone(x);edit(q);try{assertScaleSummary(q);}catch{n++;}}if(n!==edits.length)process.exit(1);console.log(n)"""
            q=run(ROOT,["node","--input-type=module","-e",js,str(inp)],"tamper");require(q.returncode==0 and q.stdout.strip()==b"6");return "6 contradictory/sensitive mutations rejected"
        check("09-11","runtime arithmetic rejects contradictory and unknown counts",tamper,"native")
        def unknown():
            x=parsed(get("deep",ROOT,deep,agg));require(not x["discoveryComplete"] and x["incomplete"] and "percentage" not in x and x["reasons"].get("depth-limit"));return {"discoveryComplete":False,"observedFiles":x["totals"]["discovered"]}
        check("09-12","incomplete directory depth, no invented denominator",unknown)
        def private_marker():
            q=get("opaque-aggregate",ROOT,over,agg);require(PRIVATE.encode() not in q.stdout and PRIVATE.encode() not in q.stderr);return "marker excluded from aggregate"
        check("10-01","secret sentinel not in aggregate",private_marker)
        def redacted_marker():
            q=get("opaque-normal",ROOT,over,scale);require(PRIVATE.encode() not in q.stdout and PRIVATE.encode() not in q.stderr);return "opaque report withholds marked source filename/text"
        check("10-02","opaque report path marker withheld",redacted_marker)
        def restricted():
            r1=parsed(get("redact-base",base,small,py+["--redact"]));r2=parsed(get("redact-new",ROOT,small,py+["--redact"]));require(normalized(r1)==normalized(r2));return {"schema":r2.get("schemaVersion"),"equal":True}
        check("10-03","legacy restricted comparison identical",restricted)
        def no_dump():
            q=get("opaque-aggregate",ROOT,over,agg); require(b"crypto.createHash" not in q.stdout and b"node:crypto" not in q.stdout and b"provider.js" not in q.stdout);return "no snippets/import/provider paths"
        check("10-04","no source or option dumps in aggregate",no_dump)
        def aggregate_only():
            x=A();require(set(x)=={"version","kind","scope","discoveryComplete","incomplete","privacyWithheld","languages","totals","resources","reasons","reportedFindings"});return sorted(x)
        check("10-05","aggregate closed envelope; no per-file records",aggregate_only)
        def no_ord():
            x=O();l=locs(x);require(l and all(z["evidenceScope"]=="metadata-only" and not z.get("dataFlow") and not z.get("sourceContext") for z in l));require(all(not x["path"].endswith(".js") for x in l));return {"metadataOnly":len(l)}
        check("10-06","no reverse opaque source association or flow detail",no_ord)
        def opaque_reviews():
            f=work/"review-template.json";q=cli(ROOT,over,scale+["--export-reviews",str(f)],"opaque-review-export");require(q.returncode in (0,2) and f.is_file())
            t=json.loads(f.read_text()); require(t["records"])
            for r in t["records"]:r.update(decision="accepted",reviewer="synthetic",reason=PRIVATE,reviewedAt="2025-01-01T00:00:00Z")
            f.write_text(canonical(t));q=cli(ROOT,over,scale+["--reviews",str(f)],"opaque-review-read");x=parsed(q)
            require(all(not z["review"]["decisionApplied"] for z in locs(x)) and PRIVATE.encode() not in q.stdout)
            return {"records":len(t["records"]),"applied":0}
        check("10-07","opaque synthetic review history not applied",opaque_reviews)
        def score():
            # Product pure JS consumers, no target imports.
            js="""import {aggregateResults,scanText} from './src/lib/scanner.ts';const r=aggregateResults(scanText('const x = createHash("sha256");','inert.js'),1);console.log(JSON.stringify(r.readiness))"""
            q1=run(base,LOADER+["--input-type=module","-e",js],"score-before");q2=run(ROOT,LOADER+["--input-type=module","-e",js],"score-after");require(q1.returncode==q2.returncode==0 and parsed(q1)==parsed(q2));return {"sameScore":True}
        check("10-08","unchanged existing score consumer; scale summary no score output",score)
        def isolated():
            a1=fixture("root1",{"a.js":"export {createHash as make} from 'node:crypto';","z.js":"import {make} from './a.js'; make('sha512');"})
            a2=fixture("root2",{"a.js":"export function make(v){return v;}","z.js":"import {make} from './a.js'; make('sha512');"})
            x=parsed(cli(ROOT,a1,scale,"isolation-1")); y=parsed(cli(ROOT,a2,scale,"isolation-2"))
            positive=sum((l.get("dataFlow") or {}).get("algorithm")=="SHA-512" and l["path"]=="z.js" for l in locs(x))
            neg=sum((l.get("dataFlow") or {}).get("algorithm")=="SHA-512" and l["path"]=="z.js" for l in locs(y))
            require(positive>=1 and neg==0 and all(l["evidenceScope"]=="source-bound" for l in locs(y)));return {"firstCaller":positive,"secondDecoy":neg}
        check("10-09","cross-root source context not reused",isolated)
        def no_net():
            q=cli(ROOT,small,scale+["--tls","https://offline-sentinel.invalid"],"network-refusal");require(q.returncode==2 and not q.stdout);return "scale refuses live TLS options before scanning"
        check("10-10","no external probe in scale mode",no_net)
        def no_execute():
            f=fixture("execution",{"danger.py":"from pathlib import Path\nPath('SHOULD_NOT_EXIST').write_text('sentinel')\nimport hashlib\nhashlib.sha256(b'x')\n","danger.js":"import fs from 'node:fs'; fs.writeFileSync('SHOULD_NOT_EXIST','sentinel');\nimport crypto from 'node:crypto'; crypto.createHash('sha256');"})
            q=cli(ROOT,f,agg+py,"no-execute");require(q.returncode in (0,2) and not (f/"SHOULD_NOT_EXIST").exists() and not (ROOT/"SHOULD_NOT_EXIST").exists());return "both inert target programs only parsed"
        check("10-11","no target source execution",no_execute)
        def temps():
            require(not list(transient.iterdir()));return "fresh owned worker temp directory empty after actual calls"
        check("10-12","no residual worker temporary files",temps)
        def default_json():
            q1=get("default-json-base",base,small,[]);q2=get("default-json-candidate",ROOT,small,[]);require(q1.returncode==q2.returncode and normalized(parsed(q1))==normalized(parsed(q2)));return {"exit":q1.returncode}
        check("11-01","ordinary JSON exact compatibility except timestamp",default_json)
        def default_text():
            q1=get("default-text-base",base,small,[],True);q2=get("default-text-candidate",ROOT,small,[],True);require(q1.returncode==q2.returncode and q1.stdout==q2.stdout);return {"stdoutSha256":sha(q1.stdout)}
        check("11-02","ordinary text byte-identical",default_text)
        def explicit():
            q1=get("explicit-base",base,small,py);q2=get("legacy-normal",ROOT,small,py);require(q1.returncode==q2.returncode and normalized(parsed(q1))==normalized(parsed(q2)));return {"exit":q1.returncode}
        check("11-03","explicit Python syntax report unchanged",explicit)
        def optional(config=False):
            flags=["node","scripts/recovery-inventory.mjs","--root",str(small),"--file","a.js","--mode","isolated"]+(["--config-proof"] if config else [])
            q1=run(base,flags,"optional-base-"+str(config));q2=run(ROOT,flags,"optional-candidate-"+str(config));require(q1.returncode==q2.returncode and q1.stdout and q1.stdout==q2.stdout);return {"exit":q1.returncode,"same":True}
        check("11-04","optional source inventory byte-identical",lambda:optional(False),"native")
        check("11-05","optional configuration proof byte-identical",lambda:optional(True),"native")
        def tls():
            f=fixture("tls",{"a.py":"import requests\nrequests.get('https://example.invalid',verify=False)\n"})
            q1=cli(base,f,py+["--source-tls","--source-tls-project"],"tls-before");q2=cli(ROOT,f,py+["--source-tls","--source-tls-project"],"tls-after");require(q1.returncode==q2.returncode and normalized(parsed(q1))==normalized(parsed(q2)));return {"exit":q1.returncode,"same":True}
        check("11-06","static TLS project unchanged, no probe",tls)
        def cbom():
            js="""import {aggregateResults,scanText} from './src/lib/scanner.ts';import {buildCbom} from './src/lib/export-formats.ts';const x=buildCbom(aggregateResults(scanText('const x=createHash("sha256");','inert.js'),1));delete x.serialNumber;delete x.metadata.timestamp;console.log(JSON.stringify(x))"""
            q1=run(base,LOADER+["--input-type=module","-e",js],"cbom-before");q2=run(ROOT,LOADER+["--input-type=module","-e",js],"cbom-after");require(q1.returncode==q2.returncode==0 and parsed(q1)==parsed(q2));return {"bomFormat":parsed(q2)["bomFormat"],"same":True}
        check("11-07","pure CBOM export compatibility; not installed browser",cbom)
        def reviews():
            f=work/"small-review.json";q=cli(base,small,py+["--export-reviews",str(f)],"review-template"); require(q.returncode in (0,2) and f.is_file())
            q1=cli(base,small,py+["--reviews",str(f)],"review-before");q2=cli(ROOT,small,py+["--reviews",str(f)],"review-after");require(q1.returncode==q2.returncode and normalized(parsed(q1))==normalized(parsed(q2)));return {"same":True}
        check("11-08","ordinary synthetic review record compatibility",reviews)
        def stable():
            a=locs(L());b=locs(parsed(get("scaled-small",ROOT,small,scale+py)));key=lambda x:sorted((z["id"],z["evidenceHash"],z["path"],z["line"],z["column"]) for z in x)
            require(key(a)==key(b));return {"stableIds":len(a)}
        check("11-09","small opt-in stable native IDs and evidence hashes",stable)
        def exit_codes():
            q=get("long",ROOT,long,agg);require(q.returncode==2 and B()["incomplete"]==False and get("opaque-aggregate",ROOT,over,agg).returncode==0);q2=cli(ROOT,small,agg+["--fail-on","high"],"aggregate-policy-refusal");require(q2.returncode==2);return {"incomplete":2,"complete":0,"invalidPolicyCombo":2}
        check("11-10","exit 0 vs incomplete 2; aggregate rejects ambiguous severity policy",exit_codes)
        def help():
            b=run(base,LOADER+["scripts/cli.ts","--help"],"legacy-help");c=run(ROOT,LOADER+["scripts/cli.ts","--help"],"scaled-help");require(b.returncode==c.returncode==0 and set(b.stdout.splitlines())<=set(c.stdout.splitlines()) and b"--scale-project" in c.stdout and b"--scale-summary" in c.stdout);return {"added":len(set(c.stdout.splitlines())-set(b.stdout.splitlines()))}
        check("11-11","original CLI help preserved, exactly named opt-in",help)
        def roundtrip():
            q=get("scaled-small",ROOT,small,scale+py);x=parsed(q);require(x["schemaVersion"]=="1.13" and "scale-coverage" not in x and q.returncode==0);return {"schemaVersion":"1.13","productContractValidated":True}
        check("11-12","ordinary inventory retains schema 1.13 (CLI native contract validates)",roundtrip)
        def exclusions_bound():
            q=cli(ROOT,small,agg+sum((["--exclude","synthetic-"+str(i)] for i in range(257)),[]),"exclusion-budget")
            require(q.returncode==2 and not q.stdout);return "257 explicit exclusion entries rejected before discovery"
        check("CONTROL-exclusion-budget","Opt-in repeated exclusion input is bounded",exclusions_bound)
        def partial_graph():
            f=fixture("partialgraph",{"a.js":"export {createHash as make} from 'node:crypto';","z.js":"import {make} from './a.js'; make('sha512');","missing.js":"import {make} from './absent.js'; make('sha512');"})
            q=cli(ROOT,f,agg,"partial-graph");x=parsed(q);require(q.returncode==2 and x["totals"]["graphPartial"]==3 and x["totals"]["graphAnalyzed"]==0 and x["totals"]["fileOnly"]==0);return x["totals"]
        check("CONTROL-graph-partial","Executed incomplete graph retained separately from file-only fallback",partial_graph)
        def requirement_budget():
            f=fixture("requirementbudget",{"requirements.txt":("-r absent.txt\n"*5000),"a.js":"export const x=1;"})
            q=cli(ROOT,f,agg,"requirement-budget");x=parsed(q)
            require(q.returncode==2 and x["incomplete"] and x["reasons"].get("requirements-limit")==4097)
            return {"boundedIssues":4097,"graphAnalyzed":x["totals"]["graphAnalyzed"],"incomplete":True}
        check("CONTROL-requirements-budget","Bound malformed include pending records without extra graph authority",requirement_budget)
    with a.output.open("x",encoding="utf-8") as f:
        for r in tests+receipts:f.write(canonical(r)+"\n")
    print(canonical({"checks":{r["id"]:r["state"] for r in tests},"counts":dict(Counter(r["state"] for r in tests)),"invocations":len(receipts)}))
    return int(any(r["state"]!="pass" for r in tests))
if __name__=="__main__":sys.exit(main())
