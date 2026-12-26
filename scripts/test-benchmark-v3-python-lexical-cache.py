"""Paired native controls for project-local immutable lexical escape indexing."""
import hashlib
import json
import pathlib
import runpy
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
worker = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "src/lib/python-flow.py"
ProjectFlow = runpy.run_path(str(worker))["ProjectFlow"]
helper = 'def first(x): return x\ndef second(x): return x\n'
app = 'from helper import first as f\n' + 'data=1\n' * 400 + 'f(data)\n' * 16
late = 'import hashlib as h\ndef later(data): return h.sha512(data)\n'
cases = [
    ("cache-repeated-cross-calls", {"a.py":app,"helper.py":helper,"z.py":late}, False, [("z.py","SHA-512")], []),
    ("cache-escape-not-erased", {"a.py":app+"opaque(f)\n","helper.py":helper,"z.py":late}, False, [("z.py","SHA-512")], [("helper.py",1)]),
    ("cache-rebound-callable", {"a.py":app+"opaque(f)\nfrom helper import second as f\nf(data)\n","helper.py":helper,"z.py":late}, False, [("z.py","SHA-512")], [("helper.py",1),("helper.py",2)]),
    ("cache-scope-escape", {"a.py":app+"def inner(f):\n    opaque(f)\n","helper.py":helper,"z.py":late}, False, [("z.py","SHA-512")], [("helper.py",1)]),
    ("cache-different-name", {"a.py":app+"from helper import second as other\nopaque(other)\nother(data)\n","helper.py":helper,"z.py":late}, False, [("z.py","SHA-512")], [("helper.py",2)]),
    ("cache-repeated-new-project", {"a.py":app,"helper.py":helper,"z.py":late}, False, [("z.py","SHA-512")], []),
    ("cache-provider-shadow", {"a.py":app,"helper.py":helper,"z.py":late,"hashlib.py":"def sha512(x): return x\n"}, False, [], []),
    ("cache-neighbor-mutation", {"a.py":app,"helper.py":helper,"z.py":"import hashlib as h\nh.sha512=opaque\ndef later(data):return h.sha512(data)\n"}, False, [], []),
    # First unavoidable lexical pass alone exceeds the shared cap; never
    # proceed using an incompletely constructed index or isolated authority.
    ("cache-hard-shared-budget", {"a.py":"from helper import first as f\n"+"data=1\n"*6000+"f(data)\n","helper.py":helper,"z.py":late}, True, [], []),
    ("cache-truncated-escape", {"a.py":"from helper import first as f\nf(data)\nopaque(f)\n"+"data=1\n"*6000,"helper.py":helper,"z.py":late}, True, [], [("helper.py",1)]),
]
rows=[]
for case,sources,capped,expected,unsafe in cases:
    p=ProjectFlow(sources)
    r=p.analyze()
    bound=sorted((c["path"],c["algorithm"]) for c in r["calls"])
    actual_unsafe=sorted(p.runtime.get("kdfUnsafeFactories", ()))
    valid=(r["limitReached"]==capped and bound==expected and actual_unsafe==unsafe)
    rows.append({"id":case,"state":"pass" if valid else "fail","capped":r["limitReached"],
                 "actual":bound,"expected":expected,"unsafe":actual_unsafe,"expectedUnsafe":unsafe,
                 "chargedSteps":p.runtime["steps"]})
print(json.dumps({"version":1,"workerSha256":hashlib.sha256(worker.read_bytes()).hexdigest(),
                  "counts":{s:sum(r["state"]==s for r in rows) for s in ("pass","fail")},"results":rows},sort_keys=True))
raise SystemExit(any(r["state"]!="pass" for r in rows))
