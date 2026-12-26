"""Native source-only package topology, closure uncertainty and historical controls."""
import ast, hashlib, json, pathlib, runpy, sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
H="from hashlib import sha256 as digest\n"
main="from bundle.crypto import digest\ndigest(data)\n"
bases={"bundle/crypto.py":H,"main.py":main}
cases=[
 ("PKG-NAMESPACE",bases,[("main.py",2,"SHA-256")],None),
 ("PKG-REGULAR",{**bases,"bundle/__init__.py":""},[("main.py",2,"SHA-256")],None),
 ("PKG-NONPACKAGE",{**bases,"bundle.py":"flag=True\n"},[],"non-package-parent"),
 ("PKG-DYNAMIC-PATH",{**bases,"bundle.py":"__path__=external\n"},[],"non-package-parent"),
 ("PKG-COLLISION",{**bases,"bundle.py":"flag=True\n","bundle/__init__.py":""},[],"ambiguous-module"),
 ("PKG-DEEP-BOUNDARY",{"bundle/inner/crypto.py":H,"bundle/inner.py":"flag=True\n","main.py":"from bundle.inner.crypto import digest\ndigest(data)\n"},[],"non-package-parent"),
 ("PKG-DEEP-NAMESPACE",{"bundle/inner/crypto.py":H,"main.py":"from bundle.inner.crypto import digest\ndigest(data)\n"},[("main.py",2,"SHA-256")],None),
 ("PKG-MODULE-DIRECT",{"bundle.py":H,"main.py":"from bundle import digest\ndigest(data)\n"},[("main.py",2,"SHA-256")],None),
 ("PKG-MISSING",{"main.py":main},[],"external-or-missing-module"),
 ("PKG-ALIAS-NONPACKAGE",{"bundle.py":"flag=True\n","bundle/crypto.py":H,"main.py":"import bundle.crypto as c\nc.digest(data)\n"},[],"non-package-parent"),
 ("PKG-OTHER-DIRECT",{**bases,"bundle.py":"flag=True\n","unrelated.py":"import hashlib\nhashlib.sha512(data)\n"},[("unrelated.py",2,"SHA-512")],"non-package-parent"),
 ("PKG-SAME-NAME-SHADOW",{**bases,"bundle/crypto.py":"def digest(data):return data\n"},[],None),
 ("PKG-ACTIVE-REGULAR",{"bundle/__init__.py":"","bundle/inner/__init__.py":"from .crypto import digest\ndigest(data)\n","bundle/inner/crypto.py":H},[("bundle/inner/__init__.py",2,"SHA-256")],None),
 ("PKG-ACTIVE-NAMESPACE",{"bundle/inner/__init__.py":"from .crypto import digest\ndigest(data)\n","bundle/inner/crypto.py":H},[("bundle/inner/__init__.py",2,"SHA-256")],None),
 ("PKG-ACTIVE-ORDINARY-ANCESTOR",{"bundle.py":"flag=True\n","bundle/inner/__init__.py":"from .crypto import digest\ndigest(data)\n","bundle/inner/crypto.py":H},[],"non-package-parent"),
 ("PKG-ACTIVE-AMBIGUOUS-ANCESTOR",{"bundle.py":"flag=True\n","bundle/__init__.py":"","bundle/inner/__init__.py":"from .crypto import digest\ndigest(data)\n","bundle/inner/crypto.py":H},[],"ambiguous-module"),
 ("PKG-ACTIVE-DEEP-ANCESTOR",{"bundle/mid.py":"flag=True\n","bundle/mid/inner/__init__.py":"from .crypto import digest\ndigest(data)\n","bundle/mid/inner/crypto.py":H},[],"non-package-parent"),
 ("PKG-ACTIVE-ABSOLUTE-ANCESTOR",{"bundle.py":"flag=True\n","bundle/inner/__init__.py":"from bundle.inner.crypto import digest\ndigest(data)\n","bundle/inner/crypto.py":H},[],"non-package-parent"),
 ("PKG-NEIGHBOR-DECLARATION",{"bundle.py":"flag=True\n","bundle/crypto.py":"unused=1\n","main.py":"from bundle.crypto import unused\n","unrelated.py":"import hashlib as h\ndef outer():\n def inner(): return h.sha1(data)\n return inner\n"},[("unrelated.py",3,"SHA-1")],"non-package-parent"),
]
def main_test(worker):
    ns=runpy.run_path(str(worker));out=[]
    for id,files,expected,reason in cases:
        a=ns["ProjectFlow"](files).analyze()
        actual=sorted((r["path"],r["start"]["line"],r["algorithm"]) for r in a["calls"])
        reasons=sorted({i["reason"] for i in a["issues"]})
        ok=actual==sorted(expected) and not a["limitReached"] and (reason is None or reason in reasons)
        out.append(dict(id=id,state="pass" if ok else "fail",expected=expected,actual=actual,reasons=reasons))
    # Keep contradictory oracles explicit: captured formal callable was
    # excluded by older DEP-PY-N03 but demanded by AD-NESTED-P. These controls
    # describe a conservative boundary rather than adjudicate a new oracle.
    H="import hashlib as h\n"
    flow=[
       ("CLOSURE-LOCAL-CELL",H+"def outer():\n f=h.sha384\n def inner():return f(data)\n return inner()\nouter()\n",[(4,"SHA-384")]),
       ("CLOSURE-FORMAL-CELL",H+"def outer(f):\n def inner():return f(data)\n return inner()\nouter(h.sha384)\n",[]),
       ("CLOSURE-FORMAL-MD5",H+"def outer(f):\n def inner():return f(data)\n return inner()\nouter(h.md5)\n",[]),
       ("CLOSURE-FORMAL-SHADOW",H+"def outer(f):\n def inner():return f(data)\n f=other\n return inner()\nouter(h.sha384)\n",[]),
       ("CLOSURE-FORMAL-EXPLICIT",H+"def outer(f):\n def inner(fn):return fn(data)\n return inner(f)\nouter(h.sha384)\n",[(3,"SHA-384")]),
    ]
    for id,source,expected in flow:
        a=ns["analyze_flow"](ast.parse(source),source,"fixture.py")
        actual=sorted((r["start"]["line"],r["algorithm"]) for r in a["calls"])
        out.append(dict(id=id,state="pass" if actual==expected and not a["limitReached"] else "fail",actual=actual,expected=expected))
    return out
if __name__=="__main__":
    worker=pathlib.Path(sys.argv[1]) if len(sys.argv)>1 else ROOT/"src/lib/python-flow.py"
    rows=main_test(worker)
    print(json.dumps(dict(version=1,counts={s:sum(r["state"]==s for r in rows) for s in ("pass","fail")},results=rows,workerSha256=hashlib.sha256(worker.read_bytes()).hexdigest()),sort_keys=True))
    raise SystemExit(int(any(r["state"]!="pass" for r in rows)))
