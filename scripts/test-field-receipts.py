"""Mandatory gate receipt failure controls, no scanner/source execution."""
import json,runpy
from pathlib import Path
m=runpy.run_path(str(Path(__file__).with_name("field-receipts.py")))
expected=m["EXPECTED"]["purpose"];valid={"results":[{"id":i,"status":"pass"} for i in expected]}
out=[]
def check(i,fn):
    try:fn();out.append({"id":i,"status":"pass"})
    except Exception:out.append({"id":i,"status":"fail"})
def reject(fn):
    try:fn()
    except (ValueError,TypeError,KeyError):return
    raise AssertionError()
def v(body,code=0):return m["validate"]("purpose",json.dumps(body),code)
check("complete-receipt",lambda:v(valid))
check("zero-exit-omitted-id",lambda:reject(lambda:v({"results":valid["results"][:-1]})))
check("duplicate-id",lambda:reject(lambda:v({"results":valid["results"][:-1]+valid["results"][:1]})))
check("swapped-id",lambda:reject(lambda:v({"results":valid["results"][:-1]+[{"id":"alien","status":"pass"}]})))
check("zero-exit-partial",lambda:reject(lambda:v({"results":valid["results"][:-1]+[{"id":expected[-1],"status":"skip"}]})))
check("honest-partial-exit",lambda:v({"results":valid["results"][:-1]+[{"id":expected[-1],"status":"skip"}]},2))
check("zero-exit-failure",lambda:reject(lambda:v({"results":valid["results"][:-1]+[{"id":expected[-1],"status":"fail"}]})))
check("duplicate-json-key",lambda:reject(lambda:m["validate"]("purpose",'{"results":[],"results":[]}',0)))
print(json.dumps({"results":out}))
raise SystemExit(int(any(r["status"]!="pass" for r in out)))
