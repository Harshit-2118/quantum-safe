"""Paired static/instance lexical-scope controls, synthetic source-only."""
from __future__ import annotations
import argparse,importlib.util,json,pathlib,shutil
ROOT=pathlib.Path(__file__).resolve().parent
def load(name,path):
 spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
base=load("fieldproof07_base",ROOT/"test-fieldproof07-java.py")
C=base.C;I=base.IMPORT;A=base.AES;e=base.e;c=base.c
CASES=[
 c("F07-S01",I+'class Case { final Cipher c=Cipher.getInstance("AES/GCM/NoPadding"); { this.c.doFinal(data); } void run(){ Object c=other(); this.c.doFinal(data); } }',
   [e('Cipher.getInstance("AES/GCM/NoPadding")',C+".getInstance","AES","factory",cfg=A),e('this.c.doFinal(data)',C+".doFinal","AES","operation",occ=1),e('this.c.doFinal(data)',C+".doFinal","AES","operation",occ=2)]),
 c("F07-S02",I+'class Case { final Cipher c=Cipher.getInstance("AES/GCM/NoPadding"); static void run(){c.doFinal(data);} }',
   [e('Cipher.getInstance("AES/GCM/NoPadding")',C+".getInstance","AES","factory",cfg=A),e('c.doFinal(data)',"unknown","unknown","operation","unknown")],"partial","static-context-instance-field"),
 c("F07-S03",I+'class Case { final Cipher c=Cipher.getInstance("AES/GCM/NoPadding"); static void run(){this.c.doFinal(data);} }',
   [e('Cipher.getInstance("AES/GCM/NoPadding")',C+".getInstance","AES","factory",cfg=A)],"partial","static-context-instance-field"),
 c("F07-S04",I+'class Case { static final String T="AES/GCM/NoPadding"; static Cipher make(){return Cipher.getInstance(T);} void run(){make().doFinal(data);} }',
   [e('Cipher.getInstance(T)',C+".getInstance","AES","factory",cfg=A),e('make().doFinal(data)',C+".doFinal","AES","operation")]),
 c("F07-S05",I+'class Case { static final Cipher c=make(); static final String T="AES/GCM/NoPadding"; static Cipher make(){return Cipher.getInstance(T);} void run(){c.doFinal(data);} }',
   [e('Cipher.getInstance(T)',C+".getInstance","AES","factory",cfg=A),e('c.doFinal(data)',C+".doFinal","unknown","operation","unknown")]),
 c("F07-S06",I+'class Case { final String T="AES/GCM/NoPadding"; static Cipher make(){return Cipher.getInstance(this.T);} void run(){make().doFinal(data);} }',
   [e('Cipher.getInstance(this.T)',C+".getInstance","unknown","factory","unknown",{"algorithmStatus":"dynamic"}),e('make().doFinal(data)',C+".doFinal","unknown","operation","unknown")],"partial","static-context-instance-field"),
]
def main():
 p=argparse.ArgumentParser();p.add_argument("--adapter",type=pathlib.Path,default=ROOT/"java-depth-scan.py");p.add_argument("--java",default=shutil.which("java"));p.add_argument("--output",type=pathlib.Path,required=True);p.add_argument("--case");a=p.parse_args()
 adapter=load("fieldproof07_scope_adapter",a.adapter)
 rows=[base.run_case(adapter,a.java,case) for case in CASES if not a.case or case["id"]==a.case];assert rows
 with a.output.open("x") as f:json.dump({"results":rows},f,sort_keys=True,indent=2);f.write("\n")
 print(json.dumps({"pass":sum(x["state"]=="pass" for x in rows),"total":len(rows),"failed":[x["id"] for x in rows if x["state"]!="pass"]}))
 return 0 if all(x["state"]=="pass" for x in rows) else 2
if __name__=="__main__":raise SystemExit(main())
