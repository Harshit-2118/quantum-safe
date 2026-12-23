"""Synthetic general-cause Java checks; no target source execution."""
from __future__ import annotations
import argparse,concurrent.futures,hashlib,importlib.util,json,pathlib,shutil
ROOT=pathlib.Path(__file__).resolve().parent
C='import javax.crypto.Cipher;\n'
SI='import org.springframework.context.annotation.Configuration;\nimport org.springframework.context.annotation.Bean;\nimport org.springframework.security.crypto.password.PasswordEncoder;\nimport org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;\n'
consumer='import org.springframework.security.crypto.password.PasswordEncoder;\nclass Consumer { final PasswordEncoder encoder; Consumer(PasswordEncoder encoder){this.encoder=encoder;} void run(){encoder.encode(data);} }\n'
qual=consumer.replace('import org.springframework.security.crypto.password.PasswordEncoder;','import org.springframework.security.crypto.password.PasswordEncoder;\nimport org.springframework.beans.factory.annotation.Qualifier;').replace('Consumer(PasswordEncoder encoder)','Consumer(@Qualifier("first") PasswordEncoder encoder)')
one=SI+'@Configuration class Config { @Bean PasswordEncoder first(){ return new BCryptPasswordEncoder(); } }\n'
def core(text):return [C+text]
cases=[
 ("JAVA-H01",core('class Case { Cipher make(){return Cipher.getInstance("AES/GCM/NoPadding");} void run(){make().doFinal(data);} }'),[],{},lambda rs: not any(r["api"].endswith(".doFinal") and r["certainty"]=="definite" for r in rs)),
 ("JAVA-H02",core('class Case { void run(){ Cipher c=Cipher.getInstance("AES/GCM/NoPadding"); c.doFinal(a,b,c,d,e,f,g); } }'),[],{},lambda rs: not any(r["api"].endswith(".doFinal") and r["certainty"]=="definite" for r in rs)),
 ("JAVA-H03",[C+'import org.springframework.context.annotation.Bean;\nclass Case { void run(){ Cipher.getInstance("AES/GCM/NoPadding"); } }'],[],{},lambda rs:any(r["api"].endswith(".getInstance") and r["context"]=="application-or-unknown" for r in rs)),
 ("JAVA-H04",[one.replace('@Bean PasswordEncoder','@Bean("renamed") PasswordEncoder'),qual],[],{},lambda rs:any(r["api"].endswith(".encode") and r["certainty"]=="unknown" for r in rs)),
 ("JAVA-H05",[SI+'import org.springframework.context.annotation.Profile;\n@Configuration class Config { @Bean @Profile("sample-a") PasswordEncoder first(){ return new BCryptPasswordEncoder(); } @Bean PasswordEncoder other(){return new BCryptPasswordEncoder();} }',consumer],[],{"crypto.mode":"AES/GCM/NoPadding"},lambda rs:any(r["api"].endswith(".encode") and r["certainty"]=="unknown" for r in rs)),
 ("JAVA-H06",[one,SI+'@Configuration class Config {}',consumer],[],{},lambda rs:any(r["api"].endswith(".encode") and r["certainty"]=="unknown" for r in rs)),
 ("JAVA-H07",[one,'class Broken { void f( }',consumer],[],{},lambda rs:any(r["api"].endswith(".encode") and r["certainty"]=="unknown" for r in rs)),
 ("JAVA-H08",core('class Case { static Cipher make(){return Cipher.getInstance("AES/GCM/NoPadding");} void run(){make().doFinal(data);} }'),[],{},lambda rs:any(r["api"].endswith(".doFinal") and r["certainty"]=="definite" for r in rs)),
 ("JAVA-H09",core('class Case { void run(){ if(false){Cipher.getInstance("AES/GCM/NoPadding");} } }'),[],{},lambda rs:not rs),
 ("JAVA-H10",core('class Case { void run(){ Cipher c=Cipher.getInstance("AES/GCM/NoPadding"); Cipher alias=c; opaque(c); alias.doFinal(data); } }'),[],{},lambda rs:not any(r["api"].endswith(".doFinal") and r["certainty"]=="definite" for r in rs)),
 ("JAVA-H11",[SI+'@Configuration class Config { @Bean PasswordEncoder first(){return new BCryptPasswordEncoder();} }',consumer.replace('this.encoder=encoder;','this.encoder=encoder; this.encoder=unknown;')],[],{},lambda rs:not any(r["api"].endswith(".encode") and r["certainty"]=="possible" for r in rs)),
]
def load(path):
 s=importlib.util.spec_from_file_location("java_depth_worker",path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
def main():
 p=argparse.ArgumentParser();p.add_argument("--adapter",type=pathlib.Path,default=ROOT/"java-depth-scan.py");p.add_argument("--java",default=shutil.which("java"));p.add_argument("--output",type=pathlib.Path,required=True);a=p.parse_args()
 adapter=load(a.adapter)
 def run(case):
  cid,srcs,profiles,properties,test=case;files=[(hashlib.sha256(s.encode()).hexdigest(),s.encode(),s) for s in srcs]
  obj=adapter.scan(files,profiles,properties,a.java);rows=[r for f in obj["files"] for r in f["observations"]]
  state="pass" if test(rows) and obj["status"] not in {"parser-unavailable","invalid-response","worker-error"} else "fail"
  return {"id":cid,"state":state,"status":obj["status"],"observations":[{k:r[k] for k in ("family","api","role","certainty","context","configuration")} for r in rows]}
 with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:results=list(ex.map(run,cases))
 with a.output.open("x") as f:json.dump({"results":results},f,sort_keys=True,indent=2);f.write("\n")
 print(json.dumps({"pass":sum(x["state"]=="pass" for x in results),"total":len(results),"failed":[x["id"] for x in results if x["state"]=="fail"]}))
 return 0 if all(x["state"]=="pass" for x in results) else 2
if __name__=="__main__":raise SystemExit(main())
