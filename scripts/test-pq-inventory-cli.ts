/** Native subprocess smoke tests; source is inert and only read by the scanner. */
import assert from "node:assert/strict";
import {mkdtempSync,mkdirSync,writeFileSync,readFileSync,rmSync,symlinkSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {fileURLToPath} from "node:url";
import {spawnSync} from "node:child_process";
import {parsePqInventory} from "../src/lib/pq-inventory-report";
const cli=fileURLToPath(new URL("./pq-inventory.ts",import.meta.url));
const loader=new URL("./review-desk-register.mjs",import.meta.url).href;
const temp=mkdtempSync(join(tmpdir(),"qs-pq-cli-"));
const project=join(temp,"fixture Ω space");
const python=process.argv[2];
const pass:string[]=[],skip:string[]=[];
function check(id:string,f:()=>void){f();pass.push(id);}
function command(args:string[]){
  const p=spawnSync(process.execPath,["--disable-warning=MODULE_TYPELESS_PACKAGE_JSON","--import",loader,cli,...args],
    {cwd:temp,encoding:"utf8",timeout:20000,maxBuffer:4*1024*1024,env:{...process.env,NO_COLOR:"1",COLUMNS:"40"}});
  assert(!p.error);return p;
}
function scan(args:string[]){const p=command(["scan",project,"--format","json",...args]);return {p,r:parsePqInventory(new TextEncoder().encode(p.stdout))};}
const sentinel="PRIVATE_CANARY_QS_12422";
try{
  mkdirSync(project);writeFileSync(join(project,`${sentinel}.py`),"# PQC "+sentinel+"\n", "utf8");
  mkdirSync(join(project,"node_modules"));
  writeFileSync(join(project,"node_modules","ignored.py"),"from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey\nMLKEM768PrivateKey.generate()\n");
  check("help",()=>{const p=command(["--help"]);assert.equal(p.status,0);assert(p.stdout.includes("worksheet"));});
  check("missing-parser-and-disclosure",()=>{
    const {p,r}=scan(["--no-color"]);assert.equal(p.status,2);assert.equal(r.receipts[0].observed,null);
    assert.equal(r.receipts[0].discovered,1);assert.equal(r.totals.textSignalFiles,1);
    assert(!p.stdout.includes(sentinel));assert(!p.stderr.includes(sentinel));
  });
  check("invalid-arguments",()=>{
    for(const args of [["scan","-"],["scan",project,"--format","bad"],["worksheet","-","--local"],["scan",project,"--exclude","../x"],["scan",project,"--local","--local"]]){
      const p=command(args);assert.equal(p.status,1);assert.equal(p.stdout,"");assert(!p.stderr.includes(project));
    }
  });
  check("safe-new-output",()=>{
    const out=join(temp,"report Ω.json"),{p,r}=scan(["--output",out]);
    assert.equal(p.status,2);assert.deepEqual(parsePqInventory(readFileSync(out)),r);
    const after=command(["scan",project,"--format","json","--output",out]);
    assert.equal(after.status,1);assert.equal(after.stdout,"");assert.equal(readFileSync(out,"utf8"),p.stdout);
    const inside=command(["scan",project,"--format","json","--output",join(project,"new.json")]);assert.equal(inside.status,1);assert.equal(inside.stdout,"");
  });
  check("restricted-compare-and-worksheet",()=>{
    const l=join(temp,"local.json"),r=join(temp,"restricted.json");
    scan(["--local","--output",l]);scan(["--output",r]);
    const a=command(["compare",l,r,"--format","json"]);assert.equal(a.status,2);const z=JSON.parse(a.stdout);
    assert.equal(z.scope,"unmatched-or-restricted");assert.equal(z.siteContinuity,"not-established");assert(!a.stdout.includes("rootId"));
    const b=command(["worksheet",l,"--format","json"]);assert.equal(b.status,2);assert(!b.stdout.includes("rootId"));assert(!b.stdout.includes(sentinel));
  });
  check("unsupported-language",()=>{
    const file=join(project,"unsupported.go");writeFileSync(file,"// not parsed\n");
    const {p,r}=scan([]);assert.equal(p.status,2);assert.equal(r.unsupportedSourceFiles,1);
    rmSync(file);
  });
  if(process.platform!=="win32")check("symlink-not-followed",()=>{
    const outside=join(temp,"outside.py");writeFileSync(outside,"# PQC outside\n");
    const link=join(project,"link.py");symlinkSync(outside,link);
    const {p,r}=scan([]);assert.equal(p.status,2);assert.equal(r.walkLimited,true);assert.equal(r.receipts[0].admitted,1);rmSync(link);
  });else skip.push("symlink-not-followed");
  if(python){
    check("native-python-zero-then-call",()=>{
      const {p,r}=scan(["--python-syntax",python]);assert.equal(p.status,0);assert.equal(r.totals.records,0);assert.equal(r.receipts[0].observed,0);
      writeFileSync(join(project,`${sentinel}.py`),"from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey\nMLKEM768PrivateKey.generate()\n");
      const q=scan(["--python-syntax",python]);assert.equal(q.p.status,0);assert.equal(q.r.totals.resolved,1);assert(!q.p.stdout.includes(sentinel));
      const l=join(temp,"local-bound.json");scan(["--local","--python-syntax",python,"--output",l]);
      const e=command(["explain",l,"0","--format","json"]);assert.equal(e.status,0);assert.equal(JSON.parse(e.stdout).locations.length,1);assert(!e.stdout.includes(sentinel));
    });
    check("same-root-replay",()=>{
      const a=join(temp,"before.json"),b=join(temp,"after.json");
      const first=scan(["--local","--python-syntax",python,"--output",a]);
      const second=scan(["--local","--python-syntax",python,"--output",b]);
      assert.equal(first.p.stdout,second.p.stdout);
      const c=command(["compare",a,b,"--format","json"]);assert.equal(c.status,0);
      assert.equal(JSON.parse(c.stdout).scope,"same-local-selection");assert(JSON.parse(c.stdout).populations.every((x:{delta:number})=>x.delta===0));
    });
  }else skip.push("native-python-zero-then-call","same-root-replay");
  check("javascript-parser-status",()=>{
    writeFileSync(join(project,"demo.js"),"// PQC only\n");
    const {p,r}=scan([]);assert.equal(p.status,2);assert.equal(r.receipts[1].admitted,1);
    assert(["bounded","unavailable","partial","failed","unsupported"].includes(r.receipts[1].status));
    if(r.receipts[1].status==="unavailable")assert.equal(r.receipts[1].observed,null);
  });
  console.log(JSON.stringify({passed:pass.length,pass,skip}));
}finally{rmSync(temp,{recursive:true,force:true});}
