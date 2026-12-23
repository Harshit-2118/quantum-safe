// Scanner-owned, fixed child programs exercise real IPC. Scanned input is data
// on stdin only and is never interpolated into an argument or program.
import assert from "node:assert/strict";
import { access, mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { createPythonTlsAnalyzer, runPythonTlsChild } from "../src/lib/source-tls-analysis";

async function main() {
  const canary="PRIVATE_WORKER_RESPONSE_CANARY";
  const scratch=await mkdtemp(path.join(tmpdir(), "qs-worker-transport-"));
  const pidFile=path.join(scratch, "child.pid");
  const files=[{path:"app.py",source:"pass\n"}];
  const good={version:1,status:"ok",counts:{received:1,returned:1,limited:0},reasons:[],
    results:[{file:"app.py",limited:false,result:{limited:false,observations:[]}}]};
  const budget={version:1,status:"rejected",counts:{received:1,returned:0,limited:0},reasons:["input-bytes"],results:[]};
  const out=(value:unknown)=>"process.stdout.write("+JSON.stringify(JSON.stringify(value))+");";
  const tests:[string,string,"refused"|"budget"|"accepted"][]=[
    ["RT01","process.exitCode=3; process.stderr.write("+JSON.stringify(canary)+");","refused"],
    ["RT02","process.stdout.write(Buffer.from([0xff,0xfe]));","refused"],
    ["RT03","process.stdout.write("+JSON.stringify("invalid "+canary)+");","refused"],
    ["RT04",out({...good,counts:{...good.counts,returned:0}}),"refused"],
    ["RT05",out({...good,results:[{...good.results[0],file:canary+".py"}]}),"refused"],
    ["RT06",out({...good,results:[{...good.results[0],limited:true}]}),"refused"],
    ["RT07",out(budget),"budget"],
    ["RT08",out(good),"accepted"],
    ["RT09","process.stdout.write('x'.repeat(4*1024*1024+1));","refused"],
    ["RT10","require('node:fs').writeFileSync(process.argv[1],String(process.pid));process.on('SIGTERM',()=>{});setInterval(()=>{},60000);","refused"],
    ["RT11","process.stdout.write(Buffer.from([0x7b,0x22,0x76]));","refused"],
    ["RT12","process.stdout.write(Buffer.from([0x22,0xe2,0x82]));","refused"],
    ["RT13","process.exitCode=0;","refused"],
    ["RT14",out({...good,unexpected:canary}),"refused"],
    ["RT15",out({...good,results:[{...good.results[0],extra:canary}]}),"refused"],
    ["RT16",out({...good,results:[{...good.results[0],result:{...good.results[0].result,extra:canary}}]}),"refused"],
  ];
  try {
    for (const [id,program,want] of tests) {
      const caller=createPythonTlsAnalyzer((exe,argv,input)=>{
        assert.equal(exe,"python-fixture-only");
        assert.deepEqual(argv.slice(0,3),["-I","-S","-B"]);
        assert.equal(path.basename(argv[3]),"python-tls-flow.py");
        assert.equal(argv[4],"--batch-v1");
        assert.equal(JSON.parse(input).version,1);
        return runPythonTlsChild(process.execPath,["--eval",program,pidFile],input,id==="RT10" ? 1800 : 10000);
      });
      const promise=caller(files,[],"python-fixture-only",true);
      if (want==="refused") await assert.rejects(promise,(error:Error)=>
        ["Python TLS analysis unavailable.","Python TLS response invalid."].includes(error.message) &&
        !error.message.includes(canary) && !error.message.includes(scratch));
      else {
        const reply=await promise;
        assert.equal(reply.inputBudget,want==="budget");
        assert.deepEqual(reply.inspected,want==="accepted" ? ["app.py"] : []);
      }
      if (id==="RT10") {
        const pid=Number(await readFile(pidFile,"utf8"));
        assert.ok(Number.isSafeInteger(pid) && pid>0);
        assert.throws(()=>process.kill(pid,0),{code:"ESRCH"});
      }
      console.log(id+" pass");
    }
    const relative=path.join("fixture-bin","python");
    const checked=createPythonTlsAnalyzer((exe,_args,_input)=>{
      assert.equal(exe,path.resolve(relative));
      return Promise.resolve(Buffer.from(JSON.stringify(good)));
    });
    assert.deepEqual((await checked(files,[],relative,true)).inspected,["app.py"]);
    console.log("RT17 pass");
  } finally {
    await rm(scratch,{recursive:true,force:true});
    await assert.rejects(access(scratch), {code:"ENOENT"});
  }
}

void main().catch(()=>{console.error("Worker transport gate failed.");process.exitCode=1;});
