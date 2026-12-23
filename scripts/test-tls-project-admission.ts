import assert from "node:assert/strict";
import { compareTlsPaths, fitsTlsAdmission, safePhysicalTlsPath, supportsProjectTlsFile, tlsAdmissionLanguage } from "../src/lib/tls-project-admission";
import { readPythonTlsBatch } from "../src/lib/source-tls-analysis";

const row = {file:"plain.py",result:{observations:[],limited:false},limited:false};
const okay={version:1,status:"ok",reasons:[],counts:{received:1,returned:1,limited:0},results:[row]};
function test(id:string, check:()=>void) { check(); console.log(id + " pass"); }
test("RA01",()=>assert(fitsTlsAdmission("python",0,0,0)));
test("RA02",()=>assert(fitsTlsAdmission("python",127,0,512*1024)));
test("RA03",()=>assert(!fitsTlsAdmission("python",128,0,0)));
test("RA04",()=>assert(!fitsTlsAdmission("python",0,0,512*1024+1)));
test("RA05",()=>assert(fitsTlsAdmission("python",7,7*512*1024,512*1024)));
test("RA06",()=>assert(!fitsTlsAdmission("python",8,4*1024*1024,1)));
test("RA07",()=>assert(fitsTlsAdmission("node",63,620_000,180_000)));
test("RA08",()=>assert(!fitsTlsAdmission("node",64,0,1)));
test("RA09",()=>assert(!fitsTlsAdmission("node",0,0,180_001)));
test("RA10",()=>assert(!fitsTlsAdmission("node",4,620_001,180_000)));
test("RA11",()=>assert.deepEqual(["a.ts","A.ts","ä.ts","z.ts"].sort(compareTlsPaths),["A.ts","a.ts","z.ts","ä.ts"]));
test("RA12",()=>assert.equal(tlsAdmissionLanguage("a.cts"),"node"));
test("RA13",()=>assert(!supportsProjectTlsFile("index.d.mts")));
test("RA14",()=>assert.equal(tlsAdmissionLanguage("package.json"),undefined));
test("RA15",()=>assert.equal(readPythonTlsBatch(okay,1,true).rows.length,1));
test("RA16",()=>assert.throws(()=>readPythonTlsBatch([row],1,true)));
test("RA17",()=>assert.equal(readPythonTlsBatch([row],1,false).rows.length,1));
test("RA18",()=>assert.throws(()=>readPythonTlsBatch({...okay,counts:{...okay.counts,returned:2}},1,true)));
test("RA19",()=>assert.throws(()=>readPythonTlsBatch({...okay,extra:"PRIVATE_CANARY"},1,true)));
test("RA20",()=>assert.throws(()=>readPythonTlsBatch({...okay,counts:{...okay.counts,extra:0}},1,true)));
test("RA21",()=>assert.throws(()=>readPythonTlsBatch({...okay,status:"partial"},1,true)));
test("RA22",()=>assert.throws(()=>readPythonTlsBatch({...okay,results:[]},1,true)));
test("RA23",()=>assert.throws(()=>readPythonTlsBatch({...okay,version:2},1,true)));
test("RA24",()=>{
  const reject={version:1,status:"rejected",counts:{received:129,returned:0,limited:0},reasons:["input-count"],results:[]};
  assert(readPythonTlsBatch(reject,129,true).rejected);
  assert.throws(()=>readPythonTlsBatch({...reject,reasons:["PRIVATE_CANARY"]},129,true));
});
test("RA25",()=>assert(!safePhysicalTlsPath("pkg\\caller.py")));
test("RA26",()=>assert(!safePhysicalTlsPath("pkg/priv\nate.py")));
