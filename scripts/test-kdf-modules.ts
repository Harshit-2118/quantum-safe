import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {annotateJavaScriptProject} from "../src/lib/javascript-project";
import {annotatePythonProject} from "../src/lib/python-source-context";
import {scanText} from "../src/lib/scanner";
const inputs=(sources:Record<string,string>)=>Object.entries(sources).map(([path,source])=>({path,source,findings:scanText(source,path)}));
const js=(sources:Record<string,string>)=>annotateJavaScriptProject(inputs(sources)).files.flatMap(f=>f.findings).find(f=>f.dataFlow?.kdf)?.dataFlow;
async function py(sources:Record<string,string>){const result=await annotatePythonProject(inputs(sources),process.env.QS_TEST_PYTHON||"python");assert.equal(result.summary.status,"parsed");return result.files.flatMap(f=>f.findings).find(f=>f.dataFlow?.kdf)?.dataFlow;}
const nodeApp='import {scryptSync} from "node:crypto";import {options} from "./config";scryptSync(password,salt,32,options)';
const pyApp='import hashlib\nfrom config import options\nhashlib.scrypt(password,salt=salt,**options)';
async function main(){
 const common=(source:string,body:string,other="")=>{
  const result=js({"settings.cjs":source,"consumer.js":'const {scryptSync}=require("node:crypto");'+body,"other.js":other});
  assert(result?.kdf,body);
  return result;
 };
 const literal='const N=2**14;module.exports={N,r:8,p:5}';
 const use='const opts=require("./settings.cjs");scryptSync(p,s,32,opts)';
 for(const [source,body] of [
  [literal,use],[literal,'scryptSync(p,s,32,require("./settings.cjs"))'],
  ['exports.settings={N:16384}', 'const {settings:opts}=require("./settings.cjs");scryptSync(p,s,32,opts)'],
  ['module.exports.settings={N:16384}', 'const cfg=require("./settings.cjs");scryptSync(p,s,32,cfg.settings)'],
  ['const settings={N:16384};module.exports={settings}', 'scryptSync(p,s,32,require("./settings.cjs").settings)']
 ]){
  const flow=common(source,body);
  assert.equal(flow.kdf!.parameters.N,16384,body);
  assert(flow.evidence.some(e=>e.path==="settings.cjs"));
  assert(flow.evidence.some(e=>e.kind==="kdf-commonjs-import"));
 }
 for(const other of ['const o=require("./settings.cjs");o.N=2','unknown(require("./settings.cjs"))']){
  assert.equal(common(literal,use,other).kdf!.parameters.N,undefined);
 }
 for(const source of ['module.exports={get N(){return 16384}}','module.exports={N:16384};module.exports.N=2','const module={};module.exports={N:16384}','module.exports=runtime()']){
  assert.equal(common(source,use).kdf!.parameters.N,undefined);
 }
 assert.equal(js({"settings.js":literal,"consumer.ts":use.replace("./settings.cjs","./settings").replace("scryptSync(","require(\"crypto\").scryptSync(")})?.kdf?.parameters.N,16384);
 const factory='module.exports=n=>({N:n,r:8,p:5})';
 const factoryUse='const make=require("./settings.cjs");const settings=make(2**14);scryptSync(p,s,32,settings)';
 for(const [source,body] of [
  [factory,factoryUse],
  ['module.exports=function(n){const local={N:n,r:8,p:5};return local}', 'scryptSync(p,s,32,require("./settings.cjs")(16384))'],
  ['exports.make=n=>({N:n,r:8,p:5})','const {make:build}=require("./settings.cjs");scryptSync(p,s,32,build(16384))'],
  ['function make(n){return {N:n,r:8,p:5}}module.exports={make}', 'const cfg=require("./settings.cjs");scryptSync(p,s,32,cfg.make(16384))'],
  [factory,'function derive(o){scryptSync(p,s,32,o)}const make=require("./settings.cjs");derive(make(16384))']
 ]){
  const flow=common(source,body);
  assert.equal(flow.kdf!.parameters.N,16384,body);
  assert(flow.evidence.some(e=>e.kind==="kdf-factory-return"&&e.path==="settings.cjs"));
  assert(flow.callChains?.some(chain=>chain.some(edge=>edge.functionPath==="settings.cjs")));
 }
 for(const source of ['module.exports=async n=>({N:n})','module.exports=n=>({get N(){return n}})',
  'const shared={N:16384};module.exports=()=>shared','module.exports=function(n){const o={N:n};o.N=2;return o}',
  'module.exports=function(n){if(flag)return {N:n};return {N:2}}']){
  assert.equal(common(source,factoryUse).kdf!.parameters.N,undefined,source);
 }
 for(const extra of ['settings.N=2','const alias=settings;unknown(alias)','register(make)']){
  assert.equal(common(factory,factoryUse+';'+extra).kdf!.parameters.N,undefined,extra);
 }
 assert.equal(common(factory,factoryUse,'const make=require("./settings.cjs");unknown(make(2))').kdf!.parameters.N,undefined);
 assert.equal(common(factory,factoryUse.replace('2**14','runtime')).kdf!.parameters.N,undefined);
 const known=js({"config.ts":'export const N=2**14;export const options={N,r:8,p:5};',"app.ts":nodeApp});
 assert.equal(known?.kdf?.parameters.N,16384);assert(known.evidence.some(e=>e.path==="config.ts"));assert(known.evidence.some(e=>e.path==="app.ts"));
 for(const app of [nodeApp.replace('{options}','{options as settings}').replace(',options)',',settings)'),nodeApp.replace('{options}','* as config').replace(',options)',',config.options)')])assert.equal(js({"config.ts":'export const options={N:16384,r:8,p:5};',"app.ts":app})?.kdf?.parameters.N,16384,app);
 assert.equal(js({"config.ts":'export const options={N:16384};',"barrel.ts":'export {options} from "./config";',"app.ts":nodeApp.replace('./config','./barrel')})?.kdf?.parameters.N,16384);
 assert.equal(js({"config.ts":'export function make(n){return {N:n,r:8,p:5}}',"app.ts":nodeApp.replace('{options}','{make}').replace(',options)',',make(16384))')})?.kdf?.parameters.N,16384);
 assert.equal(js({"helper.ts":'import {scryptSync} from "node:crypto";export function derive(settings){scryptSync(password,salt,32,settings)}',"app.ts":'import {derive} from "./helper";const options={N:16384};derive(options)'})?.kdf?.parameters.N,16384);
 assert.equal(js({"config.ts":'export function make(n){return {N:n,r:8}}',"helper.ts":'import {scryptSync} from "node:crypto";export function derive(settings){scryptSync(password,salt,32,{...settings,p:5})}',"app.ts":'import {make} from "./config";import {derive} from "./helper";derive(make(16384))'})?.kdf?.parameters.N,16384);
 assert.equal(js({"config.js":'export const options={N:16384,r:8,p:5};',"app.js":nodeApp})?.kdf?.parameters.N,16384);
 for(const files of [
 {"config.ts":'export function make(){return {N:16384}}',"app.ts":nodeApp.replace('{options}','{make}').replace(',options)',',make())'),"other.ts":'import * as config from "./config";unknown(config["make"]());'},
 {"config.ts":'export const options={N:16384};',"app.ts":nodeApp,"other.ts":'import * as config from "./config";config["options"].N=1024;'},
 {"config.ts":'export const options={N:16384};',"app.ts":nodeApp.replace('import {options}','import type {options}')},
 {"config.ts":'export const options={N:16384};',"config.js":'export const options={N:1024};',"app.ts":nodeApp},
 {"config.ts":'export const options={N:16384};options.N=1024;',"app.ts":nodeApp},
 {"config.ts":'export const options={N:16384};',"app.ts":nodeApp+';options.N=1024;'},
 {"config.ts":'export const options={N:16384};',"app.ts":nodeApp,"other.ts":'import {options as alias} from "./config";unknown(alias);'},
 {"config.ts":'export function make(){return {N:16384}}',"app.ts":nodeApp.replace('{options}','{make}').replace(',options)',',make())'),"other.ts":'import {make} from "./config";unknown(make());'},
 {"app.ts":nodeApp},
 {"config.ts":'import "./app";export const options={N:16384};',"app.ts":nodeApp},
 ] as Record<string,string>[])assert.equal(js(files)?.kdf?.parameters.N,undefined,JSON.stringify(files));
 const pythonKnown=await py({"config.py":'N=2**14\noptions={"n":N,"r":8,"p":5}',"app.py":pyApp});assert.equal(pythonKnown?.kdf?.parameters.N,16384);assert(pythonKnown.evidence.some(e=>e.path==="config.py"));
 assert.equal((await py({"config.py":'options={"n":16384}',"app.py":pyApp.replace('import options','import options as settings').replace('**options','**settings')}))?.kdf?.parameters.N,16384);
 assert.equal((await py({"config.py":'def make(n):\n return {"n":n,"r":8,"p":5}',"app.py":pyApp.replace('import options','import make').replace('**options','**make(16384)')}))?.kdf?.parameters.N,16384);
 assert.equal((await py({"helper.py":'import hashlib\ndef derive(settings):\n hashlib.scrypt(password,salt=salt,**settings)',"app.py":'from helper import derive\noptions={"n":16384}\nderive(options)'}))?.kdf?.parameters.N,16384);
 assert.equal((await py({"config.py":'options={"n":16384}',"app.py":'import hashlib\nimport config\nhashlib.scrypt(password,salt=salt,**config.options)'}))?.kdf?.parameters.N,16384);
 assert.equal((await py({"config.py":'options={"n":16384}',"barrel.py":'from config import options',"app.py":pyApp.replace('from config','from barrel')}))?.kdf?.parameters.N,16384);
 assert.equal((await py({"config.py":'def make(n):\n return {"n":n,"r":8}',"helper.py":'import hashlib\ndef derive(settings):\n hashlib.scrypt(password,salt=salt,**{**settings,"p":5})',"app.py":'from config import make\nfrom helper import derive\nderive(make(16384))'}))?.kdf?.parameters.N,16384);
 assert.equal((await py({"pkg/config.py":'options={"n":16384}',"pkg/__init__.py":'from .config import options',"app.py":'import hashlib\nfrom pkg import options\nhashlib.scrypt(password,salt=salt,**options)'}))?.kdf?.parameters.N,16384);
 for(const files of [
 {"config.py":'options={"n":16384}',"app.py":'import hashlib\nimport config\nhashlib.scrypt(password,salt=salt,**config.options)\nunknown(config)'},
 {"config.py":'options={"n":16384}\noptions["n"]=1024',"app.py":pyApp},
 {"config.py":'options={"n":16384}',"app.py":pyApp+'\noptions["n"]=1024'},
 {"config.py":'options={"n":16384}',"app.py":pyApp,"other.py":'from config import options as alias\nunknown(alias)'},
 {"config.py":'def make():\n return {"n":16384}',"app.py":pyApp.replace('import options','import make').replace('**options','**make()'),"other.py":'from config import make\nunknown(make())'},
 {"app.py":pyApp},
 {"config.py":'import app\noptions={"n":16384}',"app.py":pyApp},
 ] as Record<string,string>[])assert.equal((await py(files))?.kdf?.parameters.N,undefined,JSON.stringify(files));
 const directory="tests/kdf-module-development/";
 const load=(extension:string)=>Object.fromEntries(["config","helper","app"].map(name=>[name+extension,readFileSync(directory+name+extension,"utf8")]));
 const developmentJs=js(load(".ts")),developmentPy=await py(load(".py"));
 for(const result of [developmentJs,developmentPy]){assert.equal(result?.kdf?.parameters.N,16384);assert.equal(result.kdf!.parameters.r,8);assert.equal(result.kdf!.parameters.p,5);assert.equal(result.kdf!.passwordStorage,"unknown");assert(result.evidence.some(e=>e.path?.startsWith("config.")));assert(result.evidence.some(e=>e.path?.startsWith("app.")));}
 console.log("Cross-module KDF regressions passed: captured mappings/factories, aliases, re-exports, helper inputs, provenance, mutation/escape in another importer and unavailable modules.");
}
main().catch(error=>{console.error(error);process.exitCode=1;});
