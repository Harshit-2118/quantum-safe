import { strict as assert } from "node:assert";
import { createDeskSession, type DeskState } from "../src/review-desk/session";
type Model={value:number};
const bytes=(value:number)=>new Uint8Array([value]);
let parses=0;
const events:DeskState<Model>[]=[];
const session=createDeskSession<Model>((value)=>{
  parses++;
  if(value[0]===0)return {ok:false,reason:"invalid"};
  if(value[0]===255)return {ok:false,reason:"unsupported"};
  return {ok:true,model:{value:value[0]}};
},state=>events.push(state),3);
const state=()=>session.getState();
const value=()=>{const s=state();return s.kind==="valid"?s.model.value:null;};
let checks=0;
function check(ok:boolean){assert.equal(ok,true);checks++;}
function deferred(){let resolve!:(value:Uint8Array)=>void;const promise=new Promise<Uint8Array>(r=>{resolve=r;});return {promise,resolve};}
async function run(){
 check(state().kind==="empty");
 await session.load(1,async()=>bytes(1),"file");check(value()===1);
 await session.load(1,async()=>bytes(0),"file");check(state().kind==="error"&&value()===null);
 await session.load(1,async()=>bytes(2),"file");check(value()===2);
 const old=deferred(),newer=deferred();
 const a=session.load(1,()=>old.promise,"file"),b=session.load(1,()=>newer.promise,"example");
 check(state().kind==="loading");
 newer.resolve(bytes(3));await b;check(value()===3);
 const last=parses;old.resolve(bytes(4));await a;check(value()===3&&parses===last);
 const stale=deferred();const c=session.load(1,()=>stale.promise,"file");session.clear();
 stale.resolve(bytes(5));await c;check(state().kind==="cleared"&&parses===last);
 let reads=0;
 const read=async()=>{reads++;return bytes(1);};
 await session.load(4,read,"file");check(reads===0&&state().kind==="error");
 await session.load(0,read,"file");check(reads===0&&state().kind==="error");
 await session.load(-1,read,"file");check(reads===0&&state().kind==="error");
 await session.load(1,async()=>{throw Error("secret filename");},"file");
 const err=state();check(err.kind==="error"&&err.reason==="read-failed");
 await session.load(2,read,"file");const short=state();check(short.kind==="error"&&short.reason==="read-failed");
 const d=deferred();const pending=session.load(1,()=>d.promise,"file");
 session.reject("multiple");d.resolve(bytes(7));await pending;const mult=state();check(mult.kind==="error"&&mult.reason==="multiple");
 await session.load(1,async()=>bytes(255),"file");const unsupported=state();check(unsupported.kind==="error"&&unsupported.reason==="unsupported");
 await session.load(1,async()=>bytes(6),"example");check(value()===6);
 await session.load(1,async()=>bytes(6),"example");check(value()===6);
 session.clear();check(value()===null);
 check(!JSON.stringify(events).includes("secret filename"));
 console.log(JSON.stringify({lane:"native Node pure session controller",checks,status:"pass"}));
}
run().catch(()=>{process.exitCode=1;});
