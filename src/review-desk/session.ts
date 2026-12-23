// No DOM, IO, storage or filename. Each action invalidates previous asynchronous reads.
export type DeskReason = "invalid" | "unsupported" | "too-large" | "empty" | "read-failed" | "multiple";
export type DeskOrigin = "file" | "example";
type Parse<T> = {ok:true;model:T} | {ok:false;reason:DeskReason};
export type DeskState<T> =
  | {kind:"empty"} | {kind:"cleared"} | {kind:"loading"}
  | {kind:"error";reason:DeskReason}
  | {kind:"valid";model:T;origin:DeskOrigin};

export function createDeskSession<T>(
  parse:(bytes:Uint8Array)=>Parse<T>,
  onState:(state:DeskState<T>)=>void,
  maxBytes:number,
) {
  let generation=0;
  let state:DeskState<T>={kind:"empty"};
  function publish(next:DeskState<T>) { state=next; onState(next); }
  function clear() { generation++; publish({kind:"cleared"}); }
  function reject(reason:DeskReason) { generation++; publish({kind:"error",reason}); }
  async function load(size:number,read:()=>Promise<Uint8Array>,origin:DeskOrigin) {
    const token=++generation;
    if (!Number.isSafeInteger(size)||size<0) {publish({kind:"error",reason:"invalid"});return;}
    if (size===0) {publish({kind:"error",reason:"empty"});return;}
    if(size>maxBytes) {publish({kind:"error",reason:"too-large"});return;}
    publish({kind:"loading"});
    let bytes:Uint8Array;
    try { bytes=await read(); }
    catch { if(token===generation) publish({kind:"error",reason:"read-failed"}); return; }
    if(token!==generation) return;
    if(bytes.byteLength!==size) {publish({kind:"error",reason:"read-failed"});return;}
    let result:Parse<T>;
    try {result=parse(bytes);}
    catch {result={ok:false,reason:"invalid"};}
    if(token!==generation) return;
    publish(result.ok ? {kind:"valid",model:result.model,origin} : {kind:"error",reason:result.reason});
  }
  return {getState:()=>state,clear,reject,load};
}
