// Explicit opt-in scanner-owned JSON stdin entrypoint. No target path reads.
const argv=process.argv.slice(2);const redact=argv.length===1&&argv[0]==='--redact';
const output=x=>{process.stdout.write(JSON.stringify(x)+'\n');process.exitCode=x.status==='complete'?0:2;};
const envelope=(status,reason)=>({version:1,status,reasonCodes:[reason],facts:[],files:[],readiness:null,score:null,deploymentEvidence:'not-collected'});
if(argv.length&&!redact)output(envelope('rejected','invalid-arguments'));
else{
 try{
  const max=2300000,parts=[];let size=0,overflow=false;
  for await(const part of process.stdin){size+=part.length;if(size>max){overflow=true;break;}parts.push(part);}
  if(overflow)output(envelope('rejected','request-budget'));
  else{
   let payload;try{
     const source=new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(parts));
     const {parseStrictJson}=await import('../src/lib/typescript-virtual-project.mjs');
     payload=parseStrictJson(source);
    }catch(e){output(e?.code==='ERR_MODULE_NOT_FOUND'?envelope('unavailable','parser-unavailable'):envelope('rejected','invalid-json'));}
   if(payload!==undefined){
    let analyze;try{({analyzeJavaScriptFrameworks:analyze}=await import('../src/lib/js-framework-inventory.mjs'));}catch{output(envelope('unavailable','parser-unavailable'));}
    if(analyze){
     const result=analyze(payload);
     if(!redact)output(result);
     else{
      // Restricted profile exposes only closed aggregate counts, not
      // coordinates, source digests, per-file identities, or raw details.
      const counts=new Map();for(const row of result.facts)counts.set(row.role,(counts.get(row.role)||0)+1);
      output({version:result.version,status:result.status,reasonCodes:result.reasonCodes,profile:'restricted',counts:[...counts].sort(([a],[b])=>a.localeCompare(b)).map(([role,count])=>({role,count})),readiness:null,score:null,deploymentEvidence:'not-collected'});
     }
    }
   }
  }
 }catch{output(envelope('rejected','safe-parser-error'));}
}
