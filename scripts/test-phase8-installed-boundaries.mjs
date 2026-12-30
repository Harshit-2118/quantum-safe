import assert from 'node:assert/strict';
import {annotateJavaScriptProject} from '../src/lib/javascript-project.ts';
import {scanRecoveryJavaScript} from '../src/lib/recovery-javascript.mjs';
import {analyzeJavaScriptFrameworks} from '../src/lib/js-framework-inventory.mjs';
import {readCanonicalJavascriptHmac} from '../src/lib/hmac-source-evidence.ts';

let checks=0;
for(const ext of ['js','ts']){
  const prefix="import {createHmac as mac,createHash as hash} from 'node:crypto';";
  for(const [body,expected] of [
    ["mac('sha384', k)",true],
    ["let op=mac;op=mac;op('sha384',k);const copy=op;copy('sha256',k);op=hash",true],
    ["let op=mac;op=mac;op('sha384',k);const copy=op;expose(copy);op=hash",false],
    ["let op=mac;if(flag)op=hash;op('sha384',k)",false],
    ["let op=mac;op=hash;op('sha384',k)",false],
    ["mac(runtime,k)",false],["hash('sha384')",false],
    ["function hide(mac){mac('sha384',k)}",false],
  ]){
    const [file]=annotateJavaScriptProject([{path:'entry.'+ext,source:prefix+body,findings:[]}]).files;
    assert.equal(file.status,'parsed');
    const matches=file.findings.filter(f=>f.rule.name==='HMAC-SHA384');
    assert.equal(matches.length,Number(expected),body);
    if(expected){
      const claim=readCanonicalJavascriptHmac({...matches[0],sourceContext:{kind:'resolved-call'}});
      assert.deepEqual(claim,{family:'HMAC-SHA384',role:'mac',keyEvidence:'unknown'});
    }
    checks++;
  }
  const header="import jws from 'jws';const header={alg:'HS512'};";
  for(const [change,expected] of [['',true],['header.alg=runtime;',false],['expose(header);',false],['const alias=header;',false],['export {header};',false]]){
    const result=scanRecoveryJavaScript(header+change+'jws.sign({header,payload:p,secret:k})',ext==='js'?'javascript':'typescript');
    assert.equal(result.status,'parsed');
    assert.equal(result.facts.some(f=>f.family==='HMAC-SHA512'),expected,change);
    checks++;
  }
  for(const [owner,call,path,expected] of [
    ['next/server','R.redirect(r.url)','src/middleware',true],
    ['foreign','R.redirect(r.url)','middleware',false],
    ['next/server','R.redirect(r.url)','helper',false],
    ['next/server','R.redirect?.(r.url)','middleware',false],
    ['next/server','other.redirect(r.url)','middleware',false],
  ]){
    const source="import {NextResponse as R} from '"+owner+"';export const middleware=r=>"+call;
    const result=analyzeJavaScriptFrameworks({version:2,files:[{path:path+'.'+ext,source}]});
    assert.equal(result.facts.some(f=>f.role==='next:middleware-redirect-declaration'),expected,source);
    checks++;
  }
}
console.log(JSON.stringify({checks}));
