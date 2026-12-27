#!/usr/bin/env node
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import ts from 'typescript';
import {analyze,cpMap} from './jsbench-source-census.mjs';
const sha=s=>createHash('sha256').update(s).digest('hex');
const tests={};let assertions=0;const test=(id,fn)=>{try{fn();tests[id]='pass';}catch(e){tests[id]='fail';console.error(id,e.message);}};
const eq=(a,b)=>{assert.deepEqual(a,b);assertions++;};
const yes=a=>{assert.ok(a);assertions++;};
function specimen(source,needle,token,opt={}){
 const i=source.indexOf(needle,opt.offset??0), j=i+needle.length,k=i+needle.indexOf(token);
 yes(i>=0&&k>=i);
 const cp=u=>Array.from(source.slice(0,u)).length;
 const entry={id:'S01',path:'expansion/synth/'+(opt.role==='declaration'?'fixture.d.ts':'fixture.js'),sha256:sha(source),repo:'synthetic',role:opt.role??'source'};
 const q={id:'SYNTHETIC-Q',file:'S01',split:'repair',sourceSha256:entry.sha256,start:cp(i),end:cp(j),anchorStart:cp(k),anchorEnd:cp(k+token.length)};
 return analyze(entry,'repair',source,[q]);
}
const imp="import * as c from 'node:crypto';\n";
const H=imp+"function f(data,key){const h=c.createHmac('sha256',key);h.update(data);return h.digest();}";
function proof(src,call,sel,want,opts={}){const row=specimen(src,call,sel,opts).sites[0];eq(row.providerAuthority,want);return row;}
test('direct-node-esm',()=>{const row=proof(H,"c.createHmac('sha256',key)",'createHmac','public-lexical');eq(row.operation,'mac-create');eq(row.authenticatedAuthority,'not-established');});
test('const-receiver-update',()=>{const row=proof(H,'h.update(data)','update','public-const-receiver');eq(row.operation,'mac-update');yes(row.attributeSources.receiver[0]<row.start);});
test('const-receiver-digest',()=>eq(proof(H,'h.digest()','digest','public-const-receiver').role,'finalization'));
test('direct-comparison',()=>eq(proof(imp+'c.timingSafeEqual(a,b)','c.timingSafeEqual(a,b)','timingSafeEqual','public-lexical').role,'comparison'));
test('local-shadow-lookalike',()=>proof(imp+'function f(c){c.timingSafeEqual(a,b)}','c.timingSafeEqual(a,b)','timingSafeEqual','unresolved'));
test('same-surface-wrong-module',()=>proof("import * as c from './lookalike.js'; c.timingSafeEqual(a,b)",'c.timingSafeEqual(a,b)','timingSafeEqual','unresolved'));
test('same-package-spelling-require-not-esm',()=>proof("const c=require('node:crypto'); c.timingSafeEqual(a,b)",'c.timingSafeEqual(a,b)','timingSafeEqual','unresolved'));
test('dynamic-member-withheld',()=>proof(imp+"c['timingSafeEqual'](a,b)","c['timingSafeEqual'](a,b)",'timingSafeEqual','unresolved'));
test('optional-member-withheld',()=>proof(imp+'c?.timingSafeEqual(a,b)','c?.timingSafeEqual(a,b)','timingSafeEqual','unresolved'));
test('receiver-escape-withheld',()=>proof(H.replace('h.update(data);','leak(h);h.update(data);'),'h.digest()','digest','unresolved'));
test('receiver-alias-withheld',()=>proof(H.replace('h.update(data);','const alt=h;alt.update(data);'),'h.digest()','digest','unresolved'));
test('receiver-mutation-withheld',()=>proof(H.replace('h.update(data);','h.digest=other;h.update(data);'),'h.digest()','digest','unresolved'));
test('receiver-mutable-declaration-withheld',()=>proof(H.replace('const h=','let h='),'h.digest()','digest','unresolved'));
test('receiver-capture-withheld',()=>proof(H.replace('h.update(data);','const delayed=()=>h.update(data);'),'h.digest()','digest','unresolved'));
test('receiver-before-declaration-withheld',()=>proof(imp+'function f(){h.digest(); const h=c.createHmac("sha256",key);}','h.digest()','digest','unresolved'));
test('shadowed-ambient-loader',()=>{const row=proof("function f(require){return require('internal/crypto/mac').hmacGenerateKey(a,b,c)}","require('internal/crypto/mac').hmacGenerateKey(a,b,c)",'hmacGenerateKey','unresolved');eq(row.requestKind,'shadowed-loader');eq(row.operation,null);});
test('privileged-request-no-auth',()=>{const row=proof("require('internal/crypto/ml_kem').mlKemEncapsulate(k)","require('internal/crypto/ml_kem').mlKemEncapsulate(k)",'mlKemEncapsulate','unresolved');eq(row.requestedModule,'internal/crypto/ml_kem');eq(row.authenticatedAuthority,'not-established');eq(row.operation,null);});
test('declaration-no-call-proof',()=>{const row=proof(imp+'declare const a: any; c.timingSafeEqual(a,b)','c.timingSafeEqual(a,b)','timingSafeEqual','unresolved',{role:'declaration'});eq(row.operation,null);});
test('parse-limited-no-claim',()=>{const r=specimen(imp+'c.timingSafeEqual(a,b); const z=;','c.timingSafeEqual(a,b)','timingSafeEqual');yes(r.summary.parseErrors>0);eq(r.sites[0].providerAuthority,'unresolved');eq(r.sites[0].operation,null);});
test('nested-selector-distinct',()=>{const r=specimen(imp+'c.timingSafeEqual(f(a),b); c.timingSafeEqual(a,b);','c.timingSafeEqual(a,b)','timingSafeEqual');eq(r.nodes.filter(n=>n.category==='call-or-construction').length,3);eq(r.nodes.filter(n=>n.category==='call-or-construction'&&n.queueIds.length).length,1);eq(r.summary.repeatedSelectorGroups,1);});
test('comment-constant-not-operation',()=>{const r=specimen(imp+'// c.timingSafeEqual(a,b)\nconst t="c.timingSafeEqual(a,b)";\nc.timingSafeEqual(a,b);','c.timingSafeEqual(a,b)','timingSafeEqual');eq(r.sites[0].operation,null);eq(r.nodes.filter(n=>n.category==='call-or-construction').length,1);});
test('astral-crlf-bom-coordinates',()=>{const s='\ufeff// 🧪\r\n'+imp.replace('\n','\r\n')+'c.timingSafeEqual(a,b)';const row=proof(s,'c.timingSafeEqual(a,b)','timingSafeEqual','public-lexical');eq(row.start,[...s.slice(0,s.indexOf('c.timingSafeEqual'))].length);yes(row.exactCallSelector);});
test('invalid-surrogate-boundary',()=>{const m=cpMap('a\ud83e\uddea\r\n');assert.throws(()=>m.toCp(2));assertions++;eq(m.to16(2),3);assert.throws(()=>m.to16(-1));assertions++;});
test('partial-anchor-no-credit',()=>{const r=specimen(imp+'c.timingSafeEqual(a,b)','c.timingSafeEqual','timingSafeEqual');eq(r.sites[0].operation,null);eq(r.sites[0].exactCallSelector,false);});
test('uninvoked-function-not-runtime-evidence',()=>{const row=proof('function never(){'+imp.replace("import * as c from 'node:crypto';\n","const c=require('node:crypto');")+'c.timingSafeEqual(a,b)}','c.timingSafeEqual(a,b)','timingSafeEqual','unresolved');yes(row.missingEvidence.includes('runtime-reachability'));});
const input=process.argv[2],first=process.argv[3];
if(input&&first){
 const readRows=p=>fs.readFileSync(p,'utf8').trim().split(/\r?\n/).map(JSON.parse);
 const entries=JSON.parse(fs.readFileSync(path.join(input,'expansion.json'),'utf8'));
 const census=readRows(path.join(first,'detail-jsbench-source-census.jsonl'));
 const summaries=readRows(path.join(first,'detail-jsbench-source-files.jsonl'));
 const sites=readRows(path.join(first,'detail-jsbench-source-sites.jsonl'));
 test('real-source-independent-ast-census',()=>{
  let total=0;for(const e of entries){if(!/\.(js|ts)$/.test(e.path))continue; const source=fs.readFileSync(path.join(input,e.path),'utf8');
   const file=ts.createSourceFile(e.path,source,ts.ScriptTarget.Latest,true,e.path.endsWith('.d.ts')?ts.ScriptKind.TS:ts.ScriptKind.JS);
   const candidates=[];const pending=[file];while(pending.length){const n=pending.pop();if(ts.isCallExpression(n)||ts.isNewExpression(n)||ts.isTaggedTemplateExpression(n))candidates.push([n.getStart(file),n.end]);ts.forEachChild(n,c=>{pending.push(c);});}
   const spans=candidates.map(([a,b])=>[[...source.slice(0,a)].length,[...source.slice(0,b)].length]).map(JSON.stringify).sort();
   const actual=census.filter(n=>n.file===e.id&&n.category==='call-or-construction').map(n=>JSON.stringify(n.span)).sort();
   eq(spans,actual);total+=spans.length;
  }eq(total,1103);
 });
 test('real-declaration-only-no-invocations',()=>{const d=summaries.filter(r=>r.role==='declaration');eq(d.length,2);yes(d.every(x=>x.calls===0&&x.declarations>0&&x.queue===0));});
 test('real-queue-closed-partition',()=>{eq(sites.length,123);eq(new Set(sites.map(r=>r.id)).size,123);eq(sites.filter(r=>r.exactCallSelector).length,102);});
 test('real-unlisted-call-partition',()=>{eq(census.filter(n=>n.category==='call-or-construction'&&!n.queueIds.length).length,1001);eq(census.filter(n=>n.category==='call-or-construction'&&n.queueIds.length).length,102);});
 test('real-repeated-call-separate-identity',()=>{const calls=census.filter(n=>n.category==='call-or-construction');eq(new Set(calls.map(n=>n.id)).size,calls.length);yes(summaries.reduce((x,y)=>x+y.repeatedSelectorGroups,0)>0);});
 test('real-public-exact-source-proofs',()=>{const p=sites.filter(r=>r.providerAuthority!=='unresolved');eq(p.length,4);yes(p.every(r=>r.exactCallSelector&&r.requestedModule==='node:crypto'&&r.authenticatedAuthority==='not-established'));});
 test('real-no-auth-authority-upgrade',()=>{yes(sites.every(x=>x.authenticatedAuthority==='not-established'&&x.missingEvidence.includes('runtime-reachability')));});
 test('real-admission-six-groups',()=>{const rows=readRows(path.join(first,'detail-jsbench-source-admission.jsonl'));eq(rows.length,31);eq(new Set(rows.map(r=>r.repo)).size,6);yes(rows.every(r=>r.licenseSha256.length===64&&r.blob.length===40));});
}
const pass=Object.values(tests).filter(s=>s==='pass').length; console.log(JSON.stringify({suite:'source-census',checks:pass,total:Object.keys(tests).length,assertions,tests})); if(pass!==Object.keys(tests).length)process.exitCode=1;
