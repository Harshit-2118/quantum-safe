// Independent neutral-coordinate, source-only audit B. No predictions or original labels read.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import assert from 'node:assert/strict';
import ts from 'typescript';

const [rootArg,outArg]=process.argv.slice(2);
assert(rootArg && outArg,'usage HANDOFF OUTDIR');
const root=fs.realpathSync(rootArg),out=path.resolve(outArg);
assert(!out.startsWith(root+path.sep)&&out!==root);
fs.mkdirSync(out,{recursive:true});
const hash=b=>crypto.createHash('sha256').update(b).digest('hex');
function read(rel){
  assert(typeof rel==='string' && !path.isAbsolute(rel));
  const f=path.resolve(root,rel);
  assert(f.startsWith(root+path.sep) && fs.realpathSync(f)===f && fs.statSync(f).isFile() && fs.statSync(f).size<=2e6);
  return fs.readFileSync(f);
}
const manifest=JSON.parse(read('expansion.json')), queue=read('configuration-queue.jsonl').toString().trim().split(/\r?\n/).map(JSON.parse);
assert.equal(manifest.length,31);
assert.equal(queue.length,26);
assert.equal(new Set(queue.map(x=>x.id)).size,26);
const M=new Map(manifest.map(x=>[x.id,x]));
// Human source-review annotations; exact fixture IDs restricted to this audit only.
// Relation and operation describe source syntax, never execution or effective policy.
const manual={
  '0100':['key-constraint','helper-request','sign','relative-import','relative-module-not-admitted','replace relative helper with inert function'],
  '0103':['algorithm-allowlist','helper-request','verify','relative-import','relative-module-not-admitted','return arbitrary collection from replacement helper'],
  '0104':['algorithm-allowlist','membership-check','verify','opaque-derived-receiver','membership-implementation-unresolved','return object with custom membership method'],
  '0106':['key-constraint','helper-request','verify','relative-import','relative-module-not-admitted','replace callback-produced key or helper'],
  '0108':['key-constraint','helper-request','verify','relative-import','relative-module-not-admitted','replace helper with inert same-name function'],
  '0138':['key-algorithm-map','declaration','key-validation','literal-object','dynamic-key-selection','change selected key type or map entry'],
  '0139':['algorithm-curve-map','declaration','key-validation','literal-object','conditional-feature-and-selection','disable feature guard or use other key type'],
  '0140':['algorithm-allowlist','membership-check','key-validation','dynamic-map-lookup','dynamic-key-selection','use object with overridden membership method'],
  '0144':['algorithm-allowlist','declaration','sign','literal-array','later-conditional-mutation','disable conditional feature guard'],
  '0145':['algorithm-allowlist','conditional-mutation','sign','local-literal-array','runtime-feature-flag','set capability predicate false'],
  '0146':['algorithm-allowlist','validator-construction','sign','literal-package-request','package-and-bound-function-unresolved','replace requested module with always-true function'],
  '0152':['key-constraint','helper-request','sign','relative-import','conditional-bypass','enable caller-supplied bypass'],
  '0157':['algorithm-allowlist','declaration','verify','literal-array','later-conditional-mutation','disable conditional feature guard'],
  '0158':['algorithm-allowlist','declaration','verify','literal-array','conditional-key-selection','supply explicit allowlist or alternate key'],
  '0159':['algorithm-allowlist','declaration','verify','literal-array','later-conditional-mutation','disable conditional feature guard'],
  '0160':['algorithm-allowlist','declaration','verify','literal-array','conditional-key-selection','supply explicit allowlist or alternate key'],
  '0161':['algorithm-allowlist','conditional-mutation','verify','local-literal-array','runtime-feature-flag','set capability predicate false'],
  '0162':['algorithm-allowlist','conditional-mutation','verify','local-literal-array','runtime-feature-flag','set capability predicate false'],
  '0168':['algorithm-allowlist','conditional-default','verify','options-assignment','dynamic-key-and-explicit-option','supply explicit algorithms or nonsecret key'],
  '0169':['algorithm-allowlist','conditional-default','verify','options-assignment','dynamic-key-and-explicit-option','supply explicit algorithms or alternate key'],
  '0170':['algorithm-allowlist','conditional-default','verify','options-assignment','dynamic-key-and-explicit-option','supply explicit algorithms or alternate key'],
  '0171':['algorithm-allowlist','conditional-default','verify','options-assignment','dynamic-key-and-explicit-option','supply explicit algorithms or alternate key'],
  '0172':['algorithm-allowlist','membership-check','verify','opaque-options-property','membership-implementation-unresolved','supply object with custom indexOf method'],
  '0173':['key-constraint','helper-request','verify','relative-import','conditional-bypass','enable caller-supplied bypass'],
  '0311':['jwk-constraint','helper-request','key-import','internal-submodule-request','privileged-origin-unverified','replace internal helper with inert same-name function'],
  '0326':['salt-length','conditional-default','sign-or-verify','symbolic-internal-constant','privileged-origin-unverified','explicit salt length or different padding prevents default']
};
const rows=[], summary=[];
for(const file of [...new Set(queue.map(x=>x.file))].sort()){
 const manifestItem=M.get(file),buf=read(manifestItem.path);
 assert.equal(hash(buf),manifestItem.sha256);
 const source=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(buf);
 const cp=[0];for(const ch of source)cp.push(cp.at(-1)+ch.length);
 const u2cp=new Map(cp.map((x,i)=>[x,i]));
 const sf=ts.createSourceFile('admitted.js',source,ts.ScriptTarget.Latest,true,ts.ScriptKind.JS);
 assert.equal(sf.parseDiagnostics.length,0);
 const interval=n=>[u2cp.get(n.getStart(sf)),u2cp.get(n.end)];
 const nodes=[];function visit(n){nodes.push(n);ts.forEachChild(n,visit);}visit(sf);
 for(const q of queue.filter(x=>x.file===file)){
   assert.equal(q.sourceSha256,hash(buf));
   const exact=nodes.filter(n=>interval(n)[0]===q.start&&interval(n)[1]===q.end);
   assert(exact.length,q.id+' exact AST span');
   const anchor=nodes.filter(n=>interval(n)[0]===q.anchorStart&&interval(n)[1]===q.anchorEnd&&n.kind===ts.SyntaxKind.Identifier);
   assert.equal(anchor.length,1,q.id+' exact identifier');
   assert(q.start<=q.anchorStart&&q.anchorEnd<=q.end);
   const node=exact.find(n=>ts.isCallExpression(n)||ts.isVariableStatement(n)||ts.isExpressionStatement(n))??exact[0];
   const incoming=manual[q.id.split('-').at(-1)];
   assert(incoming,q.id);
   const [category,relation,operation,basis,blocker,counterexample]=incoming;
   rows.push({...q,nodeKind:ts.SyntaxKind[node.kind],spanUtf16:[cp[q.start],cp[q.end]],selectorUtf16:[cp[q.anchorStart],cp[q.anchorEnd]],spanUtf8:[Buffer.byteLength(source.slice(0,cp[q.start])),Buffer.byteLength(source.slice(0,cp[q.end]))],selectorUtf8:[Buffer.byteLength(source.slice(0,cp[q.anchorStart])),Buffer.byteLength(source.slice(0,cp[q.anchorEnd]))],category,relation,operation,basis,blocker,counterexample,assertion:'visible-source-syntax-only',runtime:'unavailable',effective:'unavailable',origin:'unverified',callerIdentity:'unavailable'});
 }
 summary.push({file,sourceSha256:hash(buf),nodes:nodes.length,parseDiagnostics:0});
}
rows.sort((a,b)=>a.id.localeCompare(b.id));
const ledger=rows.map(x=>JSON.stringify(x)).join('\n')+'\n';
fs.writeFileSync(path.join(out,'detail-configproof-skeptic-source.jsonl'),ledger,{flag:'wx'});
const seal={ledgerSha256:hash(ledger),queueSha256:hash(read('configuration-queue.jsonl')),manifestSha256:hash(read('expansion.json')),sourceOnly:true,rows:rows.length,repair:rows.filter(x=>x.split==='repair').length,replication:rows.filter(x=>x.split==='replication').length,files:summary};
fs.writeFileSync(path.join(out,'configproof-skeptic-seal.json'),JSON.stringify(seal,null,2)+'\n',{flag:'wx'});
console.log(JSON.stringify(seal));
