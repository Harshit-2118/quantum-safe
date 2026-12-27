/** Independent, source-first geometry and baseline negative controls. */
import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import ts from 'typescript';
import {scanRecoveryJavaScript as scan} from '../src/lib/recovery-javascript.mjs';
const [root,seal]=process.argv.slice(2);
const results=[];
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const test=(id,fn)=>{try{fn();results.push({id,status:'pass'});}catch(e){results.push({id,status:'fail',reason:String(e.message).slice(0,120)});}};
const files=new Map(JSON.parse(fs.readFileSync(path.join(root,'expansion.json'),'utf8')).map(x=>[x.id,x]));
const sealed=fs.readFileSync(seal);
test('source-seal',()=>assert.equal(sha(sealed),'7b101257b52903e4f25e7605ad804b20f91097b2a9ff7ecbfd40cf7633bd6487'));
const q=sealed.toString('utf8').trim().split('\n').map(JSON.parse);
const trees=new Map();
for(const r of q){
 if(!trees.has(r.file)){
  const f=files.get(r.file);
  const raw=fs.readFileSync(path.join(root,f.path)),s=raw.toString('utf8');
  const sf=ts.createSourceFile(f.id+'.js',s,ts.ScriptTarget.Latest,true,ts.ScriptKind.JS);
  const cp=i=>Array.from(s.slice(0,i)).length;
  const spans=[];
  function walk(n){
   const sel=ts.isCallExpression(n)?(ts.isPropertyAccessExpression(n.expression)?n.expression.name:n.expression):
    ts.isVariableStatement(n)&&n.declarationList.declarations.length===1?n.declarationList.declarations[0].name:
    ts.isBinaryExpression(n)&&n.operatorToken.kind===ts.SyntaxKind.EqualsToken?(ts.isPropertyAccessExpression(n.left)?n.left.name:n.left):
    ts.isExpressionStatement(n)&&ts.isBinaryExpression(n.expression)&&n.expression.operatorToken.kind===ts.SyntaxKind.EqualsToken?
       (ts.isPropertyAccessExpression(n.expression.left)?n.expression.left.name:n.expression.left):null;
   if(sel)spans.push({start:cp(n.getStart(sf)),end:cp(n.getEnd()),anchorStart:cp(sel.getStart(sf)),anchorEnd:cp(sel.getEnd()),kind:ts.SyntaxKind[n.kind]});
   ts.forEachChild(n,walk);
  }
  walk(sf);trees.set(r.file,{f,s,sha256:sha(raw),spans});
 }
 test('source-exact-'+r.id,()=>{
   const t=trees.get(r.file);assert.equal(r.sourceSha256,t.sha256);
   const allowed=r.relation==='declaration'?['VariableStatement','FirstStatement']:
      r.relation==='default-assignment'?['BinaryExpression','ExpressionStatement']:['CallExpression'];
   const exact=t.spans.filter(x=>allowed.includes(x.kind)&&['start','end','anchorStart','anchorEnd'].every(k=>x[k]===r[k]));
   assert.ok(exact.length>=1,'no exact AST geometry');
   assert.equal(sha(Array.from(t.s).slice(r.start,r.end).join('')),r.spanSha256);
   assert.equal(sha(Array.from(t.s).slice(r.anchorStart,r.anchorEnd).join('')),r.selectorSha256);
   assert.equal(r.runtimeProven,false);assert.equal(r.packageAuthenticated,false);
 });
}
function exactFacts(s,needle,mode='isolated'){
 const at=Array.from(s.slice(0,s.indexOf(needle))).length;
 assert.ok(s.includes(needle)); const end=at+Array.from(needle).length;
 const r=scan(s,'javascript',mode==='isolated'?{}:{modulePath:'a.js',moduleSources:new Map([['a.js',s]])});
 return r.facts.filter(f=>f.start===at&&f.end===end&&f.operation==='configuration');
}
const probes=[
 ['declaration-absent',"const supported = ['RS256','ES256']; function f(alg){if(!supported.includes(alg))throw Error();}","const supported = ['RS256','ES256'];",0],
 ['membership-absent',"const supported = ['RS256','ES256']; function f(alg){if(!supported.includes(alg))throw Error();}","supported.includes(alg)",0],
 ['relative-helper-absent',"import {checkKeyTypeWithJwk} from './helper.js'; checkKeyTypeWithJwk(a,k,'sign');","checkKeyTypeWithJwk(a,k,'sign')",0],
 ['external-helper-forwarding-absent',"const includes=require('lodash.includes'); const allowed=['RS256']; const predicate=includes.bind(null,allowed);","includes.bind(null,allowed)",0],
 ['conditional-mutation-absent',"const a=['RS256']; if(flag)a.splice(0,0,'PS256');","a.splice(0,0,'PS256')",0],
 ['conditional-default-absent',"const a=['RS256']; function f(options){if(!options.algorithms)options.algorithms=a;}","options.algorithms=a",0],
 ['privileged-default-absent',"const c=internalBinding('constants').crypto; let saltLength; if(saltLength===undefined)saltLength=c.RSA_PSS_SALTLEN_MAX_SIGN;","saltLength=c.RSA_PSS_SALTLEN_MAX_SIGN",0],
 ['internal-validation-existing',"const {validateJwk}=require('internal/crypto/webcrypto_util'); validateJwk(key,'oct',x,u,'sig');","validateJwk(key,'oct',x,u,'sig')",1],
 ['internal-validation-substitution',"const {validateJwk}=require('fake/crypto/webcrypto_util'); validateJwk(key,'oct',x,u,'sig');","validateJwk(key,'oct',x,u,'sig')",0],
 ['local-lookalike-invalid',"function validateJwk(){}; validateJwk(key,'oct',x,u,'sig');","validateJwk(key,'oct',x,u,'sig')",0],
 ['existing-public-allowlist-outer-call-absent',"const jwt=require('jsonwebtoken'); jwt.verify(t,k,{algorithms:['RS256']});","jwt.verify(t,k,{algorithms:['RS256']})",0],
 ['existing-public-allowlist-inner-array-exact',"const jwt=require('jsonwebtoken'); jwt.verify(t,k,{algorithms:['RS256']});","['RS256']",1],
 ['public-allowlist-unknown-spread',"const jwt=require('jsonwebtoken'); jwt.verify(t,k,{algorithms:['RS256',...unknown]});","jwt.verify(t,k,{algorithms:['RS256',...unknown]})",0],
 ['foreign-public-lookalike',"const jwt=require('fake'); jwt.verify(t,k,{algorithms:['RS256']});","jwt.verify(t,k,{algorithms:['RS256']})",0]
];
for(const [id,s,needle,count] of probes)for(const mode of ['isolated','project']){
 test('baseline-'+mode+'-'+id,()=>{
  const y=exactFacts(s,needle,mode);assert.equal(y.length,count);
  for(const f of y)assert.equal(f.evidenceTier,'source-only');
 });
}
console.log(JSON.stringify({tests:results,pass:results.filter(x=>x.status==='pass').length,total:results.length}));
process.exitCode=results.some(x=>x.status==='fail')?1:0;
