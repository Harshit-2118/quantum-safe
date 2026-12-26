// Source-only audit of four exposed development reference sites. No predictions;
// no target module loading or execution. Paths from manifest are admitted only.
import ts from 'typescript';
import {readFileSync,writeFileSync} from 'node:fs';
import {resolve,relative} from 'node:path';
import {createHash} from 'node:crypto';
const [handoff,out]=process.argv.slice(2);
if(!handoff||!out)throw Error('usage: jsproof-public-audit.mjs HANDOFF NEW_JSONL');
const sha=x=>createHash('sha256').update(x).digest('hex');
const need=(p,m)=>{if(!p)throw Error(m)};
const files=new Map(JSON.parse(readFileSync(resolve(handoff,'expansion.json'),'utf8')).map(x=>[x.id,x]));
const labels=new Map(readFileSync(resolve(handoff,'history/detail-v3-labels.jsonl'),'utf8').trim().split(/\r?\n/).map(x=>{const r=JSON.parse(x);return [r.id,r]}));
function parse(fid){
 const f=files.get(fid);const bytes=readFileSync(resolve(handoff,f.path));need(sha(bytes)===f.sha256,'source digest');
 const source=bytes.toString('utf8'),path=fid+'.js',sf=ts.createSourceFile(path,source,ts.ScriptTarget.Latest,true,ts.ScriptKind.JS);
 need(!sf.parseDiagnostics.length,'parse');
 const opts={allowJs:true,checkJs:true,noLib:true,noResolve:true,target:ts.ScriptTarget.Latest};
 const host={...ts.createCompilerHost(opts),getSourceFile:n=>n===path?sf:undefined,fileExists:n=>n===path,readFile:n=>n===path?source:undefined,getDefaultLibFileName:()=>'',writeFile:()=>{}};
 const checker=ts.createProgram([path],opts,host).getTypeChecker(),cp=[];let i=0,n=0;
 for(const c of source){cp[i]=n;i+=c.length;cp[i]=++n;}
 const span=node=>[cp[node.getStart(sf)],cp[node.getEnd()]];
 const nodes=[];function visit(x){nodes.push(x);ts.forEachChild(x,visit)}visit(sf);
 const symbol=x=>checker.getSymbolAtLocation(x);
 const one=x=>{const d=symbol(x)?.declarations??[];need(d.length===1,'ambiguous lexical symbol');return d[0]};
 const refs=x=>nodes.filter(y=>ts.isIdentifier(y)&&symbol(y)===symbol(x));
 const enclosing=(x,p)=>{while(x&&!p(x))x=x.parent;return x};
 return {f,source,sf,nodes,span,symbol,one,refs,enclosing};
}
const sign=parse('R11'),verify=parse('R12'),helper=parse('R10');
const rs=['V3-R11-0120','V3-R11-0121','V3-R11-0122','V3-R12-0127'];const outRows=[];
const calls=new Map();
for(const id of rs){
 const l=labels.get(id),p=l.file==='R11'?sign:verify;
 const call=p.nodes.find(n=>ts.isCallExpression(n)&&p.span(n)[0]===l.start&&p.span(n)[1]===l.end);
 need(call&&ts.isPropertyAccessExpression(call.expression),'exact operation');
 const property=call.expression,anchor=p.span(property.name);
 need(anchor[0]===l.anchorStart&&anchor[1]===l.anchorEnd,'exact property selector');
 need(ts.isIdentifier(property.expression),'public/receiver lexical base');
 const receiver=property.expression,decl=p.one(receiver);let ns,constructor=null,receiverRefs=null;
 if(ts.isNamespaceImport(decl))ns=decl;
 else{
  need(ts.isVariableDeclaration(decl)&&decl.initializer&&ts.isCallExpression(decl.initializer)&&ts.isPropertyAccessExpression(decl.initializer.expression),'receiver constructor');
  need(decl.parent.flags&ts.NodeFlags.Const,'receiver const');
  constructor=decl.initializer;need(constructor.expression.name.text==='createHmac','receiver factory');
  ns=p.one(constructor.expression.expression);need(ts.isNamespaceImport(ns),'factory namespace');
  receiverRefs=p.refs(receiver).filter(r=>r!==decl.name);
  need(receiverRefs.length===2&&receiverRefs.every(r=>ts.isPropertyAccessExpression(r.parent)&&r.parent.expression===r&&ts.isCallExpression(r.parent.parent)&&r.parent.parent.expression===r.parent),'receiver lifetime');
 }
 const imp=p.enclosing(ns,ts.isImportDeclaration);need(imp&&ts.isStringLiteral(imp.moduleSpecifier)&&imp.moduleSpecifier.text==='node:crypto','explicit public import');
 const namespaceRefs=p.refs(ns.name).filter(r=>r!==ns.name);
 need(namespaceRefs.every(r=>ts.isPropertyAccessExpression(r.parent)&&r.parent.expression===r),'namespace whole escape');
 need(!namespaceRefs.some(r=>ts.isBinaryExpression(r.parent.parent)&&r.parent.parent.left===r.parent),'namespace write');
 const branch=p.enclosing(call,ts.isIfStatement);
 need(branch&&ts.isCallExpression(branch.expression)&&ts.isPropertyAccessExpression(branch.expression.expression)&&branch.expression.expression.name.text==='startsWith'&&ts.isStringLiteral(branch.expression.arguments[0])&&branch.expression.arguments[0].text==='HS','HS branch');
 const row={id,sourceSha256:p.f.sha256,operationSpan:p.span(call),referenceSelector:anchor,wholeCallable:p.span(property),provider:'node:crypto',family:l.family,operation:l.operation,referenceTier:l.evidenceTier,
   importSpan:p.span(imp),importBindingSpan:p.span(ns.name),moduleRequest:'node:crypto',lexicalAuthority:'explicit-public-built-in-request; unique namespace binding',namespaceUseSpans:namespaceRefs.map(p.span),
   conditionSpan:p.span(branch.expression),condition:'HS prefix; not exact selected digest',runtime:'not-established',receiverConstructorSpan:constructor?p.span(constructor):null,receiverDefinitionSpan:constructor?p.span(decl):null,
   receiverReferences:receiverRefs?.map(p.span)??null,algorithmEvidence:null,orderedScope:'source-order only'};
 if(id==='V3-R11-0120'){
  const arg=call.arguments[0];need(ts.isCallExpression(arg)&&ts.isIdentifier(arg.expression),'local digest helper');
  const d=p.one(arg.expression);need(ts.isImportClause(d)&&ts.isStringLiteral(d.parent.moduleSpecifier)&&d.parent.moduleSpecifier.text==='./hmac_digest.js','local digest import');
  const matches=helper.nodes.filter(ts.isCaseClause).map(c=>({conditionSpan:helper.span(c.expression),returnSpan:helper.span(c.statements[0]),selector:ts.isStringLiteral(c.expression)?c.expression.text:null,release:ts.isReturnStatement(c.statements[0])&&ts.isStringLiteral(c.statements[0].expression)?c.statements[0].expression.text:null}));
  need(matches.length===3&&matches.map(x=>x.selector).join(',')==='HS256,HS384,HS512'&&matches.map(x=>x.release).join(',')==='sha256,sha384,sha512','helper closed literal cases');
  need(helper.nodes.some(n=>ts.isDefaultClause(n)&&n.statements.some(ts.isThrowStatement)),'helper throws default');
  row.algorithmEvidence={helperFile:'R10',helperSourceSha256:helper.f.sha256,importSpan:p.span(d.parent),callSpan:p.span(arg),possibleDigests:['SHA-256','SHA-384','SHA-512'],caseSpans:matches.map(({conditionSpan,returnSpan})=>({conditionSpan,returnSpan})),unknownOtherInput:'throw syntax; completion not observed',selectedDigest:'unknown'};
 }
 if(id==='V3-R12-0127'){
  const defs=call.arguments.map(n=>{need(ts.isIdentifier(n),'comparison args');const d=p.one(n);need(ts.isVariableDeclaration(d),'comparison def');return {definition:p.span(d),initializer:p.span(d.initializer),initializerKind:ts.SyntaxKind[d.initializer.kind]}});
  need(defs[0].initializerKind==='Identifier'&&defs[1].initializerKind==='AwaitExpression','comparison value origin');
  row.arguments=defs;row.runtime='actual signature and expected value not established; async wrapper result and comparison success unknown';
 }
 calls.set(id,{p,call,row});outRows.push(row);
}
// Independently confirm the HMAC lifecycle receiver scope and order.
const c0=calls.get(rs[0]),c1=calls.get(rs[1]),c2=calls.get(rs[2]);
need(c0.call.getEnd()<c1.call.getStart(sign.sf)&&c1.call.getEnd()<c2.call.getStart(sign.sf),'source order');
need(c1.row.receiverConstructorSpan.join(',')===c0.row.operationSpan.join(',')&&c2.row.receiverConstructorSpan.join(',')===c0.row.operationSpan.join(','),'constructor linkage');
for(const x of outRows.filter(r=>r.id.startsWith('V3-R11')))x.lifecycleOrder=rs.slice(0,3);
writeFileSync(out,outRows.map(r=>JSON.stringify(r)).join('\n')+'\n',{flag:'wx'});
console.log(JSON.stringify({count:outRows.length,proofSha256:sha(readFileSync(out)),allExactOperationsAndPropertySelectors:true,allExplicitNodeLexicalBindings:true,noRuntimeCredit:true}));
