// Static, unverified internal module/constructor/receiver provenance review.
// Reads approved source bytes only; never executes target or authenticates
// privileged Node internalBinding from an unbound identifier.
import ts from 'typescript';
import {readFileSync,writeFileSync} from 'node:fs';
import {resolve} from 'node:path';
import {createHash} from 'node:crypto';
const [handoff,out]=process.argv.slice(2);if(!handoff||!out)throw Error('usage: jsproof-privileged-audit.mjs HANDOFF NEW_JSONL');
const need=(x,m)=>{if(!x)throw Error(m)},sha=x=>createHash('sha256').update(x).digest('hex');
const files=new Map(JSON.parse(readFileSync(resolve(handoff,'expansion.json'),'utf8')).map(f=>[f.id,f]));
const labels=readFileSync(resolve(handoff,'history/detail-v3-labels.jsonl'),'utf8').trim().split(/\r?\n/).map(JSON.parse)
 .filter(l=>l.inclusion==='eligible'&&l.provider==='node:internalBinding/crypto');
need(labels.length===24&&labels.filter(l=>l.evidenceTier==='bound-static').length===23,'privileged labels');
function make(source,file){
 const sf=ts.createSourceFile(file,source,ts.ScriptTarget.Latest,true,ts.ScriptKind.JS);need(!sf.parseDiagnostics.length,'parse error');
 const opts={allowJs:true,checkJs:true,noLib:true,noResolve:true,target:ts.ScriptTarget.Latest};
 const host={...ts.createCompilerHost(opts),getSourceFile:n=>n===file?sf:undefined,fileExists:n=>n===file,readFile:n=>n===file?source:undefined,getDefaultLibFileName:()=>'',writeFile:()=>{}};
 const checker=ts.createProgram([file],opts,host).getTypeChecker(),nodes=[],cp=[];let i=0,k=0;
 for(const c of source){cp[i]=k;i+=c.length;cp[i]=++k;}
 const span=n=>[cp[n.getStart(sf)],cp[n.getEnd()]],sym=n=>checker.getSymbolAtLocation(n);
 function visit(n){nodes.push(n);ts.forEachChild(n,visit)}visit(sf);
 const enclosing=(n,p)=>{while(n&&!p(n))n=n.parent;return n};
 const one=n=>{const d=sym(n)?.declarations??[];need(d.length===1,'ambiguous declaration');return d[0]};
 const binding=nodes.filter(n=>ts.isCallExpression(n)&&ts.isIdentifier(n.expression)&&n.expression.text==='internalBinding'&&n.arguments.length===1&&ts.isStringLiteral(n.arguments[0])&&n.arguments[0].text==='crypto');
 return {sf,nodes,span,sym,enclosing,one,binding};
}
function constructorProof(n,p,request){
 need(ts.isNewExpression(n)&&ts.isIdentifier(n.expression),'constructor selector');
 const d=p.one(n.expression);need(ts.isBindingElement(d)&&ts.isObjectBindingPattern(d.parent)&&ts.isVariableDeclaration(d.parent.parent)&&d.parent.parent.initializer===request,'literal destructure binding');
 return {constructorSpan:p.span(n),bindingSpan:p.span(d),localName:d.name.text,requestedExport:(d.propertyName??d.name).text};
}
function helperProof(n,p,request){
 need(ts.isCallExpression(n)&&ts.isIdentifier(n.expression),'local wrapper call');
 const d=p.one(n.expression);need(ts.isFunctionDeclaration(d)&&d.body?.statements.length===1&&ts.isReturnStatement(d.body.statements[0])&&ts.isNewExpression(d.body.statements[0].expression),'single-return local constructor wrapper');
 return {helperDefinitionSpan:p.span(d),helperCallSpan:p.span(n),...constructorProof(d.body.statements[0].expression,p,request)};
}
const rows=[];
for(const fid of [...new Set(labels.map(l=>l.file))]){
 const f=files.get(fid);const b=readFileSync(resolve(handoff,f.path));need(sha(b)===f.sha256,'source hash');
 const p=make(b.toString('utf8'),fid+'.js');need(p.binding.length===1,'unique internalBinding literal request');const request=p.binding[0],decls=p.sym(request.expression)?.declarations??[];
 // Unresolved host use is NOT proof that an authentic host provides it.
 need(decls.length===0,'unexpected locally declared binder');
 for(const l of labels.filter(x=>x.file===fid)){
  const n=p.nodes.find(n=>(ts.isCallExpression(n)||ts.isNewExpression(n))&&p.span(n)[0]===l.start&&p.span(n)[1]===l.end);
  need(n,'exact native syntax');
  let proof,kind;
  if(ts.isNewExpression(n)){kind='literal-destructured-constructor';proof=constructorProof(n,p,request);}
  else if(ts.isIdentifier(n.expression)){kind='local-single-return-constructor-wrapper';proof=helperProof(n,p,request);}
  else if(ts.isPropertyAccessExpression(n.expression)&&ts.isIdentifier(n.expression.expression)){
   const rr=n.expression.expression,d=p.one(rr);need(ts.isVariableDeclaration(d)&&d.initializer&&d.parent.flags&ts.NodeFlags.Const,'local receiver');
   const init=d.initializer;
   kind='const-receiver-from-constructor-or-wrapper';
   proof={receiverDefinitionSpan:p.span(d),receiverInitializerSpan:p.span(init),receiverCallSpan:p.span(n),
    ...(ts.isNewExpression(init)?constructorProof(init,p,request):helperProof(init,p,request))};
   // Writes/escapes to receiver properties may exist (e.g. callback
   // registration); note as source candidates, not runtime/order proof.
   proof.receiverReferenceSpans=p.nodes.filter(x=>ts.isIdentifier(x)&&x!==d.name&&p.sym(x)===p.sym(rr)).map(p.span);
  }else if(ts.isPropertyAccessExpression(n.expression)&&ts.isElementAccessExpression(n.expression.expression)&&n.expression.expression.expression.kind===ts.SyntaxKind.ThisKeyword){
   const rr=n.expression.expression,field=rr.argumentExpression;
   need(ts.isIdentifier(field),'field token');
   const writes=p.nodes.filter(x=>ts.isBinaryExpression(x)&&x.operatorToken.kind===ts.SyntaxKind.EqualsToken&&ts.isElementAccessExpression(x.left)&&x.left.expression.kind===ts.SyntaxKind.ThisKeyword&&ts.isIdentifier(x.left.argumentExpression)&&p.sym(x.left.argumentExpression)===p.sym(field)&&ts.isNewExpression(x.right));
   const hmac=writes.filter(x=>ts.isIdentifier(x.right.expression)&&x.right.expression.text==='_Hmac');need(hmac.length===1,'HMAC field constructor');
   const d=p.enclosing(hmac[0],ts.isFunctionDeclaration);need(d?.name?.text==='Hmac','constructor declaration');
   kind='local-instance-field-origin-candidate';
   proof={fieldWriteSpan:p.span(hmac[0]),constructorFunctionSpan:p.span(d),fieldSelector:p.span(field),receiverCallSpan:p.span(n),...constructorProof(hmac[0].right,p,request),
     note:'Different function/method receiver may be supplied; prototype method invocation and instance identity not authenticated; lexical field candidates only.'};
  }else throw Error('unsupported reviewed node '+l.id);
  const selector=ts.isPropertyAccessExpression(n.expression)?p.span(n.expression.name):p.span(n.expression);
  rows.push({id:l.id,file:fid,sourceSha256:f.sha256,referenceTier:l.evidenceTier,referenceProvider:l.provider,family:l.family,operation:l.operation,
    operationSpan:p.span(n),sourceSelector:selector,referenceSelector:[l.anchorStart,l.anchorEnd],
    binderRequestSpan:p.span(request),binderIdentifierSpan:p.span(request.expression),binderLexicalDeclarations:decls.length,requestedBinding:'crypto',
    syntaxKind:ts.SyntaxKind[n.kind],provenanceKind:kind,...proof,
    authority:'ambient-literal-request-only; no privileged implementation authentication',required:'authenticated Node loader/source binding metadata and separate static evidence contract',runtime:'not-established'});
 }
}
need(rows.length===24,'complete rows');
const synthetic='const {Hmac}=internalBinding("crypto"); new Hmac();';
const fake='function internalBinding(x){return unrelated}; '+synthetic;
const ambient=make(synthetic,'ambient.js'),local=make(fake,'local.js');need(ambient.binding.length===1&&local.binding.length===1,'adverse binder request');
need((ambient.sym(ambient.binding[0].expression)?.declarations??[]).length===0&&(local.sym(local.binding[0].expression)?.declarations??[]).length===1,'adverse binding distinction');
const controls={id:'PRIV-ADVERSE-OWNER',ambientSourceSha256:sha(synthetic),localSourceSha256:sha(fake),ambientDeclarations:0,localDeclarations:1,bothCallSyntaxPresent:true,
  conclusion:'Ambient request can refer to a trusted host or unrelated global in an otherwise identical file; syntax alone cannot distinguish. Explicit fake local declaration disqualifies privilege.'};
rows.push(controls);
writeFileSync(out,rows.map(r=>JSON.stringify(r)).join('\n')+'\n',{flag:'wx'});
console.log(JSON.stringify({rows:24,boundStatic:23,sourceOnly:1,adverseControls:1,sourceReceiptSha256:sha(readFileSync(out)),privilegedAuthentication:'none'}));
