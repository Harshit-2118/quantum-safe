// Source-only evidence, not scanner or evaluator. Return only allowlisted module specifiers.
import ts from 'typescript';
import fs from 'node:fs';
const input=JSON.parse(fs.readFileSync(0,'utf8'));
const safe=m=>typeof m==='string'&&/^(?:node:)?(?:crypto|util|jws|internal\/crypto\/[a-z_]+)$/.test(m)?m:null;
let output=[];
for(const row of input){
 const file=ts.createSourceFile(row.name,row.source,ts.ScriptTarget.Latest,true);
 const opts={allowJs:true,checkJs:true,noLib:true,noResolve:true,target:ts.ScriptTarget.Latest};
 const host={...ts.createCompilerHost(opts),getSourceFile:n=>n===row.name?file:undefined,fileExists:n=>n===row.name,readFile:n=>n===row.name?row.source:undefined,getDefaultLibFileName:()=>'',writeFile:()=>{}};
 const checker=ts.createProgram([row.name],opts,host).getTypeChecker();
 const points=[];let n=0,i=0;for(const ch of row.source){points[i]=n;i+=ch.length;points[i]=++n;}
 const interval=node=>[points[node.getStart(file)],points[node.getEnd()]];
 const local=n=>checker.getSymbolAtLocation(n)?.declarations??[];
 function req(n){if(n&&ts.isCallExpression(n)&&ts.isIdentifier(n.expression)&&n.expression.text==='require'&&!local(n.expression).length&&n.arguments.length===1&&ts.isStringLiteral(n.arguments[0]))return safe(n.arguments[0].text);return null}
 function origin(n,depth=0){
  if(!n||depth>12)return null;
  if(ts.isPropertyAccessExpression(n))return origin(n.expression,depth+1);
  if(ts.isCallExpression(n)){
   const mod=req(n);if(mod)return {module:mod,kind:'literal-module-request',span:interval(n)};
   const o=origin(n.expression,depth+1);
   return o?{...o,kind:'call-receiver-chain'}:null;
  }
  if(ts.isIdentifier(n)){
   let ds=local(n).filter(d=>!ts.isIdentifier(d));if(ds.length!==1)return null;
   let d=ds[0],p=d;
   while(p&&!ts.isImportDeclaration(p)&&!ts.isVariableDeclaration(p))p=p.parent;
   if(p&&ts.isImportDeclaration(p)&&ts.isStringLiteral(p.moduleSpecifier)){const mod=safe(p.moduleSpecifier.text);return mod?{module:mod,kind:'lexical-import',span:interval(p)}:null;}
   if(p&&ts.isVariableDeclaration(p)&&p.initializer&&(p.parent.flags&ts.NodeFlags.Const)){let o=origin(p.initializer,depth+1);return o?{...o,kind:ts.isBindingElement(d)?'const-destructure':'const-initializer'}:null;}
  }
  return null;
 }
 const nodes=[];
 function visit(n){if(ts.isCallExpression(n)||ts.isNewExpression(n)||ts.isBinaryExpression(n)&&n.operatorToken.kind===ts.SyntaxKind.InstanceOfKeyword){const e=ts.isBinaryExpression(n)?n.right:n.expression;nodes.push({span:interval(n),selector:interval(e),kind:ts.SyntaxKind[n.kind],origin:origin(e)});}
 ts.forEachChild(n,visit);}
 visit(file);output.push({id:row.id,diagnostics:file.parseDiagnostics.length,nodes});
}
console.log(JSON.stringify(output));
