/* Approved-source AST triage, not a detector, no labels/predictions or source text emitted. */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import ts from 'typescript';
const [root,out]=process.argv.slice(2);
if(!root||!out) throw new Error('arguments-required');
const read=n=>fs.readFileSync(path.join(root,n));
const hash=b=>crypto.createHash('sha256').update(b).digest('hex');
const files=JSON.parse(read('expansion.json'));
const rows=[];
const summaries=[];
const kindkeys=new Map([
 ['algorithm','algorithm-selector'],['alg','algorithm-selector'],['algorithms','algorithm-allowlist'],
 ['supportedalgs','algorithm-allowlist'],['pub_key_algs','algorithm-allowlist'],['ec_key_algs','algorithm-allowlist'],
 ['rsa_key_algs','algorithm-allowlist'],['hs_algs','algorithm-allowlist'],['allowedalgorithmsforkeys','algorithm-allowlist'],
 ['allowedalgorithms','algorithm-allowlist'],['allowedcurves','curve'],['allowedcurve','curve'],['namedcurve','curve'],
 ['saltlength','salt-length'],['padding','padding'],['dsaencoding','signature-encoding'],
 ['extractable','extractability'],['usages','key-usage'],['usagesset','key-usage'],['hash','hash-selector'],
 ['length','length-selector'],['iterations','iteration-count'],['allowinvalidasymmetrickeytypes','key-type'],
 ['allowinsecurekeysizes','key-length']
]);
const callNames=new Map([
 ['checkkeytypewithjwk','key-type'],['validateasymmetrickey','key-type'],['validatealgorithms','algorithm-allowlist'],
 ['validatejwk','jwk-validation'],['validatealgorithm','algorithm-selector'],['validatekeyusages','key-usage'],
 ['validateusagesnotempty','key-usage'],['validatekmackeylength','key-length'],
 ['normalizealgorithm','algorithm-selector'],['normalizehashname','hash-selector'],['getcryptoalgorithm','algorithm-selector'],
 ['getcryptokeyalgorithm','algorithm-selector'],['getpadding','padding'],['getsaltlength','salt-length'],
 ['getdsasignatureencoding','signature-encoding'],['getintoption','integer-option']
]);
function selector(n) {
 if(ts.isPropertyAccessExpression(n)) return n.name;
 if(ts.isElementAccessExpression(n)) return n.argumentExpression;
 return n;
}
function nodeName(n) {
 if(!n)return '';
 if(ts.isIdentifier(n)||ts.isStringLiteral(n)||ts.isNumericLiteral(n))return n.text.toLowerCase();
 return '';
}
function kind(n) {return kindkeys.get(nodeName(selector(n)))}
for(const f of files.filter(f=>/\.(?:js|mjs|cjs|ts)$/.test(f.path))) {
 const bytes=read(f.path),source=bytes.toString('utf8');
 if(hash(bytes)!==f.sha256)throw new Error('source-digest-mismatch');
 const sf=ts.createSourceFile(f.id+(f.path.endsWith('.ts')?'.ts':'.js'),source,ts.ScriptTarget.Latest,true,
   f.path.endsWith('.ts')?ts.ScriptKind.TS:ts.ScriptKind.JS);
 let count=0,callCount=0,declCount=0,assignmentCount=0,propertyCount=0;
 const cp=i=>Array.from(source.slice(0,i)).length;
 function add(n,sel,relation,category) {
   if(!category||!sel)return;
   const s=n.getStart(sf),e=n.getEnd(),as=sel.getStart(sf),ae=sel.getEnd();
   if(!(s<=as&&as<ae&&ae<=e))throw new Error('selector-containment');
   rows.push({file:f.id,sourceSha256:f.sha256,start:cp(s),end:cp(e),anchorStart:cp(as),anchorEnd:cp(ae),
     relation,category,syntaxKind:ts.SyntaxKind[n.kind],selectorKind:ts.SyntaxKind[sel.kind],triageOnly:true,
     authority:'unresolved',runtimeProven:false,spanUnit:'unicode-codepoint',spanSha256:hash(source.slice(s,e))});
 }
 function walk(n) {
   count++;
   if(ts.isCallExpression(n)||ts.isNewExpression(n)) {
      callCount++;
      const sel=selector(n.expression), name=nodeName(sel);
      const cat=callNames.get(name);
      if(cat&&n.arguments?.length) add(n,sel,'call-candidate',cat);
      if(['has','includes','indexof','splice','push','bind'].includes(name)&&ts.isPropertyAccessExpression(n.expression)) {
        const receiver=n.expression.expression;
        const ck=kind(receiver);
        if(ck&&n.arguments?.length)add(n,sel,'receiver-call-candidate',ck);
      }
   }
   if(ts.isVariableDeclaration(n)) {
      declCount++;
      if(n.initializer&&ts.isIdentifier(n.name)){
         const init=n.initializer;
         const cat=kind(n.name);
         if(cat&&(ts.isArrayLiteralExpression(init)||ts.isObjectLiteralExpression(init)||ts.isCallExpression(init)||ts.isPropertyAccessExpression(init))) {
            add(n,n.name,'declaration-candidate',cat);
         }
      }
   }
   if(ts.isBinaryExpression(n) && n.operatorToken.kind===ts.SyntaxKind.EqualsToken){
      assignmentCount++;
      const cat=kind(n.left);
      if(cat) add(n,selector(n.left),'assignment-candidate',cat);
   }
   if(ts.isPropertyAssignment(n)){
      propertyCount++;
      const cat=kind(n.name);
      if(cat) add(n,n.name,'field-candidate',cat);
   }
   ts.forEachChild(n,walk);
 }
 walk(sf);
 summaries.push({file:f.id,sourceSha256:f.sha256,nodes:count,calls:callCount,declarations:declCount,assignments:assignmentCount,
   propertyAssignments:propertyCount,parseDiagnostics:sf.parseDiagnostics.length,triageCount:rows.filter(r=>r.file===f.id).length});
}
const census={version:1,sourceOnly:true,policy:'syntax-only-triage-not-a-complete-census-not-reference-labels',files:summaries,rows};
fs.writeFileSync(out,JSON.stringify(census)+'\n',{flag:'wx'});
console.log(JSON.stringify({files:summaries.length,rows:rows.length,calls:summaries.reduce((n,r)=>n+r.calls,0),sha256:hash(fs.readFileSync(out))}));
