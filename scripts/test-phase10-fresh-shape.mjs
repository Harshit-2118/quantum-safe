/** Parser-only fixture syntax and AST shape audit; no detector predictions. */
import {readFileSync} from 'node:fs';import {createHash} from 'node:crypto';import {createRequire} from 'node:module';import {resolve} from 'node:path';
const [root,fixture]=process.argv.slice(2), ts=createRequire(resolve(root,'parser.cjs'))('typescript'), hash=x=>createHash('sha256').update(x).digest('hex');
const rows=JSON.parse(readFileSync(fixture)),lexical=new Set(),abstract=new Map(),bad=[];
for(const r of rows){
 const le=[],ab=[];
 for(const [p,s] of Object.entries(r.files).sort(([a],[b])=>a.localeCompare(b))){
  if(hash(s)!==r.hashes[p])throw Error('bad source digest');
  const sf=ts.createSourceFile(p,s,ts.ScriptTarget.Latest,true),a=[],b=[];
  if(sf.parseDiagnostics.length)bad.push({id:r.id,path:p,diagnostics:sf.parseDiagnostics.map(x=>x.code)});
  function walk(n){a.push(n.kind);b.push(n.kind);if(ts.isIdentifier(n)||ts.isStringLiteralLike(n)||ts.isNumericLiteral(n))a.push(n.text);ts.forEachChild(n,walk);a.push(')');b.push(')');}
  walk(sf);le.push(a);ab.push(b);
 }
 lexical.add(hash(JSON.stringify(le)));const k=hash(JSON.stringify(ab));abstract.set(k,(abstract.get(k)||0)+1);
}
console.log(JSON.stringify({cases:rows.length,lexicalAstIdentities:lexical.size,abstractAstShapes:abstract.size,maxSharedAbstractShape:Math.max(...abstract.values()),parseDiagnostics:bad}));
if(bad.length||lexical.size!==rows.length)process.exitCode=1;
