import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {createRequire} from 'node:module';import {resolve} from 'node:path';
const [root,sealPath]=process.argv.slice(2),ts=createRequire(resolve(root,'parser.cjs'))('typescript');
const cs=JSON.parse(readFileSync(sealPath)),hash=x=>createHash('sha256').update(x).digest('hex');
const exact=new Set(),shape=new Map(),bad=[];
for(const c of cs){
 const x=[],y=[];
 for(const [p,s] of Object.entries(c.files).sort()){
  const sf=ts.createSourceFile(p,s,ts.ScriptTarget.Latest,true),a=[],b=[];
  if(sf.parseDiagnostics.length)bad.push([c.id,p,sf.parseDiagnostics.map(d=>d.code)]);
  const visit=n=>{a.push(n.kind);b.push(n.kind);if(ts.isIdentifier(n)||ts.isStringLiteralLike(n)||ts.isNumericLiteral(n))b.push(n.text);ts.forEachChild(n,visit);a.push(")");b.push(")");};
  visit(sf);x.push(a);y.push(b);
 }
 const h=hash(JSON.stringify(x));shape.set(h,(shape.get(h)??[]).concat(c.id));exact.add(hash(JSON.stringify(y)));
}
console.log(JSON.stringify({cases:cs.length,astWithNamesAndConstants:exact.size,abstractKindShapes:shape.size,repeatedAbstractShapes:[...shape.values()].filter(v=>v.length>1).length,maxSharedShape:Math.max(...[...shape.values()].map(x=>x.length)),parseDiagnostics:bad}));
