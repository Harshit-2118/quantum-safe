import ts from 'typescript';
import fs from 'node:fs';
const rows=JSON.parse(fs.readFileSync(0,'utf8'));
const out=[];
for(const row of rows){
  const file=ts.createSourceFile(row.name,row.source,ts.ScriptTarget.Latest,true);
  const point=Array(row.source.length+1);let n=0,i=0;
  for(const ch of row.source){point[i]=n;i+=ch.length;point[i]=++n;}
  const nodes=[];
  function walk(node){
    const a=point[node.getStart(file)],b=point[node.getEnd()];
    if(a!==undefined&&b!==undefined&&a<b)
      nodes.push([a,b,ts.SyntaxKind[node.kind]]);
    ts.forEachChild(node,walk);
  }
  walk(file);
  out.push({id:row.id,diagnostics:file.parseDiagnostics.length,nodes});
}
console.log(JSON.stringify(out));
