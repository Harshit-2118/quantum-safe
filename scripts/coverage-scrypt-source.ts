import ts from "typescript";
import type { Finding } from "../src/lib/crypto-rules";
type Name="N"|"cost"|"r"|"blockSize"|"p"|"parallelization";
const names=new Set<string>(["N","cost","r","blockSize","p","parallelization"]);
export type ScryptSourceLiteral={name:Name;literal:number};
/** Closed development witness only: no runtime/effective-policy claim or report field. */
export function scryptSourceLiterals(source:string,file:string,finding:Finding):ScryptSourceLiteral[]{
  const flow=finding.dataFlow;
  if(source.length>180_000||flow?.operation!=="key-derivation"||
    !["node:crypto.scrypt","node:crypto.scryptSync"].includes(flow.resolvedCallee))return [];
  const sf=ts.createSourceFile(file,source,ts.ScriptTarget.Latest,true);
  const stack:ts.Node[]=[sf];let seen=0;
  while(stack.length&&seen++<16_000){
    const n=stack.pop()!;
    if(ts.isCallExpression(n)){
      const pt=sf.getLineAndCharacterOfPosition(n.getStart(sf));
      if(pt.line+1===finding.line&&pt.character+1===finding.column){
        const options=n.arguments[3];
        if(!options||!ts.isObjectLiteralExpression(options)||options.properties.length>32)return [];
        const values=new Map<Name,number>();
        for(const p of options.properties){
          // A trailing opaque property can replace the same named property.
          if(ts.isSpreadAssignment(p)||p.name&&ts.isComputedPropertyName(p.name)){values.clear();continue;}
          if(!p.name||!(ts.isIdentifier(p.name)||ts.isStringLiteral(p.name))||!names.has(p.name.text))continue;
          const key=p.name.text as Name;
          values.delete(key);
          if(!ts.isPropertyAssignment(p)||!ts.isNumericLiteral(p.initializer))continue;
          const value=Number(p.initializer.text);
          if(Number.isSafeInteger(value)&&value>=0&&value<=2**32-1)values.set(key,value);
        }
        return [...values].map(([name,literal])=>({name,literal}));
      }
    }
    ts.forEachChild(n,c=>{stack.push(c);});
  }
  return [];
}
