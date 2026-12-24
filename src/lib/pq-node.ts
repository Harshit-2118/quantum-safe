// Copyright (c) 2026 QuantumSafe Scanner Contributors
// SPDX-License-Identifier: MIT
import {createRequire} from 'node:module';
import path from 'node:path';
import type ts from 'typescript';
import type {PqFact} from './pq-inventory-types';
import {createNodeProjectResolver,validateNodeProjectConfig,type NodeProjectConfig} from './pq-node-roots';
export type {NodeProjectConfig} from './pq-node-roots';

type Input={path:string;source:string;input:number};
type Result={status:'bounded'|'partial'|'failed'|'unsupported'|'unavailable';facts:PqFact[];reasons:string[]};
type Algorithm={family:PqFact['family'];parameter:string};
type F=ts.FunctionDeclaration|ts.FunctionExpression|ts.ArrowFunction;
type V={tag:'unknown'}|{tag:'literal';value:string|null}|{tag:'namespace'}|{tag:'api';name:string}|
  {tag:'key';algorithm:Algorithm;role:'public'|'private'}|{tag:'pair';algorithm:Algorithm}|
  {tag:'object';fields:Map<string,V>;open:boolean}|{tag:'tuple';members:V[]}|{tag:'function';node:F;env:Env;file:File}|
  {tag:'module';file:File};
type Env=Map<ts.Symbol,V>;
type File={input:Input;source:ts.SourceFile;env:Env;exports:Map<string,V>;exportSymbols:Map<string,ts.Symbol>;state:'new'|'busy'|'done';blocked:boolean;cjsValue?:V;format?:'esm'|'cjs'|'mixed'};
const U:V={tag:'unknown'};
const NS:V={tag:'namespace'};
const apis=new Set(['generateKeyPairSync','generateKeyPair','encapsulate','decapsulate','sign','verify','createPublicKey','createPrivateKey']);
const classical=new Set(['rsa','rsa-pss','dsa','dh','ec','ed25519','ed448','x25519','x448']);
const suffix=/\.(?:[cm]?js|jsx|[cm]?ts|tsx)$/i;
const maxFiles=64,maxText=180000,maxTotal=800000,maxNodes=24000,maxFacts=2048,maxDepth=8;
const unknown:Algorithm={family:'generic',parameter:'unknown'};
function identify(s:string|null):Algorithm|undefined {
  if(s===null)return undefined;
  if(/^ml-kem-(512|768|1024)$/.test(s))return {family:'ML-KEM',parameter:s.toUpperCase()};
  if(/^ml-dsa-(44|65|87)$/.test(s))return {family:'ML-DSA',parameter:s.toUpperCase()};
  if(/^slh-dsa-(sha2|shake)-(128|192|256)[fs]$/.test(s))return {family:'SLH-DSA',parameter:s.slice(0,-1).toUpperCase()+s.slice(-1)};
  return undefined;
}
/** Bounded parser-only static source inventory. Never resolves project dependencies from disk. */
export function analyzeNodePq(inputs:Input[],project?:NodeProjectConfig,incomplete=false):Result {
  if(project!==undefined&&!validateNodeProjectConfig(project))return {status:'unsupported',facts:[],reasons:['unsupported-form']};
  if(!inputs.length)return {status:'bounded',facts:[],reasons:[]};
  let t:typeof ts;
  try {t=createRequire(import.meta.url)('typescript') as typeof ts;}
  catch {return {status:'unavailable',facts:[],reasons:['missing-parser']};}
  const facts:PqFact[]=[]; const reasons=new Set<string>();
  const limited=(why:string='unsupported-form')=>reasons.add(why);
  const files=new Map<string,File>();const declarations:string[]=[];
  let total=0,nodes=0,exhausted=false;const ordinals=new Set<number>();
  try {
    for(const input of [...inputs].sort((a,b)=>a.path<b.path?-1:a.path>b.path?1:0)){
      if(files.size>=maxFiles||input.source.length>maxText||total+input.source.length>maxTotal){limited('limit');continue;}
      if(!suffix.test(input.path)||/\.d\.[cm]?ts$/i.test(input.path)){if(project&&/\.d\.[cm]?ts$/i.test(input.path))declarations.push(input.path);limited('unsupported-form');continue;}
      if(!input.path||path.posix.isAbsolute(input.path)||/[\\\0]/.test(input.path)||input.path.split('/').some(x=>!x||x==='.'||x==='..'||x==='node_modules')||files.has(input.path)||
         !Number.isSafeInteger(input.input)||input.input<1||input.input>128||ordinals.has(input.input)){limited('ambiguous-binding');continue;}
      const source=t.createSourceFile(input.path,input.source,t.ScriptTarget.Latest,true);
      const issues=(source as ts.SourceFile & {parseDiagnostics?:readonly ts.Diagnostic[]}).parseDiagnostics;
      if(issues?.length){limited('unsupported-form');continue;}
      // Count syntax nodes before binding; depth is bounded to protect traversal.
      let count=0,overflow=false;
      const pending:ts.Node[]=[source];
      while(pending.length){const n=pending.pop()!; if(++count+nodes>maxNodes){overflow=true;break;} t.forEachChild(n,c=>{pending.push(c);});}
      if(overflow){limited('limit');continue;} nodes+=count;total+=input.source.length;
      const isolated=source as ts.SourceFile & {externalModuleIndicator?:ts.Node|true};
      isolated.externalModuleIndicator ||= true;
      ordinals.add(input.input);files.set(input.path,{input,source,env:new Map(),exports:new Map(),exportSymbols:new Map(),state:'new',blocked:false});
    }
    const nodeResolver=project?createNodeProjectResolver(inputs.filter(i=>suffix.test(i.path)).map(i=>i.path),project,
      incomplete||inputs.length!==files.size+declarations.length):undefined;
    if(nodeResolver&&!nodeResolver.valid)return {status:'unsupported',facts:[],reasons:['ambiguous-binding']};
    const host:ts.CompilerHost={
      getSourceFile:name=>files.get(name)?.source,getDefaultLibFileName:()=>'',writeFile:()=>{},
      getCurrentDirectory:()=>'',getDirectories:()=>[],fileExists:name=>files.has(name),
      readFile:name=>files.get(name)?.source.text,getCanonicalFileName:name=>name,
      useCaseSensitiveFileNames:()=>true,getNewLine:()=>'\n',resolveModuleNames:names=>names.map(()=>undefined),
    };
    const checker=t.createProgram([...files.keys()],{noLib:true,noResolve:true,allowJs:true,module:t.ModuleKind.ESNext,target:t.ScriptTarget.Latest},host).getTypeChecker();
    const sym=(n:ts.Node)=>checker.getSymbolAtLocation(n);
    const unbound=(n:ts.Node)=>!sym(n)?.declarations?.length;
    // TypeScript can synthesize CommonJS symbols for assignment syntax; only
    // actual lexical declarations shadow the unqualified module/exports globals.
    const unboundCjs=(n:ts.Node)=>!sym(n)?.declarations?.some(d=>
      t.isVariableDeclaration(d)||t.isParameter(d)||t.isBindingElement(d)||t.isFunctionDeclaration(d)||
      t.isImportSpecifier(d)||t.isNamespaceImport(d)||t.isImportClause(d)||t.isImportEqualsDeclaration(d)||t.isClassDeclaration(d));
    const imported=(n:ts.Node)=>sym(n)?.declarations?.some(d=>t.isImportSpecifier(d)||t.isNamespaceImport(d)||t.isImportClause(d)||t.isImportEqualsDeclaration(d));
    const at=(file:File,n:ts.Node,operation:PqFact['operation'],state:PqFact['state'],algorithm:Algorithm=unknown,reason:PqFact['reason']='none')=>{
      if(facts.length>=maxFacts){limited('limit');exhausted=true;return;}
      const {line,character}=file.source.getLineAndCharacterOfPosition(n.getStart(file.source));
      const fact:PqFact={input:file.input.input,line:line+1,column:character+1,provider:'node-crypto',provenance:'documented',...algorithm,operation,state,reason};
      facts.push(fact);
    };
    const get=(env:Env,n:ts.Node):V=>{const s=sym(n);return s?env.get(s)||U:U;};
    const set=(env:Env,n:ts.Node,value:V)=>{const s=sym(n);if(s)env.set(s,value);};
    const prop=(v:V,key:string):V=>{
      if(v.tag==='namespace')return apis.has(key)?{tag:'api',name:key}:U;
      if(v.tag==='module'){
        if(v.file.blocked||!v.file.exports.has(key)){limited('ambiguous-binding');return U;}
        return v.file.exports.get(key)||U;
      }
      if(v.tag==='object')return v.fields.get(key)||U;
      if(v.tag==='tuple'&&/^(?:0|[1-9][0-9]?)$/.test(key))return v.members[Number(key)]||U;
      if(v.tag==='pair'&&(key==='publicKey'||key==='privateKey'))return {tag:'key',algorithm:v.algorithm,role:key==='publicKey'?'public':'private'};
      return U;
    };
    const propertyName=(n:ts.PropertyName|undefined):string|undefined=>n&&(t.isIdentifier(n)||t.isStringLiteral(n))?n.text:undefined;
    const strip=(e:ts.Expression):ts.Expression=>{
      while(t.isParenthesizedExpression(e)||t.isAsExpression(e)||t.isTypeAssertionExpression(e)||t.isSatisfiesExpression(e)||t.isNonNullExpression(e))e=e.expression;
      return e;
    };
    // An unresolved call with a newly constructed, literal-only plain
    // object does not escape any previously tracked handle/selector/namespace.
    // Keep the previous conservative invalidation for aliases, unsupported
    // syntax, nested references, and potential PQ configuration selectors.
    // Text here can only withhold an exemption, never create a PQ fact.
    function freshLiteralData(raw:ts.Expression|undefined):boolean{
      if(!raw||t.isSpreadElement(raw))return false;
      let budget=128;
      const selectionName=/^(?:algorithm|alg|name|kem|signature|family|parameter|parameters|variant|scheme|curve|type|mode)$/i;
      const pqToken=/(?:ml[-_]?kem|ml[-_]?dsa|slh[-_]?dsa|kyber|dilithium|sphincs)/i;
      const pure=(input:ts.Expression,depth:number):boolean=>{
        if(--budget<0||depth>4)return false;
        const expr=strip(input);
        if(t.isStringLiteralLike(expr))return expr.text.length<=256&&!pqToken.test(expr.text)&&!identify(expr.text);
        if(t.isNumericLiteral(expr)||t.isBigIntLiteral(expr)||expr.kind===t.SyntaxKind.TrueKeyword||expr.kind===t.SyntaxKind.FalseKeyword||expr.kind===t.SyntaxKind.NullKeyword)return true;
        if(!t.isObjectLiteralExpression(expr)||expr.properties.length>64)return false;
        return expr.properties.every(prop=>{
          if(!t.isPropertyAssignment(prop))return false;
          const name=propertyName(prop.name);
          return name!==undefined&&name.length<=128&&!['__proto__','constructor','prototype'].includes(name)&&!selectionName.test(name)&&!pqToken.test(name)&&pure(prop.initializer,depth+1);
        });
      };
      return t.isObjectLiteralExpression(strip(raw))&&pure(raw,0);
    }
    function escapingAuthority(value:V,arg:ts.Expression|undefined):boolean{
      return (value.tag==='object'&&!freshLiteralData(arg))||['namespace','pair','key','module','tuple'].includes(value.tag);
    }
    function bind(name:ts.BindingName,v:V,env:Env){
      if(t.isIdentifier(name)){set(env,name,v);return;}
      if(t.isObjectBindingPattern(name)){
        for(const e of name.elements){const k=propertyName(e.propertyName|| (t.isIdentifier(e.name)?e.name:undefined));
          bind(e.name,k&&!e.dotDotDotToken&&!e.initializer?prop(v,k):U,env);}
      }else for(const [i,e] of name.elements.entries())if(t.isBindingElement(e))bind(e.name,project&&v.tag==='tuple'&&!e.dotDotDotToken&&!e.initializer?v.members[i]||U:U,env);
    }
    function clear(env:Env){
      // Unknown control flow and escaping receiver objects cannot leave stale authority.
      for(const k of env.keys())env.set(k,U);
    }
    function resolve(file:File,name:string,depth:number):V{
      if(nodeResolver){
        const result=nodeResolver.resolve(file.input.path,name);
        if(result.status!=='resolved'){
          // Unmapped external libraries have no documented local authority.
          if(result.status==='limit')limited('limit');
          else if(['ambiguous','missing','excluded'].includes(result.status))limited('ambiguous-binding');
          else limited('unsupported-form');
          return U;
        }
        if(result.origin==='node-crypto')return NS;
        const target=result.path&&files.get(result.path);
        if(!target){limited('unsupported-form');return U;}
        if(depth>=maxDepth){limited('limit');return U;}
        if(target.state==='busy'){file.blocked=true;target.blocked=true;limited('ambiguous-binding');return U;}
        visitFile(target,depth+1);
        return target.blocked?U:{tag:'module',file:target};
      }
      if(name==='node:crypto'||name==='crypto')return NS;
      if(!name.startsWith('.'))return U;
      if(depth>=maxDepth||name.length>512||/[\\?#%\0]/.test(name)){limited('limit');return U;}
      const base=path.posix.normalize(path.posix.join(path.posix.dirname(file.input.path),name));
      if(base==='..'||base.startsWith('../')||path.posix.isAbsolute(base)){limited('unsupported-form');return U;}
      const extensions=['.js','.jsx','.ts','.tsx','.mjs','.mts','.cjs','.cts'];
      const choices=[base,...extensions.map(e=>base+e),...extensions.map(e=>base+'/index'+e),
        // A source counterpart is only a candidate. Competing outputs stay ambiguous.
        ...(base.endsWith('.mjs')?[base.slice(0,-4)+'.mts']:[]),
        ...(base.endsWith('.cjs')?[base.slice(0,-4)+'.cts']:[]),
        ...(base.endsWith('.js')?[base.slice(0,-3)+'.ts',base.slice(0,-3)+'.tsx']:[])].filter(p=>files.has(p));
      if(choices.length!==1){limited('ambiguous-binding');return U;}
      const target=files.get(choices[0])!;
      if(target.state==='busy'){file.blocked=true;target.blocked=true;limited('ambiguous-binding');return U;}
      visitFile(target,depth+1);
      return target.blocked?U:{tag:'module',file:target};
    }
    function addExport(file:File,name:string,v:V,symbol?:ts.Symbol){
      if(file.exports.has(name)){file.blocked=true;limited('ambiguous-binding');}
      else{file.exports.set(name,v);if(symbol)file.exportSymbols.set(name,symbol);}
    }
    function invoke(v:V,file:File,n:ts.CallExpression,argv:V[],env:Env,depth:number):V{
      if(v.tag==='function'){
        const f=v.node;
        if(depth>=maxDepth||f.parameters.some(p=>p.dotDotDotToken||p.initializer)||!f.body||f.modifiers?.some(m=>m.kind===t.SyntaxKind.AsyncKeyword)){limited('unsupported-form');clear(env);return U;}
        const captured=new Map(v.env),local=new Map(v.env); f.parameters.forEach((p,i)=>bind(p.name,argv[i]||U,local));
        const finish=(out:V):V=>{
          // A helper changing or invalidating captured authority must not leave
          // the caller's old bindings intact.
          for(const [symbol,before] of captured){
            if(local.get(symbol)!==before){
              limited('ambiguous-binding');clear(env);clear(v.env);return U;
            }
          }
          return out;
        };
        if(!t.isBlock(f.body))return finish(expr(f.body,v.file,local,depth+1));
        // Simple straight-line factory/wrapper only. No declaration-only operation.
        if(f.body.statements.some(s=>!t.isVariableStatement(s)&&!t.isReturnStatement(s)&&!(t.isExpressionStatement(s)&&t.isCallExpression(s.expression)))){limited('unsupported-form');clear(env);return U;}
        for(const s of f.body.statements){if(t.isReturnStatement(s))return finish(s.expression?expr(s.expression,v.file,local,depth+1):U);
          stmt(s,v.file,local,depth+1);}
        return finish(U);
      }
      if(v.tag!=='api')return U;
      const op=v.name;
      if(n.questionDotToken||n.arguments.some(t.isSpreadElement)){at(file,n,'unknown','ambiguous',unknown,'unsupported-form');limited();return U;}
      if(op==='generateKeyPairSync'||op==='generateKeyPair'){
        const algorithm=argv[0]?.tag==='literal'?identify(argv[0].value):undefined;
        if(!algorithm){
          // A dynamic argument forwarded through a wrapper lacks caller authority.
          if(argv[0]?.tag==='unknown'&&n.arguments[0]&&t.isIdentifier(n.arguments[0])&&
             sym(n.arguments[0])?.declarations?.some(d=>t.isParameter(d)))limited('ambiguous-binding');
          if(!(argv[0]?.tag==='literal'&&argv[0].value!==null&&classical.has(argv[0].value)))
            at(file,n,'key-generation','operation-unknown',unknown,'unknown-algorithm');
          return U;
        }
        at(file,n,'key-generation','resolved',algorithm);
        // Output encodings may return raw data rather than KeyObject: only known empty options qualify.
        if(op==='generateKeyPairSync'&&(argv.length===1||(argv.length===2&&argv[1].tag==='object'&&!argv[1].open&&argv[1].fields.size===0)))
          return {tag:'pair',algorithm};
        if(project&&op==='generateKeyPair'){
          if(argv.length===3&&argv[1].tag==='object'&&!argv[1].open&&argv[1].fields.size===0&&argv[2].tag==='function'){
            invoke(argv[2],file,n,[U,{tag:'key',algorithm,role:'public'},{tag:'key',algorithm,role:'private'}],env,depth+1);
          }else limited('unsupported-form');
        }
        return U;
      }
      if(op==='createPublicKey'||op==='createPrivateKey'){
        const key=argv[0];
        // Documented public derivation from an already typed KeyObject; no raw key material inspection.
        if(op==='createPublicKey'&&key?.tag==='key'&&key.role==='private'){
          at(file,n,'key-import','resolved',key.algorithm);
          return {tag:'key',algorithm:key.algorithm,role:'public'};
        }
        at(file,n,'key-import','operation-unknown',unknown,'unknown-algorithm');return U;
      }
      if(op==='encapsulate'||op==='decapsulate'){
        const key=argv[0]; const operation=op==='encapsulate'?'encapsulation':'decapsulation';
        if(key?.tag==='key'&&key.algorithm.family==='ML-KEM'&&key.role===(op==='encapsulate'?'public':'private'))
          at(file,n,operation,'resolved',key.algorithm);
        else at(file,n,operation,'operation-unknown',unknown,'unknown-algorithm');
        return U;
      }
      if(op==='sign'||op==='verify'){
        const key=argv[2];
        if(argv[0]?.tag==='literal'&&argv[0].value===null&&key?.tag==='key'&&key.algorithm.family==='ML-DSA'&&(op==='verify'||key.role==='private'))
          at(file,n,op,'resolved',key.algorithm);
        else at(file,n,op,'operation-unknown',unknown,'unknown-algorithm');
      }
      return U;
    }
    let evalCount=0;
    function expr(raw:ts.Expression,file:File,env:Env,depth:number):V{
      if(exhausted||++evalCount>maxNodes*4||depth>maxDepth){limited('limit');exhausted=evalCount>maxNodes*4;return U;}
      const e=strip(raw);
      if(t.isStringLiteral(e)||t.isNoSubstitutionTemplateLiteral(e))return {tag:'literal',value:e.text};
      if(e.kind===t.SyntaxKind.NullKeyword)return {tag:'literal',value:null};
      if(t.isIdentifier(e))return get(env,e);
      if(t.isArrowFunction(e)||t.isFunctionExpression(e))return {tag:'function',node:e,env,file};
      if(t.isPropertyAccessExpression(e)){
        const receiver=expr(e.expression,file,env,depth+1);
        if(e.questionDotToken){if(receiver.tag==='namespace'||receiver.tag==='module'||receiver.tag==='key'){limited();}return U;}
        return prop(receiver,e.name.text);
      }
      if(t.isElementAccessExpression(e)){const receiver=expr(e.expression,file,env,depth+1);const name=expr(e.argumentExpression,file,env,depth+1);
        if(!e.questionDotToken&&name.tag==='literal'&&name.value!==null)return prop(receiver,name.value);
        if(project&&!e.questionDotToken&&receiver.tag==='tuple'&&t.isNumericLiteral(e.argumentExpression))return prop(receiver,e.argumentExpression.text);
        if(receiver.tag==='namespace'||receiver.tag==='module'||receiver.tag==='key')limited('ambiguous-binding');
        return U;}
      if(t.isObjectLiteralExpression(e)){
        const fields=new Map<string,V>();let open=false;
        for(const p of e.properties){
          if(t.isSpreadAssignment(p)){const s=expr(p.expression,file,env,depth+1);
            if(s.tag==='object'&&!s.open)for(const [k,v] of s.fields)fields.set(k,v);
            else {fields.clear();open=true;} continue;}
          if(t.isPropertyAssignment(p)){const key=propertyName(p.name);
            if(key!==undefined&&key!=='__proto__')fields.set(key,expr(p.initializer,file,env,depth+1));
            else {fields.clear();open=true;}continue;}
          if(t.isShorthandPropertyAssignment(p)){const s=checker.getShorthandAssignmentValueSymbol(p);fields.set(p.name.text,s?env.get(s)||U:U);continue;}
          // getters, computed properties, methods: no stored value assumed.
          fields.clear();open=true;
        }
        return {tag:'object',fields,open};
      }
      if(t.isAwaitExpression(e)&&t.isCallExpression(e.expression)&&e.expression.expression.kind===t.SyntaxKind.ImportKeyword&&e.expression.arguments.length===1&&t.isStringLiteral(e.expression.arguments[0])){
        const v=resolve(file,e.expression.arguments[0].text,depth);if(v.tag==='namespace')at(file,e,'reference','import');return v;
      }
      if(t.isCallExpression(e)){
        if(t.isIdentifier(e.expression)&&e.expression.text==='require'&&(project?unboundCjs(e.expression):unbound(e.expression))&&e.arguments.length===1&&t.isStringLiteral(e.arguments[0])){
          const v=resolve(file,e.arguments[0].text,depth);if(v.tag==='namespace')at(file,e,'reference','import');
          if(project&&v.tag==='module'&&(v.file.cjsValue?.tag==='function'||v.file.cjsValue?.tag==='api'))return v.file.cjsValue;
          return v;
        }
        if(e.expression.kind===t.SyntaxKind.ImportKeyword||t.isIdentifier(e.expression)&&e.expression.text==='require'&&(project?unboundCjs(e.expression):unbound(e.expression))){limited();if(project){clear(env);file.blocked=true;}return U;}
        // Direct eval may replace any locally bound authority. Parentheses
        // around the identifier do not make the invocation indirect.
        const callee=strip(e.expression);
        if(t.isIdentifier(callee)&&callee.text==='eval'&&unbound(callee)){
          limited();clear(env);file.blocked=true;return U;
        }
        if(t.isPropertyAccessExpression(e.expression)&&e.expression.name.text==='export'&&!e.expression.questionDotToken&&!e.questionDotToken){
          const receiver=expr(e.expression.expression,file,env,depth+1);
          // JavaScript evaluates arguments after the receiver/member. Visit
          // each argument once for nested operations and authority escape.
          // The already-selected key receiver remains source evidence only.
          const exportArgs=e.arguments.map(argument=>expr(t.isSpreadElement(argument)?argument.expression:argument,file,env,depth+1));
          if(receiver.tag==='key'){
            if(e.arguments.some(t.isSpreadElement)){at(file,e,'key-export','ambiguous',unknown,'unsupported-form');limited();clear(env);}
            else at(file,e,'key-export','resolved',receiver.algorithm);
            return U;
          }
          // An unrelated exporter may capture a tracked argument. Apply the
          // same escape invalidation used for ordinary unresolved calls.
          if(exportArgs.some((a,i)=>escapingAuthority(a,e.arguments[i]))){
            for(const a of exportArgs)if(a.tag==='module')a.file.blocked=true;
            limited('ambiguous-binding');clear(env);
          }
          // Do not evaluate receiver twice if it may contain calls.
          return U;
        }
        const fn=expr(e.expression,file,env,depth+1),args=e.arguments.map(arg=>expr(arg,file,env,depth+1));
        // A provider-shaped call on an unresolved import is not evidence of absence.
        if(fn.tag==='unknown'&&t.isIdentifier(e.expression)&&imported(e.expression)&&
           !sym(e.expression)?.declarations?.some(d=>t.isTypeOnlyImportDeclaration(d))&&
           args.some(a=>a.tag==='literal'&&identify(a.value)))limited('ambiguous-binding');
        const v=invoke(fn,file,e,args,env,depth);
        if(fn.tag==='unknown'&&args.some((a,i)=>escapingAuthority(a,e.arguments[i]))){
          for(const a of args)if(a.tag==='module')a.file.blocked=true;
          limited('ambiguous-binding');clear(env);
        }
        return v;
      }
      if(t.isBinaryExpression(e)&&e.operatorToken.kind>=t.SyntaxKind.FirstAssignment&&e.operatorToken.kind<=t.SyntaxKind.LastAssignment){
        const v=expr(e.right,file,env,depth+1);
        if(t.isIdentifier(e.left)){
          if(project&&imported(e.left)){set(env,e.left,U);file.blocked=true;limited('ambiguous-binding');return U;}
          if(['exports','module','require'].includes(e.left.text)&&unbound(e.left)){file.blocked=true;limited('ambiguous-binding');clear(env);return U;}
          set(env,e.left,e.operatorToken.kind===t.SyntaxKind.EqualsToken?v:U);return v;
        }
        if(t.isPropertyAccessExpression(e.left)||t.isElementAccessExpression(e.left)){
          if(t.isIdentifier(e.left.expression)){const receiver=get(env,e.left.expression);if(receiver.tag==='module')receiver.file.blocked=true;}
          clear(env);file.blocked=true;limited('ambiguous-binding');
        }
        return U;
      }
      if(t.isConditionalExpression(e)){
        const condition=strip(e.condition), a=strip(e.whenTrue), b=strip(e.whenFalse);
        if(condition.kind===t.SyntaxKind.TrueKeyword||condition.kind===t.SyntaxKind.FalseKeyword)
          return expr(condition.kind===t.SyntaxKind.TrueKeyword?a:b,file,env,depth+1);
        // A lexical condition and two literal strings have no modeled
        // mutation. Retain provider authority even if the selector differs.
        if(t.isIdentifier(condition)&&t.isStringLiteralLike(a)&&t.isStringLiteralLike(b)){
          if(a.text===b.text)return {tag:'literal',value:a.text};
          limited('ambiguous-binding');return U;
        }
        limited('ambiguous-binding');clear(env);return U;
      }
      if(t.isArrayLiteralExpression(e)){
        if(project&&e.elements.length<=16&&!e.elements.some(t.isSpreadElement))return {tag:'tuple',members:e.elements.map(x=>t.isOmittedExpression(x)?U:expr(x,file,env,depth+1))};
        if(project)limited('unsupported-form');
        return U;
      }
      if(t.isNewExpression(e)||t.isTaggedTemplateExpression(e)||t.isAwaitExpression(e)){limited();clear(env);return U;}
      return U;
    }
    const hasExport=(n:ts.Node&{modifiers?:readonly ts.ModifierLike[]})=>n.modifiers?.some(m=>m.kind===t.SyntaxKind.ExportKeyword);
    function moduleFormat(file:File,format:'esm'|'cjs'){
      if(!project)return;
      if(file.format&&file.format!==format){file.format='mixed';file.blocked=true;limited('ambiguous-binding');}
      else file.format=format;
    }
    function stmt(s:ts.Statement,file:File,env:Env,depth:number){
      if(exhausted)return;
      if(t.isImportDeclaration(s)&&t.isStringLiteral(s.moduleSpecifier)){
        const c=s.importClause;if(c?.isTypeOnly)return;
        if(c&&!c.name&&c.namedBindings&&t.isNamedImports(c.namedBindings)&&c.namedBindings.elements.every(x=>x.isTypeOnly))return;
        moduleFormat(file,'esm');
        const v=resolve(file,s.moduleSpecifier.text,depth);
        if(v.tag==='namespace')at(file,s,'reference','import');
        if(c?.name)set(env,c.name,v.tag==='module'?prop(v,'default'):v);
        if(c?.namedBindings){const b=c.namedBindings;
          if(t.isNamespaceImport(b))set(env,b.name,v);
          else for(const el of b.elements)if(!el.isTypeOnly)set(env,el.name,prop(v,(el.propertyName||el.name).text));}
        return;
      }
      if(t.isFunctionDeclaration(s)){return;} // hoisted by visitFile; never analyze dormant body
      if(t.isEnumDeclaration(s)){
        // Narrow top-level, non-exported string enum. No checker constant
        // evaluation, numeric reverse maps, computed members, or ambient
        // declarations. Store as the existing mutable object abstraction:
        // arbitrary property writes and escapes defeat the proof.
        const binding=sym(s.name),fields=new Map<string,V>();
        const validFile=/\.(?:[cm]?ts|tsx)$/i.test(file.input.path);
        if(env!==file.env||s.parent!==file.source||!validFile||hasExport(s)||
           binding?.declarations?.length!==1||s.members.length===0||s.members.length>64||
           s.modifiers?.some(m=>m.kind!==t.SyntaxKind.ConstKeyword)){
          limited();clear(env);file.blocked=true;return;
        }
        for(const member of s.members){
          const name=propertyName(member.name),initializer=member.initializer;
          if(!name||['__proto__','constructor','prototype'].includes(name)||fields.has(name)||
             !initializer||!t.isStringLiteralLike(initializer)||initializer.text.length>256){
            limited();clear(env);file.blocked=true;return;
          }
          fields.set(name,{tag:'literal',value:initializer.text});
        }
        // Export lists/defaults and whole-object assignment/escape are not
        // valid evidence of a privately scoped literal enum. Only member reads
        // may refer to this enum, with write-like targets excluded.
        let safe=true;
        const pending:ts.Node[]=[file.source];
        while(pending.length){
          if(++evalCount>maxNodes*4){limited('limit');exhausted=true;safe=false;break;}
          const node=pending.pop()!;
          if(t.isExportSpecifier(node)&&checker.getExportSpecifierLocalTargetSymbol(node)===binding){safe=false;break;}
          if(t.isIdentifier(node)&&node!==s.name&&sym(node)===binding){
            let ref:ts.Node=node;
            while(ref.parent&&t.isExpression(ref.parent)&&strip(ref.parent)===node)ref=ref.parent;
            const access=ref.parent;
            if(!access||!((t.isPropertyAccessExpression(access)||t.isElementAccessExpression(access))&&access.expression===ref)){
              safe=false;break;
            }
            // Any write-like ancestor using this member as its target defeats
            // the literal proof, including destructuring, delete, update,
            // for-of/in, or assertion/parenthesis-wrapped targets.
            let child:ts.Node=access,parent=child.parent;
            while(parent){
              if((t.isBinaryExpression(parent)&&parent.left===child&&parent.operatorToken.kind>=t.SyntaxKind.FirstAssignment&&parent.operatorToken.kind<=t.SyntaxKind.LastAssignment)||
                 (t.isPrefixUnaryExpression(parent)||t.isPostfixUnaryExpression(parent))&&
                    (parent.operator===t.SyntaxKind.PlusPlusToken||parent.operator===t.SyntaxKind.MinusMinusToken)||
                 t.isDeleteExpression(parent)||
                 (t.isForOfStatement(parent)||t.isForInStatement(parent))&&parent.initializer===child){safe=false;break;}
              if(t.isStatement(parent)||t.isFunctionLike(parent))break;
              child=parent;parent=parent.parent;
            }
            if(!safe)break;
          }
          t.forEachChild(node,child=>{pending.push(child);});
        }
        if(!safe){limited('ambiguous-binding');set(env,s.name,U);return;}
        set(env,s.name,{tag:'object',fields,open:false});return;
      }
      if(t.isVariableStatement(s)){
        if(s.modifiers?.some(m=>m.kind===t.SyntaxKind.DeclareKeyword))return;
        for(const d of s.declarationList.declarations){
          const v=d.initializer?expr(d.initializer,file,env,depth+1):U;bind(d.name,v,env);
          if(hasExport(s)&&t.isIdentifier(d.name)&&env===file.env){
            moduleFormat(file,'esm');
            const immutable=Boolean(s.declarationList.flags&t.NodeFlags.Const);
            addExport(file,d.name.text,immutable?v:U,immutable?sym(d.name):undefined);
            if(!immutable)limited('ambiguous-binding');
          }}
        return;
      }
      if(t.isExportDeclaration(s)){
        if(s.isTypeOnly)return;
        if(project&&s.exportClause&&t.isNamedExports(s.exportClause)&&s.exportClause.elements.every(e=>e.isTypeOnly))return;
        moduleFormat(file,'esm');
        if(s.exportClause&&t.isNamespaceExport(s.exportClause)&&s.moduleSpecifier&&t.isStringLiteral(s.moduleSpecifier)){
          const v=resolve(file,s.moduleSpecifier.text,depth);if(v.tag==='namespace')at(file,s,'reference','import');
          addExport(file,s.exportClause.name.text,v);return;
        }
        if(!s.exportClause||!t.isNamedExports(s.exportClause)){limited('unsupported-form');file.blocked=true;return;}
        const from=s.moduleSpecifier&&t.isStringLiteral(s.moduleSpecifier)?resolve(file,s.moduleSpecifier.text,depth):undefined;
        if(project&&from?.tag==='namespace')at(file,s,'reference','import');
        for(const e of s.exportClause.elements)if(!e.isTypeOnly){
          const n=e.propertyName||e.name;
          const local=from?undefined:checker.getExportSpecifierLocalTargetSymbol(e);
          const mutable=local?.declarations?.some(d=>t.isVariableDeclaration(d)&&!(d.parent.flags&t.NodeFlags.Const));
          const v=from?prop(from,n.text):local&&!mutable?env.get(local)||U:U;
          if(mutable)limited('ambiguous-binding');
          addExport(file,e.name.text,v,mutable?undefined:local);}
        return;
      }
      if(t.isExportAssignment(s)){if(!s.isExportEquals){moduleFormat(file,'esm');addExport(file,'default',expr(s.expression,file,env,depth+1));}else {file.blocked=true;limited();}return;}
      if(t.isExpressionStatement(s)){
        const e=s.expression;
        // Narrow CJS module.exports.name / exports.name authority. Shadowed globals rejected.
        if(env===file.env&&t.isBinaryExpression(e)&&e.operatorToken.kind===t.SyntaxKind.EqualsToken&&t.isPropertyAccessExpression(e.left)){
          const lhs=e.left.expression;
          const global=unboundCjs;
          const alias=t.isIdentifier(lhs)&&lhs.text==='exports'&&global(lhs);
          const member=t.isPropertyAccessExpression(lhs)&&lhs.name.text==='exports'&&t.isIdentifier(lhs.expression)&&lhs.expression.text==='module'&&global(lhs.expression);
          if(project&&e.left.name.text==='exports'&&t.isIdentifier(lhs)&&lhs.text==='module'&&global(lhs)){
            moduleFormat(file,'cjs');
            if(file.cjsValue||file.exports.size){file.blocked=true;limited('ambiguous-binding');return;}
            const value=expr(e.right,file,env,depth+1);file.cjsValue=value;
            if(value.tag==='object'&&!value.open){for(const [k,v] of value.fields)addExport(file,k,v);}
            else if(value.tag==='namespace'){for(const k of apis)addExport(file,k,prop(value,k));}
            else if(value.tag!=='function'&&value.tag!=='api'){file.blocked=true;limited('unsupported-form');}
            return;
          }
          if(alias||member){
            moduleFormat(file,'cjs');
            if(project&&file.cjsValue){file.blocked=true;limited('ambiguous-binding');return;}
            addExport(file,e.left.name.text,expr(e.right,file,env,depth+1));return;
          }
        }
        expr(e,file,env,depth+1);return;
      }
      if(t.isBlock(s)){for(const child of s.statements)stmt(child,file,env,depth+1);return;}
      if(t.isIfStatement(s)){
        if(s.expression.kind===t.SyntaxKind.TrueKeyword){stmt(s.thenStatement,file,env,depth+1);return;}
        if(s.expression.kind===t.SyntaxKind.FalseKeyword){if(s.elseStatement)stmt(s.elseStatement,file,env,depth+1);return;}
        // Only side-effect-free direct scalar or alias assignments participate in branch merges.
        const fork=(body:ts.Statement|undefined,local:Env):boolean=>{
          if(!body)return true;
          if(t.isBlock(body))return body.statements.every(x=>fork(x,local));
          if(!t.isExpressionStatement(body)||!t.isBinaryExpression(body.expression))return false;
          const e=body.expression, rhs=strip(e.right);
          if(e.operatorToken.kind!==t.SyntaxKind.EqualsToken||!t.isIdentifier(e.left)||
             !(t.isIdentifier(rhs)||t.isStringLiteral(rhs)||rhs.kind===t.SyntaxKind.NullKeyword))return false;
          set(local,e.left,expr(rhs,file,local,depth+1));return true;
        };
        const safeCondition=t.isIdentifier(s.expression);
        const a=new Map(env),b=new Map(env);
        if(!safeCondition||!fork(s.thenStatement,a)||!fork(s.elseStatement,b)){limited('ambiguous-binding');if(project&&env===file.env)file.blocked=true;clear(env);return;}
        for(const key of new Set([...a.keys(),...b.keys()])){
          const x=a.get(key)||U,y=b.get(key)||U;
          if(x===y||x.tag==='literal'&&y.tag==='literal'&&x.value===y.value)env.set(key,x);
          else{env.set(key,U);limited('ambiguous-binding');}
        }
        return;
      }
      if(t.isEmptyStatement(s)||t.isInterfaceDeclaration(s)||t.isTypeAliasDeclaration(s))return;
      limited();if(project&&env===file.env)file.blocked=true;clear(env);
    }
    function visitFile(file:File,depth:number){
      if(file.state==='done')return;
      if(depth>maxDepth||file.state==='busy'){file.blocked=true;limited('limit');return;}
      file.state='busy';
      for(const s of file.source.statements)if(t.isFunctionDeclaration(s)&&s.body){
        const v:V={tag:'function',node:s,env:file.env,file};
        const defaultExport=Boolean(s.modifiers?.some(m=>m.kind===t.SyntaxKind.DefaultKeyword));
        if(s.name)set(file.env,s.name,v);
        if(hasExport(s)&&(s.name||project&&defaultExport)){
          moduleFormat(file,'esm');addExport(file,defaultExport?'default':s.name!.text,v,s.name?sym(s.name):undefined);
        }
      }
      for(const s of file.source.statements)stmt(s,file,file.env,depth);
      for(const [name,symbol] of file.exportSymbols)file.exports.set(name,file.env.get(symbol)||U);
      file.state='done';
    }
    for(const file of files.values())visitFile(file,0);
    // Multiple calls to a helper may share coordinates. Preserve distinct algorithm/operation categories
    // but never duplicate an identical observation at one syntactic site.
    const groups=new Map<string,PqFact[]>();
    for(const f of facts){const k=[f.input,f.line,f.column,f.operation].join(':');const group=groups.get(k)||[];group.push(f);groups.set(k,group);}
    const collapsed:PqFact[]=[];
    for(const group of groups.values()){
      const distinct=[...new Map(group.map(f=>[JSON.stringify(f),f])).values()];
      if(distinct.length===1)collapsed.push(distinct[0]);
      else {const first=distinct[0];limited('ambiguous-binding');collapsed.push({...first,family:'generic',parameter:'unknown',state:'ambiguous',reason:'ambiguous-binding'});}
    }
    const unique=collapsed.sort((a,b)=>a.input-b.input||a.line-b.line||a.column-b.column||(JSON.stringify(a)<JSON.stringify(b)?-1:JSON.stringify(a)>JSON.stringify(b)?1:0));
    return {status:reasons.size?'partial':'bounded',facts:unique,reasons:[...reasons].sort()};
  }catch{return {status:'failed',facts:[],reasons:['unsupported-form']};}
}
