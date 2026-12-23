// Copyright (c) 2026 QuantumSafe Scanner Contributors
// SPDX-License-Identifier: MIT
import ts from 'typescript';
import { canonicalTlsPath, type TlsProjectGraph } from './tls-project-graph';

type Client = 'node.tls.connect' | 'node.https.request' | 'node.https.get';
type Constructor = 'node.tls.context' | 'node.https.agent';
type Api = Client | Constructor | 'checkServerIdentity';
type Provider = 'tls' | 'https' | 'process';
type Setting =
  | {name:'trust-chain'; value:'enabled'|'disabled'|'default'|'unknown'}
  | {name:'hostname-check'; value:'enabled'|'default'|'custom'|'unknown'}
  | {name:'server-hostname'; value:'present'|'omitted'|'unknown'}
  | {name:'min-version'|'max-version'; value:'tls1'|'tls1.1'|'tls1.2'|'tls1.3'|'default'|'unknown'}
  | {name:'ca-source'; value:'custom'|'default'|'unknown'}
  | {name:'context'|'agent'; value:'supplied'|'default'|'unknown'}
  | {name:'environment-policy'; value:'explicit-disable'|'explicit-enable'|'unknown'}
  | {name:'configuration-conflict'; value:'present'|'unknown'};
export type JavaScriptTlsObservation = {
  file:string; line:number; column:number; consumer: Client | Constructor | 'node.tls.environment';
  role:'client'|'configuration-only'; confidence:'high'|'conditional'; settings:Setting[];
  invocation?:{line:number;column:number};
  callerFile?:string; // internal only; report projection resolves a bounded caller ordinal
};
type Input = {path:string; source:string};
export type JavaScriptTlsProjectReason = 'local-missing'|'local-ambiguous'|'local-unsupported'|'parse-failure'|'graph-budget'|'cycle';
type AnalysisResult = {observations:JavaScriptTlsObservation[]; limited:boolean; projectReasons?:JavaScriptTlsProjectReason[]};
export type JavaScriptTlsFileAccounting = {
  path:string; parsed:boolean; analyzed:boolean; mode:'project'|'single-file'|'unavailable'; failed?:true;
};
type OptionsInput={project?:TlsProjectGraph;onFile?:(input:JavaScriptTlsFileAccounting)=>void};
type OneResult=AnalysisResult&{analyzed?:true};
type ProjectSession = {graph:TlsProjectGraph; paths:Map<ts.SourceFile,string>; reasons:Set<JavaScriptTlsProjectReason>; parsed:Set<string>};
type ExportBinding =
  | {kind:'symbol'; binding:ts.Symbol}
  | {kind:'function'; node:LocalFn}
  | {kind:'expression'; node:ts.Expression; at:ts.Node}
  | {kind:'remote'; via:ts.Node; spec:string; name:string};
type Exports = {bindings:Map<string,ExportBinding>; opaque:boolean; format:'esm'|'cjs'|'unknown'};
type Invoke = ts.CallExpression | ts.NewExpression;
type LocalFn = ts.FunctionDeclaration | ts.FunctionExpression | ts.ArrowFunction;
type Atom =
  | {kind:'unknown'}
  | {kind:'literal'; value:string|number|boolean|null|undefined}
  | {kind:'namespace'; provider:Provider}
  | {kind:'local-module'; source:ts.SourceFile; require:boolean}
  | {kind:'api'; api:Api}
  | {kind:'function'; node:LocalFn; exported?:boolean}
  | {kind:'callback'}
  | {kind:'object'; node:ts.ObjectLiteralExpression}
  | {kind:'record'; fields:Map<string,Option>; open:boolean; owner?:Frame; opaqueAliases?:boolean; fresh?:boolean}
  | {kind:'array'; node:ts.ArrayLiteralExpression; members?:Option[]}
  | {kind:'instance'; api:Constructor; at:Invoke; options?:Options; invalid?:boolean};
const UNKNOWN = {kind:'unknown'} as const;
const absent = {kind:'absent'} as const;
type Option = Atom | typeof absent;
const names = ['rejectUnauthorized','checkServerIdentity','servername','ca','minVersion','maxVersion','secureContext','agent','secureProtocol','secureOptions'] as const;
type Key = typeof names[number];
type Options = Map<Key,Option>;
type Frame = {fn:LocalFn; values:Map<ts.Symbol,Option>; parent?:Frame};
type LocatedOptions = {node:Invoke; api:Client|Constructor; options:Options; settings:Setting[]};
type Invocation = {root:Invoke; calls:LocatedOptions[]; visits:number; cut?:boolean;
  shared:Map<ts.ObjectLiteralExpression,Extract<Atom,{kind:'record'}>>};
const keys = new Set<string>(names);
const trust = 'NODE_TLS_REJECT_UNAUTHORIZED';
const versions = ['tls1','tls1.1','tls1.2','tls1.3'] as const;
const syntaxVersions = ['TLSv1','TLSv1.1','TLSv1.2','TLSv1.3'];
const constructors = new Set<Api>(['node.https.agent','node.tls.context']);
const maxFiles = 64, maxText = 180_000, maxTotalText = 800_000, maxNodes = 24_000;
const unwrap = (e:ts.Expression):ts.Expression => {
  while (ts.isParenthesizedExpression(e)||ts.isAsExpression(e)||ts.isTypeAssertionExpression(e)
    ||ts.isSatisfiesExpression(e)||ts.isNonNullExpression(e)) e=e.expression;
  return e;
};
const fn = (n:ts.Node):n is LocalFn => ts.isFunctionDeclaration(n)||ts.isFunctionExpression(n)||ts.isArrowFunction(n);
function scope(n:ts.Node):ts.Node {
  let p=n.parent;
  while(p&&!ts.isFunctionLike(p)&&!ts.isSourceFile(p)) p=p.parent;
  return p??n;
}
function conditional(n:ts.Node):boolean {
  for(let p=n.parent;p&&!ts.isSourceFile(p);p=p.parent){
    if(ts.isIfStatement(p)||ts.isIterationStatement(p,false)||ts.isCaseClause(p)||ts.isDefaultClause(p)
      ||ts.isConditionalExpression(p)||ts.isTryStatement(p)||ts.isCatchClause(p)
      ||ts.isBinaryExpression(p)&&[ts.SyntaxKind.AmpersandAmpersandToken,ts.SyntaxKind.BarBarToken,ts.SyntaxKind.QuestionQuestionToken].includes(p.operatorToken.kind))return true;
  }
  return false;
}
function apiFor(m:Provider,p:string):Api|undefined {
  switch(m+'.'+p){
    case 'tls.connect':return 'node.tls.connect';
    case 'tls.createSecureContext':return 'node.tls.context';
    case 'tls.checkServerIdentity':return 'checkServerIdentity';
    case 'https.get':return 'node.https.get';
    case 'https.request':return 'node.https.request';
    case 'https.Agent':return 'node.https.agent';
  }
}
function namespace(value:string): Atom {
  switch(value){
    case 'tls':case 'node:tls':return {kind:'namespace',provider:'tls'};
    case 'https':case 'node:https':return {kind:'namespace',provider:'https'};
    case 'process':case 'node:process':return {kind:'namespace',provider:'process'};
    default:return UNKNOWN;
  }
}
type Write = {at:ts.Node; target:ts.Expression; right?:ts.Expression; direct:boolean; remove?:boolean};
type Escape = {at:ts.Node; arg:ts.Expression; receiver?:boolean};
type Event = Write | Escape;
const prop = (n:ts.Node):n is ts.PropertyAccessExpression|ts.ElementAccessExpression =>
  ts.isPropertyAccessExpression(n)||ts.isElementAccessExpression(n);
const cmp=(a:string,b:string)=>a<b?-1:a>b?1:0;
const isAssignment = (k:ts.SyntaxKind) => k>=ts.SyntaxKind.FirstAssignment&&k<=ts.SyntaxKind.LastAssignment;

function one(source:ts.SourceFile,file:string,project?:ProjectSession):OneResult {
  const sources=project?[...project.paths.keys()]:[source];
  const virtual=new Map(sources.map(sf=>[sf.fileName,sf]));
  const host:ts.CompilerHost = {
    getSourceFile:n=>virtual.get(n), getDefaultLibFileName:()=>'', writeFile:()=>{},
    getCurrentDirectory:()=>'', getDirectories:()=>[], fileExists:n=>virtual.has(n), readFile:()=>undefined,
    getCanonicalFileName:n=>n,useCaseSensitiveFileNames:()=>true,getNewLine:()=>'\n',
  };
  const checker=ts.createProgram([...virtual.keys()],{noLib:true,noResolve:true,allowJs:true,target:ts.ScriptTarget.ESNext,
    ...(project?{module:ts.ModuleKind.ESNext,moduleDetection:ts.ModuleDetectionKind.Force}:{})},host).getTypeChecker();
  const symbol=(n:ts.Identifier)=>ts.isShorthandPropertyAssignment(n.parent) && n.parent.name===n
    ? checker.getShorthandAssignmentValueSymbol(n.parent):checker.getSymbolAtLocation(n);
  const loc=(n:ts.Node)=>n.getStart(n.getSourceFile());
  const pathOf=(n:ts.Node)=>project?.paths.get(n.getSourceFile())??file;
  const lexical=(n:ts.Node)=>ts.isSourceFile(scope(n));
  const before=(decl:ts.Node,at:ts.Node)=>decl.getSourceFile()===at.getSourceFile()?loc(decl)<loc(at):!!project&&lexical(decl);
  const compareNode=(a:ts.Node,b:ts.Node)=>cmp(pathOf(a),pathOf(b))||loc(a)-loc(b);
  const addReason=(reason:JavaScriptTlsProjectReason)=>project?.reasons.add(reason);
  const classShadows=new Map<ts.Block,Set<string>>();
  const globals=new Map<ts.SourceFile,Set<string>>();
  const globalWrite=(n:ts.Node,k:string)=>globals.get(n.getSourceFile())?.has(k);
  const moduleExports=new Map<ts.SourceFile,Exports>();
  const blockedModules=new Set<ts.SourceFile>();
  const components=new Map<ts.SourceFile,ts.SourceFile>();
  const moduleByPath=new Map(sources.map(sf=>[pathOf(sf),sf]));
  const activeExports=new Set<string>();
  const resolvedEdges=new Map<string,ts.SourceFile|null>();
  let limited=false,budget=110_000;
  const spend=()=>{if(--budget<0){limited=true;return false;}return true;};
  const nodes:ts.Node[]=[], pending:ts.Node[]=[...sources].reverse();
  const writes:Write[]=[],arbitraryWrites=new Set<ts.Symbol>(), events:Event[]=[];
  const invokes:Invoke[]=[];
  function recordBinding(target:ts.Expression) {
    const t=unwrap(target);
    if(ts.isIdentifier(t)){
      const s=symbol(t);
      if(s?.declarations?.length)arbitraryWrites.add(s);
      if(!s?.declarations?.length||t.text==='module'||t.text==='exports'){
        const sf=t.getSourceFile(),set=globals.get(sf)??new Set<string>();
        set.add(t.text);globals.set(sf,set);
      }
    }else if(ts.isObjectLiteralExpression(t)){
      for(const p of t.properties){
        if(ts.isShorthandPropertyAssignment(p))recordBinding(p.name);
        else if(ts.isPropertyAssignment(p))recordBinding(p.initializer);
        else if(ts.isSpreadAssignment(p))recordBinding(p.expression);
      }
    }else if(ts.isArrayLiteralExpression(t)){
      for(const e of t.elements)if(!ts.isOmittedExpression(e))recordBinding(ts.isSpreadElement(e)?e.expression:e);
    }else if(ts.isBinaryExpression(t)&&t.operatorToken.kind===ts.SyntaxKind.EqualsToken)recordBinding(t.left);
  }
  function write(at:ts.Node,target:ts.Expression,right?:ts.Expression,direct=false,remove=false){
    const t=unwrap(target);if(prop(t)){
      const w={at,target:t,right,direct,remove};events.push(w);writes.push(w);
    }else recordBinding(t);
  }
  while(pending.length){
    const n=pending.pop()!;
    if(nodes.length>=maxNodes)return {observations:[],limited:true};
    // CommonJS synthetic symbols can mask an explicit local binding.
    if(ts.isIdentifier(n)&&(n.text==='module'||n.text==='exports')){
      const p=n.parent;
      if(ts.isClassDeclaration(p)&&p.name===n&&ts.isBlock(p.parent)){
        const names=classShadows.get(p.parent)??new Set<string>();
        names.add(n.text);classShadows.set(p.parent,names);
      }else if((ts.isVariableDeclaration(p)||ts.isBindingElement(p)||ts.isClassDeclaration(p)||
          ts.isFunctionDeclaration(p)||ts.isImportSpecifier(p)||ts.isNamespaceImport(p)||
          ts.isImportClause(p)||ts.isImportEqualsDeclaration(p))&&p.name===n&&scope(p)===n.getSourceFile()){
        const sf=n.getSourceFile(),set=globals.get(sf)??new Set<string>();
        set.add(n.text);globals.set(sf,set);
      }
    }
    nodes.push(n);ts.forEachChild(n,c=>{pending.push(c);});
    if(ts.isBinaryExpression(n)&&isAssignment(n.operatorToken.kind))
      write(n,n.left,n.right,n.operatorToken.kind===ts.SyntaxKind.EqualsToken);
    else if(ts.isDeleteExpression(n))write(n,n.expression,undefined,true,true);
    else if((ts.isPrefixUnaryExpression(n)||ts.isPostfixUnaryExpression(n))&&
      (n.operator===ts.SyntaxKind.PlusPlusToken||n.operator===ts.SyntaxKind.MinusMinusToken))write(n,n.operand);
    else if((ts.isForInStatement(n)||ts.isForOfStatement(n))&&!ts.isVariableDeclarationList(n.initializer))write(n,n.initializer);
    if(ts.isCallExpression(n)||ts.isNewExpression(n)){
      invokes.push(n);
      for(const arg of n.arguments??[])events.push({at:n,arg:ts.isSpreadElement(arg)?arg.expression:arg});
      if(prop(n.expression))events.push({at:n,arg:n.expression.expression,receiver:true});
    }
  }
  if(events.length>1800||invokes.length>1500)return {observations:[],limited:true};
  events.sort((a,b)=>compareNode(a.at,b.at));
  const defaultMap=(value:Option):Options=>new Map(names.map(k=>[k,value]));
  const get=(m:Options,k:Key)=>m.get(k)??absent;
  function localTarget(via:ts.Node,spec:string):ts.SourceFile|undefined {
    if(!project)return;
    const from=pathOf(via),key=JSON.stringify([from,spec]);
    if(resolvedEdges.has(key))return resolvedEdges.get(key)??undefined;
    const result=project.graph.resolveNode(from,spec);
    let target:ts.SourceFile|undefined;
    switch(result.status){
      case 'resolved':
        target=result.path?moduleByPath.get(result.path):undefined;
        if(!target)addReason(result.path&&project.parsed.has(result.path)?'parse-failure':'local-missing');
        break;
      case 'missing':addReason('local-missing');break;
      case 'ambiguous':addReason('local-ambiguous');break;
      case 'unsupported':addReason('local-unsupported');break;
      case 'budget':addReason('graph-budget');break;
    }
    resolvedEdges.set(key,target??null);
    return target;
  }
  function specModule(via:ts.Node,spec:string,cjs=false):Atom{
    const builtin=namespace(spec);
    if(builtin.kind!=='unknown')return builtin;
    const target=localTarget(via,spec);
    if(!target||blockedModules.has(target))return UNKNOWN;
    return {kind:'local-module',source:target,require:cjs};
  }
  function moduleOf(decl:ts.ImportDeclaration | ts.JSDocImportTag):Atom {
    if(!ts.isImportDeclaration(decl)||!ts.isStringLiteral(decl.moduleSpecifier))return UNKNOWN;
    return specModule(decl,decl.moduleSpecifier.text);
  }
  function exported(m:Atom,p:string):Atom{
    if(m.kind==='namespace'){
      const value=apiFor(m.provider,p);return value?{kind:'api',api:value}:UNKNOWN;
    }
    if(m.kind!=='local-module'||blockedModules.has(m.source))return UNKNOWN;
    const all=moduleExports.get(m.source);
    if(!all||all.opaque||m.require&&all.format==='esm'){addReason('local-unsupported');return UNKNOWN;}
    const binding=all.bindings.get(p);
    if(!binding){addReason('local-missing');return UNKNOWN;}
    const key=JSON.stringify([pathOf(m.source),p]);
    if(activeExports.has(key)){addReason('cycle');return UNKNOWN;}
    if(activeExports.size>=12){addReason('graph-budget');return UNKNOWN;}
    activeExports.add(key);
    try{
      const a:Atom=binding.kind==='symbol'?fromSymbol(binding.binding,m.source.endOfFileToken,0):
        binding.kind==='function'?{kind:'function',node:binding.node,exported:true}:
        binding.kind==='expression'?atom(binding.node,binding.at):
        exported(specModule(binding.via,binding.spec),binding.name);
      if(a.kind==='unknown')addReason('local-unsupported');
      return a.kind==='function'?{...a,exported:true}:a;
    }finally{activeExports.delete(key);}
  }
  function literalKey(n:ts.PropertyName|undefined,at:ts.Node,d:number):string|undefined {
    if(!n)return;
    if(ts.isIdentifier(n)||ts.isStringLiteral(n)||ts.isNumericLiteral(n))return n.text;
    if(ts.isComputedPropertyName(n)){const a=atom(n.expression,at,d+1);if(a.kind==='literal'&&typeof a.value==='string')return a.value;}
  }
  function getKey(n:ts.PropertyAccessExpression|ts.ElementAccessExpression,at:ts.Node,d:number):string|undefined{
    if(ts.isPropertyAccessExpression(n))return n.name.text;
    const a=atom(n.argumentExpression,at,d+1);return a.kind==='literal'&&typeof a.value==='string'?a.value:undefined;
  }
  const resolveMemo=new Map<ts.Node,Map<ts.Node,Atom>>();
  function atom(input:ts.Expression,at:ts.Node,d=0):Atom {
    if(!spend()||d>16){limited=true;return UNKNOWN;}
    const n=unwrap(input),m=resolveMemo.get(at)??new Map<ts.Node,Atom>();
    if(!resolveMemo.has(at))resolveMemo.set(at,m);
    const saved=m.get(n);if(saved)return saved;
    m.set(n,UNKNOWN); // cycle guard
    const v=atomImpl(n,at,d);m.set(n,v);return v;
  }
  function atomImpl(n:ts.Expression,at:ts.Node,d:number):Atom {
    if(ts.isStringLiteralLike(n))return {kind:'literal',value:n.text};
    if(ts.isNumericLiteral(n))return {kind:'literal',value:Number(n.text)};
    if(n.kind===ts.SyntaxKind.TrueKeyword||n.kind===ts.SyntaxKind.FalseKeyword)return {kind:'literal',value:n.kind===ts.SyntaxKind.TrueKeyword};
    if(n.kind===ts.SyntaxKind.NullKeyword)return {kind:'literal',value:null};
    if(ts.isObjectLiteralExpression(n))return {kind:'object',node:n};
    if(ts.isArrayLiteralExpression(n))return {kind:'array',node:n};
    if(ts.isArrowFunction(n)||ts.isFunctionExpression(n))return {kind:'function',node:n};
    if(prop(n)){
      if(n.questionDotToken)return UNKNOWN;
      const p=getKey(n,at,d),m=atom(n.expression,at,d+1);
      return p===undefined?UNKNOWN:exported(m,p);
    }
    if(ts.isCallExpression(n)||ts.isNewExpression(n)){
      if(ts.isCallExpression(n)&&n.questionDotToken)return UNKNOWN;
      const x=unwrap(n.expression),args=n.arguments??[];
      if(ts.isCallExpression(n)&&ts.isIdentifier(x)&&x.text==='require'&&!symbol(x)?.declarations?.length&&
        !globalWrite(x,'require')&&args.length===1&&ts.isStringLiteral(args[0]))return specModule(n,args[0].text,true);
      const callee=atom(n.expression,at,d+1);
      if(callee.kind==='api'){
        if(callee.api==='node.https.agent'&&ts.isNewExpression(n))return {kind:'instance',api:callee.api,at:n};
        if(callee.api==='node.tls.context'&&ts.isCallExpression(n))return {kind:'instance',api:callee.api,at:n};
      }
      if(ts.isCallExpression(n)&&callee.kind==='function'&&!args.length&&!callee.node.parameters.length&&callee.node.body
        &&!callee.node.asteriskToken&&!callee.node.modifiers?.some(m=>m.kind===ts.SyntaxKind.AsyncKeyword)){
        const b=callee.node.body;
        if(!ts.isBlock(b))return atom(b as ts.Expression,at,d+1);
        if(b.statements.length===1&&ts.isReturnStatement(b.statements[0])&&b.statements[0].expression)
          return atom(b.statements[0].expression,at,d+1);
      }
    }
    if(!ts.isIdentifier(n))return UNKNOWN;
    const s=symbol(n);
    if(!s?.declarations?.length){
      if(n.text==='process'&&!globalWrite(n,'process'))return {kind:'namespace',provider:'process'};
      if(n.text==='undefined'&&!globalWrite(n,'undefined'))return {kind:'literal',value:undefined};
      return UNKNOWN;
    }
    return fromSymbol(s,at,d);
  }
  function fromSymbol(s:ts.Symbol,at:ts.Node,d:number):Atom {
    if(arbitraryWrites.has(s)||s.declarations?.length!==1)return UNKNOWN;
    const decl=s.declarations[0];
    if(ts.isNamespaceImport(decl))return decl.parent.isTypeOnly?UNKNOWN:moduleOf(decl.parent.parent);
    if(ts.isImportClause(decl)){
      if(decl.isTypeOnly)return UNKNOWN;
      const m=moduleOf(decl.parent);return m.kind==='local-module'?exported(m,'default'):m;
    }
    if(ts.isImportSpecifier(decl)){
      const c=decl.parent.parent;
      if(decl.isTypeOnly||c.isTypeOnly)return UNKNOWN;
      const m=moduleOf(c.parent),alias=(decl.propertyName??decl.name).text;
      return m.kind==='namespace'&&m.provider==='process'&&alias==='default'?m:exported(m,alias);
    }
    if(ts.isImportEqualsDeclaration(decl)&&!decl.isTypeOnly&&ts.isExternalModuleReference(decl.moduleReference)){
      const src=decl.moduleReference.expression;
      return src&&ts.isStringLiteral(src)?specModule(decl,src.text,true):UNKNOWN;
    }
    if(ts.isFunctionDeclaration(decl)&&decl.body)return {kind:'function',node:decl};
    if(ts.isVariableDeclaration(decl)&&decl.initializer&&before(decl,at)&&!conditional(decl))
      return atom(decl.initializer,at,d+1);
    if(ts.isBindingElement(decl)&&ts.isObjectBindingPattern(decl.parent)&&ts.isVariableDeclaration(decl.parent.parent)){
      const v=decl.parent.parent,p=literalKey(decl.propertyName??(ts.isIdentifier(decl.name)?decl.name:undefined),at,d);
      if(!decl.initializer&&!decl.dotDotDotToken&&v.initializer&&before(decl,at)&&!conditional(v)&&p!==undefined)
        return exported(atom(v.initializer,at,d+1),p);
    }
    return UNKNOWN;
  }
  function indexModules(){
    const adjacency=new Map<ts.SourceFile,Set<ts.SourceFile>>();
    const importEdge=(n:ts.Node,m:ts.Expression|undefined)=>{
      if(!m||!ts.isStringLiteral(m))return;
      if(namespace(m.text).kind!=='unknown')return;
      const target=localTarget(n,m.text);
      if(target){const from=n.getSourceFile(),to=adjacency.get(from)??new Set<ts.SourceFile>();to.add(target);adjacency.set(from,to);}
    };
    function put(x:Exports,key:string,v:ExportBinding|undefined){
      if(!v||key==='__proto__'||x.bindings.has(key)){x.opaque=true;return;}
      x.bindings.set(key,v);
    }
    function standaloneGlobal(n:ts.Expression,name:string):boolean {
      if(!ts.isIdentifier(n)||n.text!==name||globalWrite(n,name))return false;
      // The JS binder can attach a block-local class write to the file export symbol.
      for(let parent=n.parent;parent&&!ts.isSourceFile(parent);parent=parent.parent)
        if(ts.isBlock(parent)&&classShadows.get(parent)?.has(name))return false;
      const bound=symbol(n);
      if(bound&&arbitraryWrites.has(bound))return false;
      return !(bound?.declarations?.some(d=>{
          if(ts.isSourceFile(d)||name==='module'&&receiverMarker(d))return false;
          // The JS binder represents CommonJS export writes as declarations.
          const target=ts.isBinaryExpression(d)&&d.operatorToken.kind===ts.SyntaxKind.EqualsToken?d.left:d;
          if((name==='module'||name==='exports')&&d.getSourceFile()===n.getSourceFile()&&
            prop(target)&&ts.isIdentifier(target.expression)&&target.expression.text===name&&
            (name==='exports'||litKey(target)==='exports'))return false;
          return true;
        }));
    }
    const litKey=(n:ts.PropertyAccessExpression|ts.ElementAccessExpression)=>
      ts.isPropertyAccessExpression(n)?n.name.text:ts.isStringLiteral(n.argumentExpression)?n.argumentExpression.text:undefined;
    type CjsTarget='module'|'exports';
    function cjsTarget(n:ts.Expression,at:ts.Node,depth=0):CjsTarget|undefined {
      if(depth>6)return;
      n=unwrap(n);
      if(standaloneGlobal(n,'module'))return 'module';
      if(standaloneGlobal(n,'exports'))return 'exports';
      if(prop(n)&&cjsTarget(n.expression,at,depth+1)==='module'){
        const key=litKey(n);
        // An unknown property could hold the real export object. This is only
        // a possible mutation/escape root: cjsExport still requires a literal
        // direct receiver to positively index an exported binding.
        if(key==='exports'||key===undefined)return 'exports';
      }
      if(!ts.isIdentifier(n))return;
      const d=receiverBinding(n);
      if(d&&d.getSourceFile()===at.getSourceFile()&&ts.isVariableDeclaration(d)&&d.initializer&&before(d,at))return cjsTarget(d.initializer,d,depth+1);
    }
    function cjsExport(n:ts.Expression,at:ts.Node):{whole:boolean;name?:string;alias?:boolean}|undefined{
      if(!prop(n))return;
      const name=litKey(n),receiver=cjsTarget(n.expression,at);
      if(receiver==='module'&&(name==='exports'||name===undefined))
        return {whole:true,alias:name===undefined||!standaloneGlobal(n.expression,'module')};
      if(receiver==='exports'){
        const direct=standaloneGlobal(n.expression,'exports')||
          prop(n.expression)&&standaloneGlobal(n.expression.expression,'module')&&litKey(n.expression)==='exports';
        return {whole:false,name,alias:!direct};
      }
    }
    for(const sf of sources) {
      const x:Exports={bindings:new Map(),opaque:false,format:'unknown'};
      moduleExports.set(sf,x);
      const format=(style:Exports['format'])=>{
        if(x.format!=='unknown'&&x.format!==style)x.opaque=true;
        x.format=style;
      };
      for(const st of sf.statements){
        if(ts.isImportDeclaration(st)){
          const c=st.importClause;
          if(!c?.isTypeOnly&&!(c?.namedBindings&&ts.isNamedImports(c.namedBindings)&&!c.name&&
            c.namedBindings.elements.length>0&&c.namedBindings.elements.every(e=>e.isTypeOnly)))importEdge(st,st.moduleSpecifier);
        }else if(ts.isImportEqualsDeclaration(st)&&!st.isTypeOnly&&ts.isExternalModuleReference(st.moduleReference))
          importEdge(st,st.moduleReference.expression);
        else if(ts.isExportDeclaration(st)&&!st.isTypeOnly){
          if(st.exportClause&&ts.isNamedExports(st.exportClause)&&st.exportClause.elements.every(e=>e.isTypeOnly))continue;
          format('esm');
          importEdge(st,st.moduleSpecifier);
          if(!st.exportClause||!ts.isNamedExports(st.exportClause)){x.opaque=true;continue;}
          for(const e of st.exportClause.elements){
            if(e.isTypeOnly)continue;
            const named=(e.propertyName??e.name).text;
            if(st.moduleSpecifier&&ts.isStringLiteral(st.moduleSpecifier))
              put(x,e.name.text,{kind:'remote',via:st,spec:st.moduleSpecifier.text,name:named});
            else{
              const binding=checker.getExportSpecifierLocalTargetSymbol(e);
              put(x,e.name.text,binding?{kind:'symbol',binding}:undefined);
            }
          }
        }else if(ts.isExportAssignment(st)){
          format(st.isExportEquals?'cjs':'esm');
          put(x,'default',{kind:'expression',node:st.expression,at:st});
        }else if(ts.isFunctionDeclaration(st)&&fn(st)&&st.body&&st.modifiers?.some(m=>m.kind===ts.SyntaxKind.ExportKeyword)){
          format('esm');
          const isDefault=st.modifiers.some(m=>m.kind===ts.SyntaxKind.DefaultKeyword);
          const binding=st.name&&symbol(st.name);
          put(x,isDefault?'default':st.name?.text??'',binding?{kind:'symbol',binding}:{kind:'function',node:st});
        }else if(ts.isVariableStatement(st)&&st.modifiers?.some(m=>m.kind===ts.SyntaxKind.ExportKeyword)){
          format('esm');
          for(const d of st.declarationList.declarations){
            if(!ts.isIdentifier(d.name)){x.opaque=true;continue;}
            const binding=symbol(d.name);
            put(x,d.name.text,binding&&(st.declarationList.flags&ts.NodeFlags.Const)!==0?{kind:'symbol',binding}:undefined);
          }
        }
      }
      let whole=false,single=false;
      for(const w of writes){
        if(w.at.getSourceFile()!==sf)continue;
        const slot=cjsExport(w.target,w.at);
        if(!slot)continue;
        format('cjs');
        if(slot.alias||!w.direct||w.remove||!w.right||!ts.isExpressionStatement(w.at.parent)||!lexical(w.at)||conditional(w.at)){
          x.opaque=true;continue;
        }
        const rhs=unwrap(w.right);
        if(slot.whole){
          if(whole||single){x.opaque=true;continue;}
          whole=true;
          if(ts.isObjectLiteralExpression(rhs)){
            for(const p of rhs.properties){
              const n=p.name;
              const key=n&&(ts.isIdentifier(n)||ts.isStringLiteral(n))?n.text:undefined;
              if(key===undefined||!(ts.isPropertyAssignment(p)||ts.isShorthandPropertyAssignment(p))){x.opaque=true;continue;}
              const node=ts.isPropertyAssignment(p)?p.initializer:p.name;
              put(x,key,{kind:'expression',node,at:w.at});
            }
          }else put(x,'default',{kind:'expression',node:rhs,at:w.at});
        }else{
          if(whole||slot.name===undefined){x.opaque=true;continue;}
          single=true;put(x,slot.name,{kind:'expression',node:rhs,at:w.at});
        }
      }
    }
    function closeCjs(n:ts.Node){
      const x=moduleExports.get(n.getSourceFile());
      if(x?.format==='cjs')x.opaque=true;
    }
    // Treat export authority inside an aggregate as escaped, even if the aggregate
    // is passed by a later alias. This deliberately does not infer use of the container.
    for(const n of nodes){
      if(moduleExports.get(n.getSourceFile())?.format!=='cjs')continue;
      const value=ts.isPropertyAssignment(n)?n.initializer:ts.isShorthandPropertyAssignment(n)?n.name:
        ts.isSpreadAssignment(n)?n.expression:undefined;
      if(value&&cjsTarget(value,n))closeCjs(n);
      if(ts.isArrayLiteralExpression(n)&&n.elements.some(e=>cjsTarget(ts.isSpreadElement(e)?e.expression:e,n)))closeCjs(n);
    }
    for(const n of [...invokes].sort(compareNode)){
      const e=unwrap(n.expression);
      if((n.arguments??[]).some(arg=>cjsTarget(ts.isSpreadElement(arg)?arg.expression:arg,n))||
        prop(e)&&cjsTarget(e.expression,n))closeCjs(n);
      if(!ts.isCallExpression(n))continue;
      if(e.kind===ts.SyntaxKind.ImportKeyword){addReason('local-unsupported');continue;}
      if(standaloneGlobal(e,'require')&&n.arguments.length===1){
        if(ts.isStringLiteral(n.arguments[0]))importEdge(n,n.arguments[0]);
        else addReason('local-unsupported');
      }
    }
    // Reject resolver cycles in this mode rather than assuming a particular module
    // initialization order. Other components and direct observations remain valid.
    const status=new Map<ts.SourceFile,number>(),stack:ts.SourceFile[]=[];
    function visit(sf:ts.SourceFile){
      if(status.get(sf)===2)return;
      if(status.get(sf)===1){
        addReason('cycle');
        for(const s of stack.slice(stack.indexOf(sf)))blockedModules.add(s);
        return;
      }
      if(stack.length>=18){addReason('graph-budget');blockedModules.add(sf);return;}
      status.set(sf,1);stack.push(sf);
      for(const next of adjacency.get(sf)??[])visit(next);
      stack.pop();status.set(sf,2);
    }
    for(const sf of sources)visit(sf);
    const undirected=new Map<ts.SourceFile,Set<ts.SourceFile>>();
    const neighbor=(a:ts.SourceFile,b:ts.SourceFile)=>{
      const ns=undirected.get(a)??new Set<ts.SourceFile>();ns.add(b);undirected.set(a,ns);
    };
    for(const [from,to] of adjacency)for(const dest of to){neighbor(from,dest);neighbor(dest,from);}
    for(const sf of sources){
      if(components.has(sf))continue;
      const pending=[sf];components.set(sf,sf);
      while(pending.length){
        const n=pending.pop()!;
        for(const next of undirected.get(n)??[])if(!components.has(next)){components.set(next,sf);pending.push(next);}
      }
    }
  }
  // TypeScript may attach an extra identifier declaration to a JS property write.
  // Ignore only that receiver marker when tracing potential invalidations.
  function receiverMarker(d:ts.Node):boolean {
    const p=d.parent;
    return ts.isIdentifier(d)&&prop(p)&&p.expression===d&&ts.isBinaryExpression(p.parent)&&
      p.parent.left===p&&isAssignment(p.parent.operatorToken.kind);
  }
  function receiverBinding(n:ts.Identifier){
    const ds=symbol(n)?.declarations?.filter(d=>!receiverMarker(d));
    return ds?.length===1?ds[0]:undefined;
  }
  if(project)indexModules();
  // A reassigned alias can still have touched its initializer before reassignment.
  // Use that possible root only for invalidation, never for affirmative evidence.
  function initial(input:ts.Expression,at:ts.Node,depth=0):Atom {
    if(depth>8||!spend())return UNKNOWN;
    const n=unwrap(input);
    if(!ts.isIdentifier(n))return atom(n,at,depth+1);
    const decl=receiverBinding(n);
    if(decl&&ts.isVariableDeclaration(decl)&&decl.initializer&&before(decl,at))
      return initial(decl.initializer,at,depth+1);
    return atom(n,at,depth+1);
  }
  // Reject provider surfaces which are written to, including an alias of CommonJS exports.
  const unsafe=new Map<ts.SourceFile,Map<Provider,Set<string>>>();
  const compartment=(n:ts.Node)=>components.get(n.getSourceFile())??n.getSourceFile();
  const markUnsafe=(n:ts.Node,p:Provider,k:string)=>{
    const sf=compartment(n),map=unsafe.get(sf)??new Map<Provider,Set<string>>();
    const set=map.get(p)??new Set<string>();set.add(k);map.set(p,set);unsafe.set(sf,map);
  };
  const unsafeProvider=(n:ts.Node,p:Provider)=>unsafe.get(compartment(n))?.get(p);
  for(const w of writes){
    if(!prop(w.target))continue;
    const a=initial(w.target.expression,w.at);
    if(a.kind==='local-module'){blockedModules.add(a.source);addReason('local-unsupported');continue;}
    if(a.kind!=='namespace')continue;
    const n=getKey(w.target,w.at,0);
    markUnsafe(w.at,a.provider,n??'*');
  }
  for(const e of events)if('arg' in e&&!e.receiver){
    const a=initial(e.arg,e.at);
    if(a.kind==='local-module'&&!e.receiver){blockedModules.add(a.source);addReason('local-unsupported');}
    if(a.kind==='namespace')markUnsafe(e.at,a.provider,'*');
  }
  for(const n of nodes){
    const ex=ts.isPropertyAssignment(n)?n.initializer:ts.isShorthandPropertyAssignment(n)?n.name:undefined;
    const expressions=ex?[ex]:ts.isArrayLiteralExpression(n)?
      n.elements.filter((e):e is ts.Expression=>!ts.isOmittedExpression(e)).map(e=>ts.isSpreadElement(e)?e.expression:e):[];
    for(const x of expressions){
      const a=initial(x,n);
      if(a.kind==='local-module'){blockedModules.add(a.source);addReason('local-unsupported');}
      if(a.kind==='namespace')markUnsafe(n,a.provider,'*');
    }
  }
  if(project)resolveMemo.clear(); // provider/provenance indexes are now immutable
  const providerFor=(api:Api):Provider=>api.startsWith('node.https.')?'https':'tls';
  const unsafeApi=(a:Api,at:ts.Node)=> {
    const p=providerFor(a),name=a==='node.tls.context'?'createSecureContext':a==='node.https.agent'?'Agent':a.split('.').at(-1)!;
    return unsafeProvider(at,p)?.has('*')||unsafeProvider(at,p)?.has(name);
  };
  function validCall(n:Invoke):Api|undefined {
    if(ts.isCallExpression(n)&&n.questionDotToken)return;
    const a=atom(n.expression,n);
    if(a.kind!=='api'||a.api==='checkServerIdentity'||unsafeApi(a.api,n))return;
    if(ts.isNewExpression(n)!==(a.api==='node.https.agent'))return;
    return a.api;
  }
  const proven=new Map<Invoke,Api>();
  for(const n of invokes){const a=validCall(n);if(a)proven.set(n,a);}
  function objectOptions(obj:ts.ObjectLiteralExpression,at:ts.Node,d=0):Options {
    if(!spend()||d>10){limited=true;return defaultMap(UNKNOWN);}
    const m=defaultMap(absent);
    // Object properties and spreads are applied in source order; unknown spreads taint every tracked field.
    for(const p of obj.properties){
      if(!spend())return defaultMap(UNKNOWN);
      if(ts.isSpreadAssignment(p)){
        const a=atom(p.expression,obj,d+1);
        if(a.kind==='object'){
          const other=objectOptions(a.node,obj,d+1);
          for(const k of names){const v=get(other,k);if(v.kind!=='absent')m.set(k,v);}
        }else if(!(a.kind==='literal'&&(a.value==null||typeof a.value==='boolean'||typeof a.value==='number'||typeof a.value==='string'))&&a.kind!=='array'){
          for(const k of names)m.set(k,UNKNOWN);
        }
        continue;
      }
      const name=literalKey(p.name,obj,d+1);
      if(name===undefined||name==='__proto__'){for(const k of names)m.set(k,UNKNOWN);continue;}
      if(!keys.has(name))continue;
      const v=ts.isPropertyAssignment(p)?atom(p.initializer,obj,d+1):
        ts.isShorthandPropertyAssignment(p)&&!p.objectAssignmentInitializer?atom(p.name,obj,d+1):
        ts.isMethodDeclaration(p)&&name==='checkServerIdentity'?({kind:'callback'} as const):UNKNOWN;
      m.set(name as Key,v);
    }
    if(obj.getSourceFile()===at.getSourceFile()&&loc(obj)>loc(at))return m; // local wrapper return expression is produced at invocation
    const rootScope=scope(obj);
    for(const e of events){
      if(!spend())return defaultMap(UNKNOWN);
      if(e.at===at)continue;
      const foreign=scope(e.at)!==rootScope;
      if(!foreign&&e.at.getSourceFile()===obj.getSourceFile()&&
        (loc(e.at)<=loc(obj)||at.getSourceFile()===obj.getSourceFile()&&e.at.end>loc(at)))continue;
      const target='target' in e && prop(e.target)?e.target.expression:'arg' in e?e.arg:undefined;
      if(!target)continue;
      const direct=atom(target,e.at,d+1),maybe=direct.kind==='object'?direct:initial(target,e.at);
      if(maybe.kind!=='object'||maybe.node!==obj)continue;
      if('arg' in e){
        if(proven.has(e.at as Invoke))continue;
        // Unknown calls may mutate or retain the options object. No subsequent certainty.
        return defaultMap(UNKNOWN);
      }
      if(!prop(e.target))continue;
      const k=getKey(e.target,e.at,d+1);
      if(k===undefined||k==='__proto__'){for(const k of names)m.set(k,UNKNOWN);continue;}
      if(!keys.has(k))continue;
      if(direct.kind!=='object'||conditional(e.at)||foreign||scope(at)!==rootScope||!e.direct)m.set(k as Key,UNKNOWN);
      else m.set(k as Key,e.remove?absent:e.right?atom(e.right,e.at,d+1):UNKNOWN);
    }
    return m;
  }
  const valueAt=(e:ts.Expression|undefined,at:ts.Node)=>e?atom(e,at):absent;
  function collectArguments(n:Invoke,api:Api,inspect:(e:ts.Expression|undefined)=>Option=e=>valueAt(e,n)):Options {
    const args=n.arguments??[];
    if(args.some(ts.isSpreadElement))return defaultMap(UNKNOWN);
    const values=args.slice(0,3).map(inspect),[a,b,c]=[values[0]??absent,values[1]??absent,values[2]??absent];
    const options=(v:Option)=>v.kind==='record'?new Map(names.map(k=>[k,readRecord(v,k)])):
      v.kind==='object'?objectOptions(v.node,n):v.kind==='absent'||v.kind==='function'||v.kind==='literal'&&v.value===undefined?defaultMap(absent):defaultMap(UNKNOWN);
    if(constructors.has(api))return options(a);
    if(api==='node.tls.connect'){
      if(a.kind==='literal'&&typeof a.value==='number')
        return b.kind==='literal'&&typeof b.value==='string'?options(c):options(b);
      return a.kind==='object'||a.kind==='record'?options(a):defaultMap(UNKNOWN);
    }
    if(a.kind==='object'||a.kind==='record')return b.kind==='absent'||b.kind==='function'?options(a):defaultMap(UNKNOWN);
    if(a.kind==='absent')return defaultMap(UNKNOWN);
    const maybeUrl=a.kind==='literal'&&typeof a.value==='string'||
      !!args[0]&&ts.isNewExpression(unwrap(args[0]))&&(()=>{
        const name=(unwrap(args[0]) as ts.NewExpression).expression;
        return ts.isIdentifier(name)&&name.text==='URL'&&!symbol(name)?.declarations?.length&&!globalWrite(name,'URL');
      })();
    return maybeUrl?options(b):defaultMap(UNKNOWN);
  }
  function collect(n:Invoke,api:Api,m=collectArguments(n,api)):Options {
    if(api==='node.tls.connect'){
      const context=get(m,'secureContext');
      // A caller may supply contradictory plain context options alongside a prebuilt
      // context. Report the binding separately without guessing which settings apply.
      if(context.kind!=='absent'&&!(context.kind==='literal'&&context.value===undefined))
        for(const k of ['ca','minVersion','maxVersion','secureProtocol','secureOptions'] as const)m.set(k,UNKNOWN);
      return m;
    }
    if(api!=='node.https.request'&&api!=='node.https.get')return m;
    const agent=get(m,'agent');
    if(agent.kind==='absent'||agent.kind==='literal'&&(agent.value===false||agent.value===undefined))return m;
    const taint=()=>{for(const k of names)if(k!=='agent')m.set(k,UNKNOWN);return m;};
    if(agent.kind!=='instance'||agent.invalid||agent.api!=='node.https.agent'||unsafeApi(agent.api,n))return taint();
    for(const e of events){
      if(!spend())return taint();
      if(e.at===n||e.at.getSourceFile()===agent.at.getSourceFile()&&e.at.end<=agent.at.end||
        e.at.getSourceFile()===n.getSourceFile()&&e.at.end>loc(n)&&scope(e.at)===scope(n))continue;
      if('arg' in e&&proven.has(e.at as Invoke))continue;
      let target='arg' in e?e.arg:e.target;
      while(prop(target))target=target.expression;
      const x=initial(target,e.at);
      if(x.kind==='instance'&&x.at===agent.at){m.set('agent',UNKNOWN);return taint();}
    }
    // Native Agent merges its explicit options after request options. The constructor
    // observation remains separate; nearby/unproven Agents cannot supply these settings.
    const owned=agent.options??collectArguments(agent.at,agent.api);
    for(const k of names)if(k!=='agent'){
      const own=get(owned,k);if(own.kind!=='absent')m.set(k,own);
    }
    return m;
  }
  function closed(m:Options,api:Api,n:Invoke):Setting[]{
    const trust=get(m,'rejectUnauthorized'),check=get(m,'checkServerIdentity'),host=get(m,'servername'),
      ca=get(m,'ca'),min=get(m,'minVersion'),max=get(m,'maxVersion'),ctx=get(m,'secureContext'),agent=get(m,'agent');
    const missing=(x:Option)=>x.kind==='absent'||x.kind==='literal'&&x.value===undefined;
    const version=(x:Option)=>missing(x)?'default':x.kind==='literal'&&typeof x.value==='string'?
      versions[syntaxVersions.indexOf(x.value)]??'unknown':'unknown';
    const these:Setting[]=[];
    if(api!=='node.tls.context'){
      these.push({name:'trust-chain',value:missing(trust)?'default':trust.kind==='literal'&&trust.value===false?'disabled':trust.kind==='literal'&&trust.value===true?'enabled':'unknown'});
      these.push({name:'hostname-check',value:missing(check)?'default':check.kind==='api'&&check.api==='checkServerIdentity'&&!unsafeApi(check.api,n)?'enabled':(check.kind==='function'||check.kind==='callback')?'custom':'unknown'});
      these.push({name:'server-hostname',value:missing(host)||host.kind==='literal'&&host.value===''?'omitted':host.kind==='literal'&&typeof host.value==='string'?'present':'unknown'});
    }
    these.push({name:'ca-source',value:missing(ca)?'default':ca.kind==='array'||ca.kind==='literal'&&typeof ca.value==='string'?'custom':'unknown'});
    const legacy=get(m,'secureProtocol'), mask=get(m,'secureOptions');
    const protocolOverride=!missing(legacy)||!missing(mask);
    const lo=version(min),hi=version(max);
    these.push({name:'min-version',value:protocolOverride?'unknown':lo},
      {name:'max-version',value:protocolOverride?'unknown':hi});
    if(api==='node.tls.connect')these.push({name:'context',value:missing(ctx)?'default':ctx.kind==='instance'&&!ctx.invalid&&ctx.api==='node.tls.context'&&!unsafeApi(ctx.api,n)?'supplied':'unknown'});
    if(api==='node.https.request'||api==='node.https.get')these.push({name:'agent',value:missing(agent)?'default':agent.kind==='instance'&&!agent.invalid&&agent.api==='node.https.agent'&&!unsafeApi(agent.api,n)?'supplied':'unknown'});
    if(!protocolOverride&&lo!=='default'&&lo!=='unknown'&&hi!=='default'&&hi!=='unknown'&&versions.indexOf(lo)>versions.indexOf(hi)
      ||legacy.kind==='literal'&&typeof legacy.value==='string'&&(lo!=='default'&&lo!=='unknown'||hi!=='default'&&hi!=='unknown'))
      these.push({name:'configuration-conflict',value:'present'});
    return these;
  }
  function observation(n:ts.Node,consumer:JavaScriptTlsObservation['consumer'],settings:Setting[],isConfig:boolean):JavaScriptTlsObservation {
    const {line,character}=n.getSourceFile().getLineAndCharacterOfPosition(loc(n));
    return {file:pathOf(n),line:line+1,column:character+1,consumer,role:isConfig?'configuration-only':'client',
      confidence:conditional(n)||settings.some(s=>s.value==='unknown')?'conditional':'high',settings};
  }
  // Interprets closed source shapes only. Each root starts a new state; no evaluated
  // expressions, receiver dispatch, or runtime values escape through observations.
  const maxDepth=6,maxInvocationStates=768,maxRootVisits=24,maxRecords=128;
  let invocationBudget=35_000,states=0,wrapperLimited=false;
  const charge=()=>{if(--invocationBudget<0){wrapperLimited=true;return false;}return true;};
  const scalar=(v:Option)=>v.kind==='literal';
  function readRecord(r:Extract<Atom,{kind:'record'}>,key:string):Option {
    return r.fields.get(key)??(r.open?UNKNOWN:absent);
  }
  function taint(v:Option,c?:Invocation,seen=new Set<Option>()) {
    if(seen.has(v)||!charge())return;
    seen.add(v);
    if(c&&(v.kind==='object'||v.kind==='array'&&!v.members||v.kind==='record'&&v.opaqueAliases))c.cut=true;
    if(v.kind==='record'){
      const fields=[...v.fields.values()];v.fields.clear();v.open=true;v.fresh=false;
      for(const child of fields)if(child.kind==='record'||child.kind==='instance'||child.kind==='array'||child.kind==='object')taint(child,c,seen);
    }else if(v.kind==='instance')v.invalid=true;
    else if(v.kind==='array')for(const item of v.members??[])
      if(item.kind==='record'||item.kind==='instance'||item.kind==='array'||item.kind==='object')taint(item,c,seen);
  }
  function invalidate(frame?:Frame,c?:Invocation):void {
    for(let f=frame;f;f=f.parent)for(const [k,v] of f.values){taint(v,c);f.values.set(k,UNKNOWN);}
  }
  function anchorValue(e:ts.Expression,frame:Frame|undefined,c:Invocation):Option{
    let a=unwrap(e);
    while(prop(a))a=unwrap(a.expression);
    return ts.isIdentifier(a)?contextValue(a,frame,c):UNKNOWN;
  }
  function getBound(n:ts.Identifier,frame?:Frame):Option|undefined {
    const s=symbol(n);if(!s||arbitraryWrites.has(s))return;
    for(let f=frame;f;f=f.parent){const v=f.values.get(s);if(v)return v;}
  }
  function safeFunction(x:Atom|Option):LocalFn|undefined {
    if(x.kind!=='function'||!x.node.body||x.node.asteriskToken||
      x.node.modifiers?.some(m=>m.kind===ts.SyntaxKind.AsyncKeyword))return;
    const f=x.node;
    if(ts.isFunctionDeclaration(f)||x.exported)return f;
    let p:ts.Node=f;
    while(p.parent&&ts.isParenthesizedExpression(p.parent))p=p.parent;
    if(ts.isVariableDeclaration(p.parent)&&ts.isVariableDeclarationList(p.parent.parent)&&
      (p.parent.parent.flags&ts.NodeFlags.Const)!==0)return f;
  }
  function callable(a:Option,x:ts.Expression):LocalFn|undefined{
    if(ts.isIdentifier(x))return safeFunction(a.kind==='local-module'&&a.require?exported(a,'default'):a);
    if(project&&prop(x)&&a.kind==='function'&&a.exported)return safeFunction(a);
  }
  function relativeKey(p:ts.PropertyName|undefined,frame:Frame|undefined,c:Invocation):string|undefined {
    if(!p)return;
    if(ts.isIdentifier(p)||ts.isStringLiteral(p)||ts.isNumericLiteral(p))return p.text;
    if(ts.isComputedPropertyName(p)){
      const k=contextValue(p.expression,frame,c);
      if(k.kind==='literal'&&(typeof k.value==='string'||typeof k.value==='number'))return String(k.value);
    }
  }
  function contextualAtom(e:ts.Expression,c:Invocation):Option {
    const a=atom(e,c.root);
    if(a.kind!=='object')return a;
    let r=c.shared.get(a.node);
    if(!r){
      // Aliases of one source-backed object must share their invalidation state.
      // The baseline event analysis describes its state at the actual invocation.
      const opaqueAliases=a.node.properties.some(p=>{
        if(!ts.isPropertyAssignment(p)||ts.isComputedPropertyName(p.name))return true;
        const value=unwrap(p.initializer);
        return !ts.isStringLiteralLike(value)&&!ts.isNumericLiteral(value)&&
          value.kind!==ts.SyntaxKind.TrueKeyword&&value.kind!==ts.SyntaxKind.FalseKeyword&&value.kind!==ts.SyntaxKind.NullKeyword;
      })||writes.some(w=>{
        if(!prop(w.target))return false;
        const target=initial(w.target.expression,w.at);
        return target.kind==='object'&&target.node===a.node;
      });
      r={kind:'record',fields:new Map(objectOptions(a.node,c.root)),open:true,opaqueAliases};
      c.shared.set(a.node,r);
    }
    return r;
  }
  function literalRecord(n:ts.ObjectLiteralExpression,frame:Frame|undefined,c:Invocation):Option {
    const r:Extract<Atom,{kind:'record'}>={kind:'record',fields:new Map(),open:false,owner:frame,fresh:true};
    if(n.properties.some(p=>ts.isGetAccessorDeclaration(p)||ts.isSetAccessorDeclaration(p))){
      invalidate(frame,c);r.open=true;return r;
    }
    for(const p of n.properties) {
      if(!charge())return UNKNOWN;
      if(ts.isSpreadAssignment(p)){
        const spread=contextValue(p.expression,frame,c);
        if(spread.kind==='record'){
          if(spread.open)taint(r);
          for(const [key,v] of spread.fields)if(v.kind!=='absent')r.fields.set(key,v);
        }else if(!scalar(spread))taint(r);
      }else{
        const key=relativeKey(p.name,frame,c);
        if(key===undefined||key==='__proto__'){taint(r);continue;}
        const v=ts.isPropertyAssignment(p)?contextValue(p.initializer,frame,c):
          ts.isShorthandPropertyAssignment(p)&&!p.objectAssignmentInitializer?contextValue(p.name,frame,c):
          ts.isMethodDeclaration(p)&&key==='checkServerIdentity'?{kind:'callback'} as const:UNKNOWN;
        r.fields.set(key,v);
      }
      if(r.fields.size>maxRecords){wrapperLimited=true;return UNKNOWN;}
    }
    return r;
  }
  function bind(pattern:ts.BindingName,v:Option,frame:Frame,c:Invocation,depth=0):boolean {
    if(!charge()||depth>3){wrapperLimited=true;return false;}
    if(ts.isIdentifier(pattern)){
      const s=symbol(pattern);if(!s||arbitraryWrites.has(s))return false;
      frame.values.set(s,v);return true;
    }
    if(!ts.isObjectBindingPattern(pattern)||v.kind==='absent'||v.kind==='literal'&&v.value==null)return false;
    for(const entry of pattern.elements){
      if(entry.dotDotDotToken)return false;
      const key=relativeKey(entry.propertyName??(ts.isIdentifier(entry.name)?entry.name:undefined),frame,c);
      if(key===undefined||key==='__proto__')return false;
      let x=v.kind==='record'?readRecord(v,key):UNKNOWN;
      if((x.kind==='absent'||x.kind==='literal'&&x.value===undefined)&&entry.initializer){
        const d=defaultValue(entry.initializer,frame,c);if(!d)return false;
        x=d;
      }
      if(!bind(entry.name,x,frame,c,depth+1))return false;
    }
    return true;
  }
  function defaultValue(e:ts.Expression,frame:Frame,c:Invocation):Option|undefined {
    const n=unwrap(e);
    // Only side-effect-free scalar defaults or fresh inert options literals.
    if(ts.isStringLiteralLike(n)||ts.isNumericLiteral(n)||ts.isIdentifier(n)||
      n.kind===ts.SyntaxKind.NullKeyword||n.kind===ts.SyntaxKind.TrueKeyword||n.kind===ts.SyntaxKind.FalseKeyword){
      const v=contextValue(n,frame,c);return v.kind==='literal'?v:undefined;
    }
    if(ts.isObjectLiteralExpression(n)&&n.properties.length===0)return {kind:'record',fields:new Map(),open:false,owner:frame};
    return undefined;
  }
  function invokeLocal(f:LocalFn,args:readonly Option[],parent:Frame|undefined,c:Invocation):Option {
    const unresolved=()=>{
      for(const a of args)taint(a,c);
      invalidate(parent,c);
      return UNKNOWN;
    };
    if(!charge()){c.cut=true;return unresolved();}
    if(++c.visits>maxRootVisits||++states>maxInvocationStates){wrapperLimited=true;c.cut=true;return unresolved();}
    let depth=0;
    for(let p=parent;p;p=p.parent){if(p.fn===f||++depth>=maxDepth){wrapperLimited=true;c.cut=true;return unresolved();}}
    if(!f.body||f.parameters.length>8||f.parameters.some(p=>!!p.dotDotDotToken||
      ts.isIdentifier(p.name)&&p.name.text==='this')||args.length>8)return unresolved();
    const block=ts.isBlock(f.body)?f.body:undefined;
    if(block&&(block.statements.length>36||block.statements.some((s,i)=>
      !(ts.isVariableStatement(s)&&(s.declarationList.flags&ts.NodeFlags.Const)!==0||
        ts.isExpressionStatement(s)||ts.isFunctionDeclaration(s)||ts.isEmptyStatement(s)||
        ts.isReturnStatement(s)&&i===block.statements.length-1))))return unresolved();
    const frame:Frame={fn:f,values:new Map(),parent};
    const returned=(v:Option)=>{if(v.kind==='record'&&v.owner===frame)v.owner=parent;return v;};
    for(const [i,p] of f.parameters.entries()){
      let value=args[i]??absent;
      if(p.initializer&&(value.kind==='absent'||value.kind==='literal'&&value.value===undefined)){
        const d=defaultValue(p.initializer,frame,c);
        if(!d)return unresolved();
        value=d;
      }
      if(!bind(p.name,value,frame,c))return unresolved();
    }
    if(!block)return returned(contextValue(f.body as ts.Expression,frame,c));
    for(const s of block.statements){
      if(ts.isVariableStatement(s))for(const d of s.declarationList.declarations){
        const a=d.initializer?contextValue(d.initializer,frame,c):UNKNOWN;
        if(!bind(d.name,a,frame,c))return unresolved();
      }else if(ts.isReturnStatement(s))return s.expression?returned(contextValue(s.expression,frame,c)):absent;
      else if(ts.isExpressionStatement(s))contextValue(s.expression,frame,c);
    }
    return absent;
  }
  function contextValue(e:ts.Expression,frame:Frame|undefined,c:Invocation):Option {
    if(!charge())return UNKNOWN;
    const n=unwrap(e);
    if(ts.isIdentifier(n)){
      const bound=getBound(n,frame);if(bound)return bound;
      const s=symbol(n);
      if(s?.declarations?.some(d=>(ts.isVariableDeclaration(d)||ts.isParameter(d)||ts.isBindingElement(d))&&
        !lexical(d)))return UNKNOWN; // unbound or not yet initialized within the invocation
      if(project&&!frame){
        const stored=storedFactory(n,c.root);
        if(stored){
          const sub:Invocation={root:stored,calls:[],visits:0,shared:new Map()};
          const v=contextValue(stored,undefined,sub);
          c.visits+=sub.visits;
          if(sub.cut)c.cut=true;
          if(v.kind==='record'&&v.fresh&&!v.open&&!sub.cut)return v;
          return UNKNOWN;
        }
      }
      return contextualAtom(n,c);
    }
    if(ts.isObjectLiteralExpression(n))return literalRecord(n,frame,c);
    if(ts.isPrefixUnaryExpression(n)&&n.operator===ts.SyntaxKind.ExclamationToken){
      const v=contextValue(n.operand,frame,c);
      return v.kind==='literal'&&typeof v.value==='boolean'?{kind:'literal',value:!v.value}:UNKNOWN;
    }
    if(prop(n)){
      if(n.questionDotToken)return UNKNOWN;
      const object=contextValue(n.expression,frame,c);
      const k=ts.isPropertyAccessExpression(n)?n.name.text:
        (()=>{const v=contextValue(n.argumentExpression,frame,c);return v.kind==='literal'&&typeof v.value==='string'?v.value:undefined;})();
      if(k===undefined||k==='__proto__')return UNKNOWN;
      return object.kind==='record'?readRecord(object,k):exported(object.kind==='absent'?UNKNOWN:object,k);
    }
    if(ts.isBinaryExpression(n)&&isAssignment(n.operatorToken.kind)){
      const target=unwrap(n.left);
      if(!prop(target))return UNKNOWN;
      const base=contextValue(target.expression,frame,c);
      const key=ts.isPropertyAccessExpression(target)?target.name.text:
        (()=>{const v=contextValue(target.argumentExpression,frame,c);return v.kind==='literal'&&typeof v.value==='string'?v.value:undefined;})();
      const value=contextValue(n.right,frame,c);
      if(base.kind==='record'&&base.owner===frame&&frame&&key!==undefined&&key!=='__proto__'&&
        n.operatorToken.kind===ts.SyntaxKind.EqualsToken){base.fields.set(key,value);return value;}
      taint(base,c);taint(value,c);taint(anchorValue(target.expression,frame,c),c);return UNKNOWN;
    }
    if(ts.isDeleteExpression(n)||ts.isPostfixUnaryExpression(n)||
      ts.isPrefixUnaryExpression(n)&&(n.operator===ts.SyntaxKind.PlusPlusToken||n.operator===ts.SyntaxKind.MinusMinusToken)){
      const target=unwrap(ts.isDeleteExpression(n)?n.expression:n.operand);
      if(prop(target)){taint(contextValue(target.expression,frame,c),c);taint(anchorValue(target.expression,frame,c),c);}
      else invalidate(frame,c);
      return UNKNOWN;
    }
    if(ts.isCallExpression(n)||ts.isNewExpression(n)){
      const args=n.arguments??[];
      if(ts.isCallExpression(n)&&n.questionDotToken||args.some(ts.isSpreadElement)||args.length>8){
        invalidate(frame,c);return UNKNOWN;
      }
      const x=unwrap(n.expression),a=contextValue(x,frame,c);
      if(ts.isIdentifier(x)&&x.text==='eval'&&!symbol(x)?.declarations?.length){
        invalidate(frame,c);c.cut=true;return UNKNOWN;
      }
      if(a.kind==='api'&&a.api!=='checkServerIdentity'&&!unsafeApi(a.api,n)&&
        (ts.isNewExpression(n)===(a.api==='node.https.agent'))){
        const api=a.api;
        const values=new Map<ts.Expression,Option>();
        for(const arg of args)values.set(arg,contextValue(arg,frame,c));
        const options=collectArguments(n,api,x=>x?(values.get(x)??UNKNOWN):absent);
        const collected=collect(n,api,options);
        c.calls.push({node:n,api,options:collected,settings:closed(collected,api,n)});
        return api==='node.https.agent'||api==='node.tls.context'?
          {kind:'instance',api,at:n,options}:UNKNOWN;
      }
      const local=ts.isCallExpression(n)?callable(a,x):undefined;
      const values=args.map(x=>contextValue(x,frame,c));
      if(local)return invokeLocal(local,values,frame,c);
      for(const v of values)taint(v,c);
      if(prop(x)){taint(contextValue(x.expression,frame,c),c);taint(anchorValue(x.expression,frame,c),c);}
      return contextualAtom(n,c);
    }
    if(ts.isArrayLiteralExpression(n)){
      if(n.elements.length>maxRecords||n.elements.some(ts.isSpreadElement)){
        if(n.elements.length>maxRecords)wrapperLimited=true;
        invalidate(frame,c);for(const r of c.shared.values())taint(r,c);
        return UNKNOWN;
      }
      const members=n.elements.flatMap(x=>ts.isOmittedExpression(x)?[]:[contextValue(x,frame,c)]);
      return {kind:'array',node:n,members};
    }
    if(ts.isArrowFunction(n)||ts.isFunctionExpression(n)||
      ts.isStringLiteralLike(n)||ts.isNumericLiteral(n)||n.kind===ts.SyntaxKind.NullKeyword||
      n.kind===ts.SyntaxKind.TrueKeyword||n.kind===ts.SyntaxKind.FalseKeyword)return contextualAtom(n,c);
    invalidate(frame,c);
    return UNKNOWN;
  }
  let references:Map<ts.Symbol,number>|undefined;
  function singleUse(s:ts.Symbol):boolean {
    if(!references){
      references=new Map();
      for(const n of nodes)if(ts.isIdentifier(n)){
        const binding=symbol(n);
        if(binding)references.set(binding,(references.get(binding)??0)+1);
      }
    }
    // Declaration plus exactly one reference. Any escape, mutation, reuse, or
    // downstream access is intentionally outside this stored-factory slice.
    return references.get(s)===2;
  }
  function storedFactory(n:ts.Identifier,at:ts.Node,depth=0):ts.CallExpression|undefined {
    if(depth>5||n.getSourceFile()!==at.getSourceFile())return;
    const s=symbol(n),d=s?.declarations?.length===1?s.declarations[0]:undefined;
    if(!s||!d||!ts.isVariableDeclaration(d)||!d.initializer||!lexical(d)||conditional(d)||
      arbitraryWrites.has(s)||!before(d,n)||!ts.isVariableDeclarationList(d.parent)||
      (d.parent.flags&ts.NodeFlags.Const)===0)return;
    const init=unwrap(d.initializer);
    if(ts.isIdentifier(init))return singleUse(s)?storedFactory(init,at,depth+1):undefined;
    if(!ts.isCallExpression(init)||init.questionDotToken||init.arguments.some(ts.isSpreadElement)||!singleUse(s))return;
    const x=unwrap(init.expression),f=callable(atom(x,init),x);
    // Only crossing a graph-proven file boundary activates this narrow new lifetime analysis.
    return f&&f.getSourceFile()!==init.getSourceFile()?init:undefined;
  }
  const compareLocation=(a:JavaScriptTlsObservation,b:JavaScriptTlsObservation)=>
    cmp(a.file,b.file)||a.line-b.line||a.column-b.column||
    cmp(a.callerFile??'',b.callerFile??'')||
    (a.invocation?.line??0)-(b.invocation?.line??0)||(a.invocation?.column??0)-(b.invocation?.column??0);
  const reached=new Map<string,JavaScriptTlsObservation>(), refinements=new Map<Invoke,Options>();
  const roots=new Set<Invoke>();
  for(const n of invokes){
    if(!ts.isCallExpression(n)||n.questionDotToken||!lexical(n))continue;
    if(proven.has(n)){
      if(project&&n.arguments.some(a=>ts.isIdentifier(unwrap(a))&&storedFactory(unwrap(a) as ts.Identifier,n)))roots.add(n);
      continue;
    }
    const callee=unwrap(n.expression);
    if(!project&&!ts.isIdentifier(callee))continue;
    if(!callable(atom(callee,n),callee))continue;
    let outer:Invoke=n;
    for(let p=n.parent;p&&!ts.isSourceFile(p);p=p.parent)
      if(ts.isCallExpression(p)||ts.isNewExpression(p))outer=p;
    if(outer===n||proven.has(outer))roots.add(outer);
  }
  for(const root of [...roots].sort(compareNode)){
    if(wrapperLimited&&invocationBudget<0)break;
    const isDirect=proven.has(root);
    const c:Invocation={root,calls:[],visits:0,shared:new Map()};
    contextValue(root,undefined,c);
    if(!c.visits||c.cut)continue;
    const coords=root.getSourceFile().getLineAndCharacterOfPosition(loc(root));
    for(const {node,api,options,settings} of c.calls) {
      if(node===root){
        if(isDirect)refinements.set(node,options);
        continue;
      }
      if(lexical(node))continue; // lexical top-level provider remains a direct site
      const invocation={line:coords.line+1,column:coords.character+1};
      const callerFile=pathOf(root),providerFile=pathOf(node);
      const row={...observation(node,api,settings,constructors.has(api)),invocation,
        ...(callerFile!==providerFile?{callerFile}:{})};
      if(conditional(root))row.confidence='conditional';
      const k=JSON.stringify([providerFile,row.line,row.column,row.consumer,callerFile,invocation.line,invocation.column]);
      const prev=reached.get(k);
      if(!prev)reached.set(k,row);
      else{
        const prior=new Map(prev.settings.map(s=>[s.name,s.value]));
        const current=new Map(row.settings.map(s=>[s.name,s.value]));
        const all=new Set([...prior.keys(),...current.keys()]);
        prev.settings=[...all].map(name=>({name,value:prior.get(name)===current.get(name)?prior.get(name):'unknown'} as Setting));
        if(row.confidence==='conditional'||prev.settings.some(s=>s.value==='unknown'))prev.confidence='conditional';
      }
    }
  }
  const result:JavaScriptTlsObservation[]=[];
  const clientsByScope=new Set<ts.Node>();
  for(const [n,api] of proven){
    if(api==='checkServerIdentity')continue;
    if(!constructors.has(api))clientsByScope.add(scope(n));
    result.push(observation(n,api,closed(refinements.get(n)??collect(n,api),api,n),constructors.has(api)));
    if(result.length>1000)return {observations:[],limited:true};
  }
  // A literal assignment is evidence of source intent, not that the process read or applied it.
  for(const w of writes){
    if(!w.direct||w.remove||!prop(w.target)||!prop(w.target.expression)||
      !clientsByScope.has(scope(w.at)))continue;
    const env=w.target.expression;
    if(getKey(w.target,w.at,0)!==trust||getKey(env,w.at,0)!=='env')continue;
    const p=atom(env.expression,w.at),value=w.right&&atom(w.right,w.at);
    if(p.kind!=='namespace'||p.provider!=='process'||unsafeProvider(w.at,'process')?.has('env')||unsafeProvider(w.at,'process')?.has('*')
      ||value?.kind!=='literal'||value.value!=='0'&&value.value!=='1')continue;
    result.push(observation(w.at,'node.tls.environment',[{name:'environment-policy',value:value.value==='0'?'explicit-disable':'explicit-enable'}],true));
  }
  if(limited)return {observations:[],limited:true};
  result.push(...reached.values());
  if(result.length>1000)return {observations:result.filter(x=>!x.invocation),limited:true,analyzed:true};
  result.sort(compareLocation);
  return {observations:result,limited:wrapperLimited,analyzed:true};
}

/** Source-only; the compiler host cannot load libs, modules, or system paths. */
export function analyzeJavaScriptTls(files:readonly Input[], options:OptionsInput={}):AnalysisResult {
  const observations:JavaScriptTlsObservation[]=[];
  let limited=files.length>maxFiles,total=0;
  if(limited)return {observations,limited,...(options.project?{projectReasons:['graph-budget' as const]}:{})};
  const ordered=[...files].sort((a,b)=>cmp(a.path,b.path)||cmp(a.source,b.source));
  const paths=new Map<ts.SourceFile,string>(), parsed=new Set<string>();
  const reasons=new Set<JavaScriptTlsProjectReason>();
  const seen=new Map<string,number>();
  const rawPaths=new Map<ts.SourceFile,string>();
  const accounting:JavaScriptTlsFileAccounting[]=[];
  const report=(path:string,wasParsed:boolean,analyzed:boolean,mode:JavaScriptTlsFileAccounting['mode'],failed?:true)=>{
    if(options.onFile)accounting.push({path,parsed:wasParsed,analyzed,mode,...(failed?{failed}:{})});
  };
  if(options.project)for(const f of ordered){
    const p=canonicalTlsPath(f.path);
    if(!p){reasons.add('local-unsupported');continue;}
    seen.set(p,(seen.get(p)??0)+1);
  }
  for(let i=0;i<ordered.length;i++){
    const {path:raw,source}=ordered[i], path=options.project?canonicalTlsPath(raw):raw;
    if(path===undefined){report(raw,false,false,'unavailable');continue;}
    if(options.project&&seen.get(path)!==1){reasons.add('local-ambiguous');report(raw,false,false,'unavailable');continue;}
    total+=source.length;
    if(source.length>maxText||total>maxTotalText){
      limited=true;if(options.project)reasons.add('graph-budget');report(raw,false,false,'unavailable');continue;
    }
    const suffix=path.match(/\.(?:[cm]?[jt]s|[jt]sx)$/i)?.[0].toLowerCase()??'.ts';
    let wasParsed=false;
    try {
      const sf=ts.createSourceFile('/virtual/tls-'+i+suffix,source,ts.ScriptTarget.ESNext,true);
      if(options.project)parsed.add(path);
      if((sf as ts.SourceFile&{parseDiagnostics?:readonly ts.Diagnostic[]}).parseDiagnostics?.length){
        limited=true;if(options.project)reasons.add('parse-failure');report(raw,false,false,'unavailable',true);continue;
      }
      wasParsed=true;
      if(options.project){paths.set(sf,path);rawPaths.set(sf,raw);}
      else{
        const result=one(sf,path);
        limited||=result.limited;
        observations.push(...result.observations);
        report(raw,true,!!result.analyzed,result.analyzed?'single-file':'unavailable');
      }
    }catch{limited=true;if(options.project)reasons.add('parse-failure');report(raw,wasParsed,false,'unavailable');}
  }
  if(options.project&&paths.size){
    const [sf,path]=paths.entries().next().value!;
    let projectAnalyzed=false;
    try{
      const result=one(sf,path,{graph:options.project,paths,reasons,parsed});
      if(result.limited)reasons.add('graph-budget');
      projectAnalyzed=!!result.analyzed;
      observations.push(...result.observations);
    }catch{reasons.add('local-unsupported');}
    if(projectAnalyzed){
      for(const node of paths.keys())report(rawPaths.get(node)!,true,true,'project');
    }else for(const [isolated,p] of paths){
      try{
        // Never reuse binder-mutated SourceFiles between different program modes.
        const fresh=ts.createSourceFile(isolated.fileName,isolated.text,ts.ScriptTarget.ESNext,true);
        const result=one(fresh,p);
        if(result.limited)reasons.add('graph-budget');
        observations.push(...result.observations);
        report(rawPaths.get(isolated)!,true,!!result.analyzed,result.analyzed?'single-file':'unavailable');
      }catch{
        reasons.add('parse-failure');
        report(rawPaths.get(isolated)!,true,false,'unavailable');
      }
    }
  }
  if(options.onFile)for(const item of accounting)options.onFile(item);
  if(!options.project)return {observations,limited};
  observations.sort((a,b)=>cmp(a.file,b.file)||a.line-b.line||a.column-b.column||
    cmp(a.callerFile??'',b.callerFile??'')||(a.invocation?.line??0)-(b.invocation?.line??0)||
    (a.invocation?.column??0)-(b.invocation?.column??0));
  return {observations,limited:limited||reasons.size>0,...(reasons.size?{projectReasons:[...reasons].sort()}: {})};
}
