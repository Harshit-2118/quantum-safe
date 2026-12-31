// Source-only measurement setup. Parses verified inert input bytes; no scanner imports.
// File-specific selectors are review truth annotations, never production logic.
import fs from 'node:fs';
import path from 'node:path';
import {createRequire} from 'node:module';
import {createHash} from 'node:crypto';
const [kit,scanner,census,out]=process.argv.slice(2).map(x=>path.resolve(x));
const ts=createRequire(path.join(scanner,'package.json'))('typescript');
const sha=x=>createHash('sha256').update(x).digest('hex');
const read=p=>JSON.parse(fs.readFileSync(p,'utf8'));
const rows=fs.readFileSync(path.join(kit,'history/detail-label-census.jsonl'),'utf8').trim().split('\n').map(JSON.parse);
const manifest=read(path.join(kit,'field-inputs.json'));
const review={
'OWN-TS-01':'Explicit named node:crypto digest factory, one literal SHA-256 chain; local wrapper callers not new provider sites; other references lack operation role.',
'OWN-TS-02':'Feature-tested global randomUUID but no admitted provider authority; serialization and document helpers are not crypto operations.',
'OWN-TS-03':'Named node:crypto factory and update/digest in guarded equality; lexical operation, not execution or integrity enforcement.',
'OWN-TS-04':'Explicit named node:crypto factory for identity, chain and literal; project options and metadata not cryptographic provider authority.',
'OWN-TS-05':'Explicit named node:crypto factory for graph identity; parser comparisons and source strings are not operations.',
'OWN-TS-06':'Two named node:crypto factories with literal SHA-256, terminals; local digest wrappers/other source references do not establish distinct operations.',
'REF-01':'Relative signing helper and key validators: callable names and header config do not prove package authority or public provider.',
'REF-02':'Relative verify and key-import helpers; conditional header validation does not itself verify a signature.',
'REF-03':'Explicit named node:crypto factory chain; dynamic algorithm, only generic digest API admissible.',
'REF-04':'Algorithm selection from switch; no public provider call, no runtime family selected.',
'REF-05':'Explicit namespace Node HMAC factory, bounded local receiver update/digest, promisified Node sign; digest and signature algorithm dynamic; relative key helper unknown.',
'REF-06':'Explicit namespace Node timingSafeEqual, immutable promisified verify; relative sign helper and dynamic algorithms do not establish underlying signature family.',
'REF-07':'Declaration-only sign types and methods, no runtime invocation.',
'REF-08':'Declaration-only verify types and methods, no runtime invocation.',
'REF-09':'Require-bound JWS decode, parsing token is not verification; no verified signature claim.',
'REF-10':'Semver feature gate, no cryptographic operation.',
'REF-11':'Local key/curve policy map and membership guards; selected effective settings and external key authority unknown.',
'REF-12':'Literal CommonJS public crypto key constructors and JWS calls; header/key algorithm dynamic, no proved signing family; JWS stream construction separate from signing.',
'REF-13':'Literal CommonJS public crypto key constructors and JWS verify; token decode, relative key validator and allowlist do not independently prove signature verification.',
'REF-14':'Privileged internalBinding crypto implementation and receiver handles; no public module authority for internal native dispatch.',
'REF-15':'Internal cryptographic derivation wrapper and constraints; privileged handle/provider and runtime parameter choices unsupported.',
'REF-16':'Private/internal cryptographic MAC wrapper; internal job and key semantics do not establish public authority.',
'REF-17':'Internal PBKDF2 wrapper, validation and privileged handles; private derivation implementation not public provider invocation.',
'REF-18':'Internal signature implementation with privileged bindings and dynamic handles; prototype methods and wrappers not public caller sites.',
'REF-19':'Internal WebCrypto implementation with internalBinding, dispatch tables and normalization; method implementations/selectors/validation not proved public receiver or effective configuration.'
};
const labels=[],reviewRows=[],input=[];
for(const m of manifest){
 const ext=m.path.endsWith('.d.ts')?'.d.ts':path.extname(m.path),fileId=m.id+ext;
 const localPath=path.join(census,fileId),raw=fs.readFileSync(localPath);
 if(sha(raw)!==m.sha256)throw Error('source hash');
 const s=raw.toString('utf8'),sf=ts.createSourceFile(fileId,s,ts.ScriptTarget.Latest,true,ext==='.js'?ts.ScriptKind.JS:ts.ScriptKind.TS);
 if(sf.parseDiagnostics.length)throw Error('parser diagnostics '+m.id);
 const found=[];let calls=0,refs=0,decls=0,cfg=0;const walk=n=>{
  if(ts.isCallExpression(n)){calls++;const name=n.expression.getText(sf);let role=null,extra={};
   if(m.id.startsWith('OWN-TS-')||m.id==='REF-03'){
    if(name==='createHash')role='digest-configuration';
    else if(name.startsWith('createHash(')&&name.endsWith('.update'))role='update';
    else if(name.startsWith('createHash(')&&name.endsWith('.digest'))role='digest';
   }else if(m.id==='REF-05'){
    role=({'crypto.createHmac':'mac-configuration','hmac.update':'update','hmac.digest':'digest','oneShotSign':'signing'})[name];
   }else if(m.id==='REF-06')role=({'crypto.timingSafeEqual':'comparison','oneShotVerify':'verification'})[name];
   else if(m.id==='REF-12')role=({'createPrivateKey':'private-key-import','createSecretKey':'secret-key-import','jws.createSign':'signature-configuration','jws.sign':'signing'})[name];
   else if(m.id==='REF-13')role=({'createPublicKey':'public-key-import','createSecretKey':'secret-key-import','jws.verify':'verification'})[name];
   if(role){found.push({role,start:n.getStart(sf),end:n.end});
    if(role==='digest-configuration'&&m.id.startsWith('OWN-TS-')){
      if(!ts.isStringLiteral(n.arguments[0])||n.arguments[0].text!=='sha256')throw Error('literal review');
      found.push({role:null,start:n.getStart(sf),end:n.end,category:'algorithm-selector',setting:'digest-configuration',settingState:'explicit',settingStart:n.arguments[0].getStart(sf),settingEnd:n.arguments[0].end});
    }
   }
  }
  refs+=Number(ts.isIdentifier(n));decls+=Number(ts.isFunctionLike(n)||ts.isInterfaceDeclaration(n)||ts.isTypeAliasDeclaration(n));cfg+=Number(ts.isStringLiteralLike(n)||ts.isObjectLiteralExpression(n)||ts.isArrayLiteralExpression(n));
  ts.forEachChild(n,walk);
 };walk(sf);
 let p=rows.filter(x=>x.fileId===fileId&&x.state==='positive');
 const consumed=new Set();
 for(const x of p){
  const cand=found.filter((f,i)=>!consumed.has(i)&&f.role===x.role).sort((a,b)=>a.start-b.start||a.end-b.end);
  if(!cand.length)throw Error('missing independently selected positive '+x.id);
  const a=cand[0];consumed.add(found.indexOf(a));
  labels.push({...a,labelId:x.id,fileId:m.id,state:'positive',origin:x.origin,operation:x.operation,provider:x.provider,family:x.family,mode:x.eligibleCommands});
 }
 if(consumed.size!==found.length)throw Error('extra positive geometry '+m.id);
 const oth=rows.filter(x=>x.fileId===fileId&&x.state!=='positive');
 for(const x of oth)labels.push({labelId:x.id,fileId:m.id,state:x.state,mode:[],start:null,end:null,origin:x.origin,operation:x.operation,role:x.role,provider:x.provider,family:x.family});
 reviewRows.push({id:m.id,sha256:m.sha256,reason:review[m.id],reviewedWholeSource:true,astCounts:{calls,refs,decls,configurationSyntax:cfg},positiveReviewed:p.length,geometryLimit:'Historical geometry omitted; only explicit selected positives reannotated, no inherited unknown/negative positions inferred.'});
 input.push({id:m.id,stratum:m.stratum,sha256:m.sha256,group:m.unit==='first-party code only'?'first-party':m.unit,relativePath:m.source==='original-snapshot'?m.path:m.path.split('/').slice(2).join('/'),localPath});
}
if(labels.length!==622||new Set(labels.map(x=>x.labelId)).size!==622||labels.filter(x=>x.state==='positive').length!==40)throw Error('census cardinality');
fs.mkdirSync(out);
const write=(n,d)=>fs.writeFileSync(path.join(out,n),JSON.stringify(d.sort?d.sort((a,b)=>(a.labelId||a.id).localeCompare(b.labelId||b.id)):d),{flag:'wx'});
write('labels.json',labels);write('review.json',reviewRows);write('manifest.json',input);
console.log(JSON.stringify({endpoint:'phase9-public-lexical-v1',labels:labels.length,positive:40,files:reviewRows.length,labelsSha256:sha(fs.readFileSync(path.join(out,'labels.json'))),reviewSha256:sha(fs.readFileSync(path.join(out,'review.json')))}));
