/**
 * Post-exposure reconciliation. First-site seal required and immutable.
 * Inputs: original handoff + previously sealed redacted source-only evidence.
 * Does not change references or production code. Never executes target source.
 */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import ts from 'typescript';
import assert from 'node:assert/strict';
const [rootArg, firstArg, outArg]=process.argv.slice(2);
if(!rootArg||!firstArg||!outArg)throw new Error('usage: HANDOFF FIRST-EVIDENCE OUTDIR');
const root=fs.realpathSync(rootArg),first=fs.realpathSync(firstArg),out=path.resolve(outArg);
if(out===root||out.startsWith(root+path.sep))throw new Error('output cannot be in input');
fs.mkdirSync(out,{recursive:true});
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
function read(base,p,cap=10_000_000){
 const abs=path.resolve(base,p);
 if(!abs.startsWith(base+path.sep)||fs.realpathSync(abs)!==abs||!fs.statSync(abs).isFile()||fs.statSync(abs).size>cap)throw new Error('invalid bounded file');
 return fs.readFileSync(abs);
}
const json=(base,p)=>JSON.parse(read(base,p));
const lines=(base,p)=>read(base,p).toString().trim().split(/\r?\n/).filter(Boolean).map(JSON.parse);
const firstFile='detail-jsbench-skeptic-first-sites.jsonl',censusFile='detail-jsbench-skeptic-first-census.jsonl';
const [seal]=lines(first,'detail-jsbench-skeptic-first-seal.jsonl');
assert.equal(sha(read(first,firstFile)),seal.siteHash);
assert.equal(sha(read(first,censusFile)),seal.censusHash);
assert.equal(sha(read(first,'detail-jsbench-skeptic-first-files.jsonl')),seal.reportHash);
assert.equal(sha(read(root,'js-queue.jsonl')),seal.queueSha256);
assert.equal(sha(read(root,'expansion.json')),seal.expansionSha256);
assert.equal(sha(read(root,'split.json')),seal.splitSha256);
const sites=lines(first,firstFile),census=lines(first,censusFile);
const labels=lines(root,'history/detail-v3-labels.jsonl');
const old=lines(root,'prior/detail-jsproof-feasibility.jsonl');
const raw=lines(root,'prior/detail-jsproof-raw-product.jsonl');
const gain=lines(root,'prior/detail-jsproof-raw-gain-diagnostics.jsonl').filter(x=>x.language==='javascript');
assert.equal(sites.length,123);assert.equal(new Set(sites.map(x=>x.id)).size,123);
assert.equal(old.length,123);assert.equal(gain.length,68);
const m=(rows,key)=>{const r=new Map(rows.map(x=>[key(x),x]));assert.equal(r.size,rows.length);return r;};
const labelMap=m(labels,x=>x.id),oldMap=m(old,x=>x.id),fileMap=m(json(root,'expansion.json'),x=>x.id),siteMap=m(sites,x=>x.id);
const rawMap=m(raw,x=>[x.phase,x.mode,x.file].join(':'));
const gainMap=m(gain,x=>[x.mode,x.file,x.nativeFact.id].join(':'));
const astCallsByFile=new Map();
function getAst(file){
 if(astCallsByFile.has(file))return astCallsByFile.get(file);
 const meta=fileMap.get(file), bytes=read(root,meta.path),s=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes);
 assert.equal(sha(bytes),meta.sha256);
 const cp=[0];for(const c of s)cp.push(cp.at(-1)+c.length);
 const u2cp=new Map(cp.map((x,i)=>[x,i]));
 const sf=ts.createSourceFile('source.js',s,ts.ScriptTarget.Latest,true,ts.ScriptKind.JS);
 assert.equal(sf.parseDiagnostics.length,0);
 const calls=new Map();
 function walk(n){
  if(ts.isCallExpression(n)||ts.isNewExpression(n)){
   const expr=n.expression,sel=ts.isPropertyAccessExpression(expr)?expr.name:ts.isElementAccessExpression(expr)?expr.argumentExpression:expr;
   calls.set([u2cp.get(n.getStart(sf)),u2cp.get(n.end),u2cp.get(sel.getStart(sf)),u2cp.get(sel.end)].join(':'),{node:n,expr,sel,sf});
  }
  ts.forEachChild(n,walk);
 }
 walk(sf);astCallsByFile.set(file,calls);return calls;
}
const coord=x=>[x.start,x.end,x.anchorStart,x.anchorEnd].join(':');
const isInternalMember=expr=>ts.isPropertyAccessExpression(expr)&&ts.isCallExpression(expr.expression)&&ts.isIdentifier(expr.expression.expression)&&expr.expression.expression.text==='require'&&expr.expression.arguments.length===1&&ts.isStringLiteral(expr.expression.arguments[0])&&expr.expression.arguments[0].text.startsWith('internal/');
function branchCases(n){
 let clause=n;
 while(clause&&!ts.isCaseClause(clause))clause=clause.parent;
 if(!clause||!ts.isStringLiteral(clause.expression)||!ts.isCaseBlock(clause.parent))return [];
 const cs=clause.parent.clauses, idx=cs.indexOf(clause), values=[clause.expression.text];
 // Only empty fallthrough branches are inherited: comments are not statements.
 for(let i=idx-1;i>=0;i--){const p=cs[i];if(!ts.isCaseClause(p)||!ts.isStringLiteral(p.expression)||p.statements.length!==0)break;values.unshift(p.expression.text);}
 return values;
}
const approvedAliases={'hybrid-KEM':'hybrid KEM','Hybrid KEM':'hybrid KEM'};
const lexCanon={
 'V3-R11-0120':{operation:'mac',family:'HMAC',role:'creation',predictionOperation:'mac',predictionRole:'mac-configuration',selector:'createHmac'},
 'V3-R11-0121':{operation:'mac',family:'HMAC',role:'update',predictionOperation:'mac',predictionRole:'update',selector:'update'},
 'V3-R11-0122':{operation:'mac',family:'HMAC',role:'finalization',predictionOperation:'mac',predictionRole:'mac',selector:'digest'},
 'V3-R12-0127':{operation:'constant-time-compare',family:'constant-time-compare',role:'verification',predictionOperation:'comparison',predictionRole:'comparison',selector:'timingSafeEqual'}
};
const crossTab={}, reconcile=[], proposals=[], audit=[];
for(const s of sites){
 const l=labelMap.get(s.id),o=oldMap.get(s.id);
 assert.ok(l&&o);assert.equal(l.file,s.file);assert.equal(coord(l),coord(s));assert.equal(l.provenance.sha256,s.sourceSha256);
 assert.equal(l.inclusion,'eligible');
 const cat=s.annotation.category, key=cat+'|'+o.category;crossTab[key]=(crossTab[key]??0)+1;
 const past={operation:l.operation,family:l.family,role:l.role,provider:l.provider,tier:l.evidenceTier};
 const exactPredictions=[];
 const call=getAst(s.file).get(coord(s));
 for(const mode of ['project','isolated']){
  const r=rawMap.get('final:'+mode+':'+s.file);assert.equal(r.sha256,s.sourceSha256);
  for(const f of r.facts.filter(x=>coord(x)===coord(s)))exactPredictions.push({mode,id:f.id,operation:f.operation,family:f.family,role:f.role,provider:f.provider,tier:f.evidenceTier});
 }
 let proposed=null, sourceClass='context-or-unknown';
 if(lexCanon[s.id]){
  const x=lexCanon[s.id];assert.equal(call?.sel.getText(call.sf),x.selector);
  assert.equal(l.operation,x.operation);assert.equal(l.family,x.family);assert.equal(l.role,x.role);
  assert.equal(exactPredictions.length,2);
  assert.ok(exactPredictions.every(p=>p.tier==='source-only'&&p.provider==='node:crypto'&&p.operation===x.predictionOperation&&p.role===x.predictionRole));
  sourceClass='supported-generic-public-source-site';
  proposed={old:past,proposed:{operation:x.operation,family:x.family,role:x.role,authority:'public-lexical-request',tier:'source-only-not-upgraded'},why:'parallel source-operation endpoint may resolve generic lifecycle by exact callee and const receiver; frozen strict label/prediction remain unchanged',contra:'constructor is not digest result; comparison does not establish successful signature verification or deployed authority'};
 }else if(s.file==='R28'&&call&&isInternalMember(call.expr)&&/^encapsulate-dispatch$|^decapsulate-dispatch$/.test(s.annotation.operation)){
  const cases=branchCases(call.node);
  const family=cases.every(x=>/^ML-KEM-(512|768|1024)$/.test(x))?'ML-KEM':cases.every(x=>/^MLKEM(?:768|1024)-(?:P256|P384|X25519)$/.test(x))?'hybrid KEM':null;
  assert.ok(cases.length>=2&&family);
  const operation=s.annotation.operation.replace('-dispatch',''),role=operation==='encapsulate'?'encapsulation':'decapsulation';
  assert.equal(l.operation,operation);assert.equal(approvedAliases[l.family]??l.family,family);assert.equal(l.role,role);
  assert.equal(exactPredictions.length,2);
  assert.ok(exactPredictions.every(p=>p.tier==='source-only'&&p.operation===operation&&(approvedAliases[p.family]??p.family)===family&&p.role===role));
  sourceClass='supported-source-dispatch-not-native-execution';
  proposed={old:past,proposed:{operation,family,role,authority:'internal-literal-request-unverified',tier:'source-only',kind:'dispatch'},why:'explicit switch cases and exact literal dispatch family/selector establish source-level KEM dispatch; hybrid-KEM spelling alone does not change semantics',contra:'shadowed ambient require and provider callback may implement arbitrary behavior; never assign authenticated provider identity'};
 }
 if(proposed){
  const changeId='JSBENCH-PROPOSAL-'+sha(s.id+':source-endpoint-only').slice(0,20);
  proposals.push({id:changeId,label:s.id,file:s.file,split:s.split,sourceSha256:s.sourceSha256,span:[s.start,s.end],selector:[s.anchorStart,s.anchorEnd],status:'pending-human-review-not-reference-edit',...proposed,repro:'jsbench-skeptic-reconcile.mjs; exact AST call, branch/receiver witnesses'});
 }
 reconcile.push({id:s.id,file:s.file,split:s.split,sourceSha256:s.sourceSha256,span:[s.start,s.end],selector:[s.anchorStart,s.anchorEnd],
  initial:{category:cat,operation:s.annotation.operation,family:s.annotation.family,role:s.annotation.role,availability:s.availability},
  prior:{category:o.category,reference:past},sourceClass,exactPredictions,
  primaryObstacle:sourceClass==='supported-generic-public-source-site'?'strict-evidence-tier-and-lifecycle':sourceClass==='supported-source-dispatch-not-native-execution'?'caller-provider-vs-requested-import-and-hybrid-spelling':cat==='privileged-name'?'unverified-privileged-loader-and-semantic-contract':cat==='caller-context'?'caller-package-context-not-provider-or-primitive':'opaque-receiver-local-helper-policy-or-job-context',
  authorityDecision:s.lexicalRequest?'public lexical request only':'authenticated-origin unavailable',
  contextDecision:s.annotation.context,uncertainty:'no execution, effective configuration, installed package or ownership proof',
  contrary:s.annotation.adverse,labelEdit:false,pendingHumanReview:true,exposure:'post-seal comparison to original label and historical predictions'});
}
for(const g of gain.filter(x=>x.mode==='project')){
 const n=g.nativeFact, p=rawMap.get('final:project:'+g.file), i=rawMap.get('final:isolated:'+g.file),
 b=rawMap.get('base:project:'+g.file), bi=rawMap.get('base:isolated:'+g.file);
 const x=p.facts.find(f=>f.id===n.id),y=i.facts.find(f=>f.id===n.id);
 assert.ok(x&&y);assert.deepEqual(x,y);assert.ok(!b.facts.some(f=>f.id===n.id)&&!bi.facts.some(f=>f.id===n.id));
 assert.equal(gainMap.get('isolated:'+g.file+':'+n.id)?.nativeFact.id,n.id);
 assert.equal(coord(x),coord(n));assert.equal(x.evidenceTier,'source-only');
 const c=getAst(g.file).get(coord(n));assert.ok(c);
 const row={id:n.id,file:g.file,split:g.split,sourceSha256:g.sourceSha256,span:[n.start,n.end],selector:[n.anchorStart,n.anchorEnd],modes:['project','isolated'],native:{operation:n.operation,family:n.family,role:n.role,provider:n.provider,tier:n.evidenceTier},originalStrict:g.strictDisposition,assignedLabels:g.assignedLabels,eligibleStrictGain:false,exactCall:true,runtime:'unavailable',authenticatedAuthority:'unavailable',pendingHumanReview:true};
 assert.equal(g.assignedLabels.length,0);
 if(g.file==='R15'){
  assert.equal(c.sel.getText(c.sf),'decode');assert.ok(ts.isPropertyAccessExpression(c.expr)&&ts.isIdentifier(c.expr.expression)&&c.expr.expression.text==='jws');
  const imp=c.sf.statements.flatMap(x=>ts.isVariableStatement(x)?x.declarationList.declarations:[]).find(x=>ts.isIdentifier(x.name)&&x.name.text==='jws');
  assert.ok(imp?.initializer&&ts.isCallExpression(imp.initializer)&&imp.initializer.expression.getText(c.sf)==='require'&&imp.initializer.arguments[0].text==='jws');
  const excluded=labels.filter(l=>l.file==='R15'&&coord(l)===coord(n));
  assert.equal(excluded.length,1);assert.equal(excluded[0].inclusion,'excluded');
  Object.assign(row,{kind:'token-decoding-dispatch',requestedModule:'jws',sourceDecision:'support parsing observation only; no signature verification',context:'literal module request, conditional token parsing',nearbyOriginal:{id:excluded[0].id,inclusion:'excluded',family:excluded[0].family,operation:excluded[0].operation,role:excluded[0].role},endpoint:'excluded-reference-diagnostic',contrary:'decode can return malformed or unverified token, caller must verify separately'});
 }else if(n.operation==='configuration'){
  assert.equal(c.sel.getText(c.sf),'normalizeAlgorithm');assert.ok(ts.isIdentifier(c.expr)&&c.node.arguments.length===2&&ts.isStringLiteral(c.node.arguments[1]));
  assert.ok(!labels.some(l=>l.file===g.file&&coord(l)===coord(n)));
  Object.assign(row,{kind:'algorithm-normalization-request',requestedModule:'internal/crypto/util',purposeLiteral:c.node.arguments[1].text,sourceDecision:'algorithm normalization call with literal requested operation-purpose; input-selected algorithm and resulting configuration unknown',endpoint:'unadjudicated-no-complete-census',contrary:'opaque helper may reject or transform algorithm; no crypto primitive is invoked by this syntax alone'});
 }else{
  assert.ok(isInternalMember(c.expr));const cases=branchCases(c.node);
  const match=sites.filter(s=>s.file===g.file&&coord(s)===coord(n));assert.equal(match.length,1);
  const site=siteMap.get(match[0].id), label=labelMap.get(site.id);assert.equal(label.inclusion,'eligible');
  const family=cases.every(x=>/^ML-KEM-/.test(x))?'ML-KEM':'hybrid KEM';
  assert.ok(cases.length>=2);assert.equal(approvedAliases[n.family]??n.family,family);
  Object.assign(row,{kind:'kem-dispatch',requestedModule:c.expr.expression.arguments[0].text,sourceCases:cases,sourceDecision:'exact branch family, dispatch member and role; source-only call not actual native KEM execution',endpoint:'candidate-source-site-diagnostic',referenceLabel:site.id,contrary:'ordinary CommonJS ambient require replacement or different native implementation invalidates authenticated/provider/runtime attribution'});
 }
 audit.push(row);
}
assert.equal(audit.length,34);assert.equal(new Set(audit.map(x=>x.id)).size,34);
assert.equal(audit.filter(x=>x.kind==='algorithm-normalization-request').length,25);
assert.equal(audit.filter(x=>x.kind==='kem-dispatch').length,8);
assert.equal(audit.filter(x=>x.kind==='token-decoding-dispatch').length,1);
assert.equal(proposals.length,12);
const write=(name,rows)=>{const b=rows.map(x=>JSON.stringify(x)).join('\n')+'\n';fs.writeFileSync(path.join(out,name),b,{flag:'wx'});return sha(b);};
const summary={record:'post-exposure-independent-reconciliation',firstSiteSha256:seal.siteHash,originalLabelsSha256:sha(read(root,'history/detail-v3-labels.jsonl')),historicalFeasibilitySha256:sha(read(root,'prior/detail-jsproof-feasibility.jsonl')),historicalRawReceiptSha256:sha(read(root,'prior/detail-jsproof-raw-product.jsonl')),crossTab,sites:reconcile.length,gainRows:audit.length,gainModeChecks:68,proposals:proposals.length,proposalStatus:'all pending independent human review; no label edits; not scoring inputs',sourceEndpointCandidates:{publicGeneric:4,kemDispatch:8},exactCallEvidence:34,allStrictGainRowsZero:true,dispute:'category counts coincide in aggregate but category definitions and memberships differ; no inferred agreement',strictUnchanged:true};
summary.reconcileSha256=write('detail-jsbench-skeptic-reconciliation.jsonl',reconcile);
summary.proposalsSha256=write('detail-jsbench-skeptic-proposals.jsonl',proposals);
summary.gainAuditSha256=write('detail-jsbench-skeptic-raw34.jsonl',audit);
write('detail-jsbench-skeptic-post-summary.jsonl',[summary]);
console.log(JSON.stringify(summary));
