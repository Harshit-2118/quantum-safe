// Installed qualification must use the actual tsx launcher and commands.
const installed = process.env.QS_PHASE7_INSTALLED === '1';
const launcher = installed ? ['--import','tsx'] : ['--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import','./scripts/test-phase1-writer-loader.mjs'];
// Offline review-pair seam with actual scanner/comparator/build children.
// Only the launcher availability/resolution is substituted for missing tsx;
// The offline branch retains the missing-toolchain negative control.
import {resolve,join} from 'node:path';import {pathToFileURL} from 'node:url';import {mkdtempSync,mkdirSync,writeFileSync,readFileSync,existsSync,rmSync,readdirSync} from 'node:fs';
import {tmpdir} from 'node:os';import {spawnSync} from 'node:child_process';import {createHash} from 'node:crypto';import assert from 'node:assert/strict';
const root=resolve(process.argv[2]||'.'),python=process.argv[3]||'python3',select=process.argv[4]?new Set(process.argv[4].split(',')):null;
const imp=name=>import(pathToFileURL(join(root,'scripts',name)).href);
const {runPair,parsePairArgs,boundedChild}=await imp('review-pair.ts');
const {verifyArtifacts}=await imp('review-pair-contract.ts'),{explainFolder,worksheet}=await imp('explain-review-pair.ts');
const tmp=mkdtempSync(join(tmpdir(),'qs7-review-'));
const a=join(tmp,'a'),b=join(tmp,'b'),c=join(tmp,'c');for(const d of [a,b,c])mkdirSync(d);
const src="import {createHash as h} from 'node:crypto';\nh('md5');\n// PRIVATE_QS7_REVIEW_MARKER\n";
writeFileSync(join(a,'inert.js'),src);writeFileSync(join(b,'inert.js'),src.replace('md5','sha256'));writeFileSync(join(c,'inert.js'),src+'const invalid = ;');
const children=[],rows=[];
const sha=x=>createHash('sha256').update(x).digest('hex'), loader=[...launcher];
const original=spawnSync(process.execPath,[...loader,join(root,'scripts/review-pair.ts'),'--demo','--python',python,'--out',join(tmp,'installed-original'),'--json'],{cwd:root,encoding:'utf8',timeout:120000});
const originalStatus=(()=>{try{return JSON.parse(original.stdout).status}catch{return 'invalid-receipt'}})();
const deps=installed ? {} : {
 available:async(exe)=>{
  const probe=await boundedChild([exe,'-I','-S','-B','-c','import sys; print(".".join(map(str,sys.version_info[:3])))']);
  if(probe.code!==0)throw Error('unavailable');
  return {nodeVersion:process.versions.node,pythonVersion:probe.stdout.toString().trim(),pythonPath:exe};
 },
 execute:async(phase,argv,signal)=>{
  // Fixed trusted scanner-owned commands only, no target code and no fake receipts.
  let command=[...argv];if(command[1]===join(root,'node_modules','tsx','dist','cli.mjs')){
   if(![join(root,'scripts/cli.ts'),join(root,'scripts/compare-reports.ts')].includes(command[2]))throw Error('unapproved adapter');
   command=[command[0],...loader,...command.slice(2)];
  }else if(command[3]!==join(root,'scripts/build-review-desk.mjs'))throw Error('unapproved child');
  const child=await boundedChild(command,signal);children.push({phase,exit:child.code,stdoutSha256:sha(child.stdout),stdoutBytes:child.stdout.length});return child;
 }
};
const pair=(name,x,y,details=false)=>runPair(parsePairArgs([x,y,'--python',python,'--out',join(tmp,name),...(details?['--detailed']:[]),'--json']),deps);
const test=async(id,expected,fn)=>{if(select&&!select.has(id))return;try{rows.push({id,expected,pass:!!(await fn()),observed:'actual assertion'});}catch(e){rows.push({id,expected,pass:false,observed:'exception or unavailable artifact'})}};
try{
 const detailed=await pair('detail',a,b,true),restricted=await pair('restrict',a,b,false),partial=await pair('partial',a,c,false);
 const detailedPath=join(tmp,'detail'),restrictedPath=join(tmp,'restrict'),partialPath=join(tmp,'partial');
 if(installed) await test('pair-installed-status','installed demo completes with verified output',async()=>{
   assert.equal(original.status,0);
   assert.equal(originalStatus,'complete');
   await verifyArtifacts(join(tmp,'installed-original'));
   return true;
 });
 else await test('pair-installed-status','actual standalone installed entry reports toolchain unavailable without publishing',()=>original.status===4&&originalStatus==='toolchain-unavailable'&&!existsSync(join(tmp,'installed-original')));
 await test('pair-detailed','actual detailed scan, compare, build, validate and publish complete',()=>detailed.exit===0&&detailed.phase==='done'&&readdirSync(detailedPath).sort().join(',')==='README.md,comparison.json,manifest.json,review.html');
 await test('pair-restricted','actual restricted pair verifies all four artifacts',async()=>restricted.exit===0&&(await verifyArtifacts(restrictedPath)).files.length===3);
 await test('pair-refuse-overwrite','actual second pair refuses overwriting existing output bytes',async()=>{if(!existsSync(detailedPath))return false;const p=join(detailedPath,'manifest.json'),h=sha(readFileSync(p));return (await pair('detail',a,b,true)).exit===3&&sha(readFileSync(p))===h});
 await test('pair-partial','actual malformed second source yields partial pair and truthful incomplete receipt',()=>partial.exit===2&&partial.phase==='done'&&existsSync(join(partialPath,'manifest.json')));
 await test('pair-html-privacy','static built viewer and restricted comparison exclude source marker, root, filename',()=>[join(restrictedPath,'comparison.json'),join(restrictedPath,'review.html')].every(p=>['PRIVATE_QS7_REVIEW_MARKER',tmp,'inert.js'].every(t=>!readFileSync(p,'utf8').includes(t))));
 await test('explain-detailed','actual detail artifact is verified then explained without claiming runtime',async()=>{const e=await explainFolder(detailedPath);return e.explanation&&!e.explanation.restricted});
 await test('explain-restricted','actual restricted artifact explanation keeps site correspondence withheld',async()=>{const e=await explainFolder(restrictedPath);return e.explanation.restricted});
 await test('worksheet-pending','actual verified local explanation worksheet leaves every decision pending human review',async()=>{const w=worksheet(await explainFolder(restrictedPath));return w.evidence==='static-only'&&w.questions.length===4&&w.questions.every(q=>q.state==='pending-human-review')});
 await test('pair-tamper','altered comparison bytes rejected by trusted artifact verifier and explanation',async()=>{const p=join(detailedPath,'comparison.json'),raw=readFileSync(p);writeFileSync(p,Buffer.concat([raw,Buffer.from(' ')]));try{await assert.rejects(verifyArtifacts(detailedPath));await assert.rejects(explainFolder(detailedPath));return true}finally{writeFileSync(p,raw)}});
 const repeated=(!select||select.has('pair-repeat')||select.has('explain-repeat'))?await pair('repeat',a,b,false):null;
 await test('pair-repeat','actual repeated restricted scan produces comparable counts and identical trusted viewer',async()=>{const r=repeated;return restricted.exit===0&&r.exit===0&&r.comparison.before===restricted.comparison.before&&r.comparison.after===restricted.comparison.after&&sha(readFileSync(join(tmp,'repeat','review.html')))===sha(readFileSync(join(restrictedPath,'review.html')))});
 await test('explain-repeat','fresh actual restricted artifact explains equivalent semantic counts and pending questions',async()=>{const x=await explainFolder(restrictedPath),y=await explainFolder(join(tmp,'repeat'));return JSON.stringify(x.explanation)===JSON.stringify(y.explanation)&&JSON.stringify(worksheet(x))===JSON.stringify(worksheet(y))});
 const reduce=r=>({exit:r.exit,phase:r.phase,status:r.status});
 console.log(JSON.stringify({rows,children,original:{exit:original.status,status:originalStatus},pairs:{detailed:reduce(detailed),restricted:reduce(restricted),partial:reduce(partial)},pass:rows.filter(x=>x.pass).length,fail:rows.filter(x=>!x.pass).length}));
 process.exitCode=rows.some(x=>!x.pass)?1:0;
}finally{rmSync(tmp,{recursive:true,force:true})}
