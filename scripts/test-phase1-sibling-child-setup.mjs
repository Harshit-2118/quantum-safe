// Test-only isolated child setup. It cannot touch paths outside its owned
// fixture directory; real product calls are otherwise untouched.
import fsp from 'node:fs/promises';
import {constants,lstatSync,realpathSync} from 'node:fs';
import {dirname,resolve,basename,relative,isAbsolute,sep} from 'node:path';
import {tmpdir} from 'node:os';
import {syncBuiltinESMExports} from 'node:module';
import {createHash} from 'node:crypto';
const mask=process.env.QS_PHASE1_TEST_UMASK;
if(mask!==undefined){
 if(!['000','022','077'].includes(mask))throw Error('Invalid isolated test mask');
 process.umask(parseInt(mask,8));
}
const root=process.env.QS_PHASE1_TEST_COLLISION_ROOT??process.env.QS_PHASE1_TEST_OBSERVER_ROOT;
const observer=process.env.QS_PHASE1_TEST_OBSERVER_ID;
const collide=process.env.QS_PHASE1_TEST_COLLISION_ROOT!==undefined;
if(observer&&!/^[ab]$/.test(observer))throw Error('Invalid observer ID');
if(root){
 const d=resolve(root),rel=relative(realpathSync(tmpdir()),d);
 if(isAbsolute(rel)||rel.startsWith('..'+sep)||rel==='..'||!basename(d).startsWith('phase1-sibling-candidate-')||
    d!==realpathSync(d)||!lstatSync(d).isDirectory()||!lstatSync(resolve(d,'fixture-marker')).isFile())throw Error('Invalid collision fixture');
 const oldOpen=fsp.open;
 let collided=false;
 fsp.open=async function(path,flags,...args){
  const ex=typeof flags==='string'?flags.includes('x'):typeof flags==='number'&&(flags&constants.O_EXCL)!==0;
  if(collide&&!collided&&ex&&typeof path==='string'&&dirname(resolve(path))===d){
   collided=true;
   const handle=await oldOpen(path,'wx',0o600);
   try{await handle.writeFile('inert injected collision sentinel');}finally{await handle.close();}
   // The actual subsequent exclusive open now gets a real EEXIST.
  }
  const result=await oldOpen(path,flags,...args);
  if(observer&&ex&&typeof path==='string'&&dirname(resolve(path))===d){
   const stat=await result.stat();
   const record=await oldOpen(resolve(d,'observer-'+observer+'.json'),'wx',0o600);
   try{await record.writeFile(JSON.stringify({temporaryNameHash:createHash('sha256').update(basename(path)).digest('hex'),mode:stat.mode&0o777,randomNameShape:/^\.qs-private-[0-9a-f]{32}\.tmp$/.test(basename(path))}));}finally{await record.close();}
  }
  return result;
 };
 syncBuiltinESMExports();
}
