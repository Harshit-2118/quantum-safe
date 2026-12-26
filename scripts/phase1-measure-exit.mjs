// Test-only child probe. Data travels on a dedicated pipe, never a scanner
// report, stdout or stderr. Peak includes native loader/runtime overhead.
import {writeSync} from 'node:fs';
process.once('exit',()=>{
 try{
  const r=process.resourceUsage();
  writeSync(3,JSON.stringify({maxRSSKiB:r.maxRSS,userCPUms:r.userCPUTime/1000,systemCPUms:r.systemCPUTime/1000,platform:process.platform,node:process.version})+'\n');
 }catch{/* no measurement channel; never mask primary exit */}
});
