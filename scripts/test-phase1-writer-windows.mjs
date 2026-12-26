// Optional native Windows-only check. Run in a user-authorized, disposable
// scratch directory; only synthetic outputs and read-only Get-Acl. No ACL
// changes, account inspection beyond current owner comparison, or project IO.
import assert from 'node:assert/strict';
import * as fs from 'node:fs/promises';
import {spawnSync} from 'node:child_process';
import path from 'node:path';
import {writePrivateArtifact} from '../src/lib/private-atomic-writer.mjs';
const runAcl=file=>{
 const command=[
 "$ErrorActionPreference = 'Stop'",
 "$a = Get-Acl -LiteralPath $env:QS_PHASE1_ACL_FIXTURE",
 "$owner = $a.GetOwner([System.Security.Principal.SecurityIdentifier]).Value",
 "$current = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value",
 "$trusted = @($owner, $current, 'S-1-5-18','S-1-5-32-544')",
 "$rules = @($a.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))",
 "$other = @($rules | Where-Object { $_.AccessControlType -eq 'Allow' -and (([int64]$_.FileSystemRights -band 1) -ne 0) -and ($trusted -notcontains $_.IdentityReference.Value) })",
 "$broad = @($other | Where-Object { @('S-1-1-0','S-1-5-11','S-1-5-32-545','S-1-5-32-546') -contains $_.IdentityReference.Value })",
 "[pscustomobject]@{ ownerMatchesCurrent = ($owner -eq $current); accessRules = $rules.Count; inheritedRules = @($rules | Where-Object { $_.IsInherited }).Count; nonOwnerNonAdminReadAllows = $other.Count; broadReadAllows = $broad.Count; aclProtected = $a.AreAccessRulesProtected } | ConvertTo-Json -Compress"
 ].join('; ');
 const r=spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-Command',command],{encoding:'utf8',timeout:15000,env:{...process.env,QS_PHASE1_ACL_FIXTURE:file}});
 if(r.status!==0)return{available:false,exit:r.status,reason:'Get-Acl unavailable or failed'};
 return{available:true,exit:0,...JSON.parse(r.stdout.trim())};
};
if(process.platform!=='win32'){
 for(const id of ['windows-ordinary-creation','windows-replacement-acl'])console.log(JSON.stringify({id,status:'skip',reason:'Requires native Windows Node and authorized disposable scratch directory'}));
 process.exitCode=2;
}else{
 let base;const results=[];
 try{
  const approved=process.argv[2];assert(approved&&path.isAbsolute(approved));
  const parent=await fs.realpath(approved);assert((await fs.lstat(parent)).isDirectory());
  // mkdtemp exclusively creates a new directory; don't inspect any other
  // files or change inherited ACLs.
  base=await fs.mkdtemp(path.join(parent,'qs-phase1-windows-'));
  const output=path.join(base,'report.json');
  await writePrivateArtifact(output,'invented-first',{policy:'create-only'});assert.equal(await fs.readFile(output,'utf8'),'invented-first');
  const created=runAcl(output);
  const accepted=created.available&&created.ownerMatchesCurrent&&created.nonOwnerNonAdminReadAllows===0;
  results.push({id:'windows-ordinary-creation',status:accepted?'pass':'disputed',observed:{completeBytes:true,acl:created,restrictedDaclObservation:accepted}});
  await writePrivateArtifact(output,'invented-next',{policy:'replace'});assert.equal(await fs.readFile(output,'utf8'),'invented-next');assert.deepEqual(await fs.readdir(base),['report.json']);
  const replaced=runAcl(output);
  const safe=created.available&&replaced.available&&replaced.ownerMatchesCurrent&&replaced.nonOwnerNonAdminReadAllows===0&&replaced.nonOwnerNonAdminReadAllows<=created.nonOwnerNonAdminReadAllows;
  results.push({id:'windows-replacement-acl',status:safe?'pass':'disputed',observed:{completeReplacement:true,tempEntries:0,priorAcl:created,finalAcl:replaced,restrictedDaclObservation:safe}});
 }catch(e){results.push({id:'windows-harness',status:'fail',reason:e.name??'Error'});}
 finally{if(base)await fs.rm(base,{recursive:true,force:true});}
 for(const row of results)console.log(JSON.stringify(row));
 process.exitCode=results.some(x=>x.status==='fail')?1:results.some(x=>x.status!=='pass')?2:0;
}
