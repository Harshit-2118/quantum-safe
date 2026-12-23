// Supplemental conservative prototype authority challenge.
import {scanText} from '../src/lib/scanner.ts';import{annotateSource}from'../src/lib/source-context.ts';
const cases=[
 {id:'FP04-ASSIGN-PROTOTYPE-CHAIN',source:'({}).constructor.prototype.__defineSetter__("N",custom);',known:false},
 {id:'FP04-ASSIGN-PROTOTYPE-ALIAS',source:'const p=({}).constructor.prototype;configure(p);',known:false},
 {id:'FP04-ASSIGN-PLAIN',source:'const harmless=other;',known:true},
];
const records=[];
for(const c of cases){const source='import {scryptSync} from "node:crypto";\n'+c.source+'\nconst opts=Object.assign({}, {N:1024});scryptSync(p,s,32,opts);';
 let got=null,status;try{const result=annotateSource(source,'fixture.ts',scanText(source,'fixture.ts'));status=result.status;got=result.findings.find(f=>f.dataFlow?.kdf)?.dataFlow.kdf.parameters.N??null;}catch{status='error'}
 const want=c.known?1024:null;records.push({id:c.id,state:status==='parsed'&&got===want?'pass':'fail',expectedN:want,actualN:got,status,mode:'actual-typescript-parser'});}
const summary=Object.fromEntries(['pass','fail','skip'].map(s=>[s,records.filter(r=>r.state===s).length]));
console.log(JSON.stringify({summary,records},null,2));if(summary.fail)process.exitCode=1;
