// Native actual TS binder on synthetic inert source; no target execution.
import {analyzeJoseDeclarations} from '../src/lib/advanced-jose.mjs';
const p="import {jwtVerify} from 'jose';\n";
const h=a=>`jwtVerify(token,key,{algorithms:['${a}']})`;
const cases=[
 ['JD01-false-branch',p+`if(false){${h('HS256')}} if(flag){${h('RS256')}}`,['RS256:conditional-call']],
 ['JD02-true-else',p+`if(true){${h('RS256')}}else{${h('HS256')}}`,['RS256:conditional-call']],
 ['JD03-false-ternary',p+`const result=false?${h('HS256')}:${h('RS256')};`,['RS256:conditional-call']],
 ['JD04-true-ternary',p+`const result=true?${h('RS256')}:${h('HS256')};`,['RS256:conditional-call']],
 ['JD05-unknown-if',p+`if(flag){${h('HS256')}}else{${h('RS256')}}`,['HS256:conditional-call','RS256:conditional-call']],
 ['JD06-while-false',p+`while(false){${h('HS256')}} ${h('RS256')}`,['RS256:bound-call']],
 ['JD07-for-false',p+`for(;;){break;} for(;false;){${h('HS256')}}${h('RS256')}`,['RS256:bound-call']],
 ['JD08-do-while',p+`do{${h('HS256')}}while(false);`,['HS256:conditional-call']],
 ['JD09-short-and',p+`false&&${h('HS256')};true&&${h('RS256')};`,['RS256:bound-call']],
 ['JD10-short-or',p+`true||${h('HS256')};false||${h('RS256')};`,['RS256:bound-call']],
 ['JD11-unknown-shortcut',p+`flag&&${h('HS256')}; flag||${h('RS256')};`,['HS256:conditional-call','RS256:conditional-call']],
 ['JD12-dead-mock',p+`if(false){jest.mock('jose');} ${h('RS256')};`,['RS256:bound-call']],
 ['JD13-live-mock',p+`if(flag){jest.mock('jose');} ${h('RS256')};`,[],'partial'],
 ['JD14-parens-boolean',p+`if((false as boolean)){${h('HS256')}} ${h('RS256')};`,['RS256:bound-call']],
 ['JD15-nested-dead',p+`if(true){if(false){${h('HS256')}}} ${h('RS256')};`,['RS256:bound-call']],
 ['JD16-condition-call',p+`if(${h('RS256')}){${h('HS256')}}`,['HS256:conditional-call','RS256:conditional-call']],
 ['JD17-nullish-nonnull',p+`true??${h('HS256')};null??${h('RS256')};`,['RS256:bound-call']],
 ['JD18-unknown-nullish',p+`flag??${h('RS256')};`,['RS256:conditional-call']],
];
const results=analyzeJoseDeclarations(cases.map(([id,source],i)=>({ordinal:i+1,path:id+'.ts',source})));
const rows=cases.map(([id,,want,status='parsed'],i)=>{
 const r=results.rows[i],observed=r?.facts.map(v=>v.detail.algorithms.join(',')+':'+v.evidence).sort()??[];
 return {id,state:r?.status===status&&JSON.stringify(observed)===JSON.stringify([...want].sort())?'pass':'fail',expected:{status,facts:[...want].sort()},observed:{status:r?.status,facts:observed}};
});
console.log(JSON.stringify({counts:{pass:rows.filter(x=>x.state==='pass').length,fail:rows.filter(x=>x.state==='fail').length},rows}));process.exitCode=rows.some(x=>x.state==='fail')?1:0;
