import assert from 'node:assert/strict';
import { analyzeJavaScriptTls } from '../src/lib/javascript-tls';

const t="import * as tls from 'node:tls';\n";
const h="import https from 'node:https';\n";
const path='fixture.ts';
const canary='QSAFE_TLS_PRIVATE_SOURCE_7731';
type Site={consumer:string;settings?:Record<string,string>;role?:string;confidence?:string;line?:number;column?:number};
const check=(consumer:string,settings?:Record<string,string>,more:Partial<Site>={}):Site=>({consumer,settings,...more});
const connect=(settings?:Record<string,string>,more:Partial<Site>={})=>check('node.tls.connect',settings,more);
const request=(settings?:Record<string,string>,more:Partial<Site>={})=>check('node.https.request',settings,more);
const get=(settings?:Record<string,string>,more:Partial<Site>={})=>check('node.https.get',settings,more);
const config=(consumer:string,settings?:Record<string,string>)=>check(consumer,settings,{role:'configuration-only'});
const agent=(settings?:Record<string,string>)=>config('node.https.agent',settings);
const ctx=(settings?:Record<string,string>)=>config('node.tls.context',settings);
const env=(settings?:Record<string,string>)=>config('node.tls.environment',settings);
type Fixture={id:string;title:string;source:string;sites:Site[];limited?:true;path?:string};
const fixtures:Fixture[]=[
 {id:'TLS-N01',title:'ESM namespace explicit options; hostname distinct',source:t+`tls.connect({rejectUnauthorized:false, servername:'${canary}', ca:'${canary}',minVersion:'TLSv1.2',maxVersion:'TLSv1.3'});`,sites:[connect({'trust-chain':'disabled','hostname-check':'default','server-hostname':'present','ca-source':'custom','min-version':'tls1.2','max-version':'tls1.3'},{role:'client',line:2,column:1,confidence:'high'})]},
 {id:'TLS-N02',title:'bare named import alias',source:"import {connect as c} from 'tls'; c({rejectUnauthorized:true});",sites:[connect({'trust-chain':'enabled'})]},
 {id:'TLS-N03',title:'CommonJS destructuring alias',source:"const {connect: open} = require('node:tls'); open({servername:''});",sites:[connect({'server-hostname':'omitted','trust-chain':'default'})]},
 {id:'TLS-N04',title:'CommonJS namespace alias and constant member key',source:"const a=require('tls'); const b=a; const field='connect'; b[field]({});",sites:[connect({'trust-chain':'default'})]},
 {id:'TLS-N05',title:'TypeScript import equals and type assertion',source:"import tls = require('tls'); const opts = ({rejectUnauthorized:false} as const); tls.connect(opts);",sites:[connect({'trust-chain':'disabled'})]},
 {id:'TLS-N06',title:'Type-only imports confer no runtime proof',source:"import type {connect as fake} from 'node:tls'; fake({rejectUnauthorized:false});",sites:[]},
 {id:'TLS-N07',title:'TS-looking local namespace is not provider',source:"import {connect} from './tls'; connect({rejectUnauthorized:false});",sites:[]},
 {id:'TLS-N08',title:'shadowed require and function parameter',source:"function x(require: any) {const a=require('tls'); a.connect({rejectUnauthorized:false});}",sites:[]},
 {id:'TLS-N09',title:'lexically shadowed namespace',source:t+"function a(tls: any){tls.connect({rejectUnauthorized:false});}\ntls.connect({});",sites:[connect({'trust-chain':'default'},{line:3})]},
 {id:'TLS-N10',title:'browser fetch is not Node',source:"fetch('/tls', {rejectUnauthorized:false}); const tls={connect:fetch}; tls.connect({rejectUnauthorized:false});",sites:[]},
 {id:'TLS-N11',title:'module reassignment prevents attribution',source:"let tls=require('tls'); tls=load(); tls.connect({rejectUnauthorized:false});",sites:[]},
 {id:'TLS-N12',title:'provider method mutation via alias prevents attribution',source:"const tls=require('tls'); let a=tls; a.connect=notNode; a=local; tls.connect({rejectUnauthorized:false});",sites:[]},
 {id:'TLS-N13',title:'late explicit field overrides opaque spread',source:t+"tls.connect({...runtime, rejectUnauthorized:false});",sites:[connect({'trust-chain':'disabled','ca-source':'unknown'},{confidence:'conditional'})]},
 {id:'TLS-N14',title:'late opaque spread clears explicit evidence',source:t+"tls.connect({rejectUnauthorized:false,...runtime});",sites:[connect({'trust-chain':'unknown'},{confidence:'conditional'})]},
 {id:'TLS-N15',title:'known spread and last repeated field',source:t+"const opts={rejectUnauthorized:false,minVersion:'TLSv1.1'}; tls.connect({...opts,rejectUnauthorized:true});",sites:[connect({'trust-chain':'enabled','min-version':'tls1.1'})]},
 {id:'TLS-N16',title:'tracked computed write through immutable alias',source:t+"const opts={rejectUnauthorized:false}; const alias=opts; const field='rejectUnauthorized'; alias[field]=true; tls.connect(opts);",sites:[connect({'trust-chain':'enabled'})]},
 {id:'TLS-N17',title:'write after consumer does not change earlier snapshot',source:t+"const opts={rejectUnauthorized:false}; tls.connect(opts); opts.rejectUnauthorized=true; tls.connect(opts);",sites:[connect({'trust-chain':'disabled'}),connect({'trust-chain':'enabled'})]},
 {id:'TLS-N18',title:'conditional mutation and later unconditional correction',source:t+"const opts={rejectUnauthorized:false}; if(flag) opts.rejectUnauthorized=true; tls.connect(opts); opts.rejectUnauthorized=true; tls.connect(opts);",sites:[connect({'trust-chain':'unknown'}),connect({'trust-chain':'enabled'})]},
 {id:'TLS-N19',title:'delete and then unsupported dynamic mutation',source:t+"const opts={rejectUnauthorized:false}; delete opts.rejectUnauthorized; tls.connect(opts); opts[k]=true; tls.connect(opts);",sites:[connect({'trust-chain':'default'}),connect({'trust-chain':'unknown'})]},
 {id:'TLS-N20',title:'unknown escape invalidates full option object',source:t+"const opts={rejectUnauthorized:false}; edit(opts); tls.connect(opts);",sites:[connect({'trust-chain':'unknown','ca-source':'unknown'})]},
 {id:'TLS-N21',title:'simple wrapper return and callback identity',source:t+"const opts=()=>({rejectUnauthorized:false,checkServerIdentity(){}}); tls.connect(opts());",sites:[connect({'trust-chain':'disabled','hostname-check':'custom'})]},
 {id:'TLS-N22',title:'unsupported branchy wrapper is unknown',source:t+"function opts(){if (flag) return {rejectUnauthorized:false}; return {}; } tls.connect(opts());",sites:[connect({'trust-chain':'unknown'},{confidence:'conditional'})]},
 {id:'TLS-N23',title:'explicit builtin checker vs runtime callback',source:t+"tls.connect({checkServerIdentity:tls.checkServerIdentity}); tls.connect({checkServerIdentity:runtimeVerifier});",sites:[connect({'hostname-check':'enabled'}),connect({'hostname-check':'unknown'})]},
 {id:'TLS-N24',title:'Node overloaded port/host options safe',source:t+`tls.connect(443, {rejectUnauthorized:false}, () => {}); tls.connect(443,'${canary}',{servername:'${canary}'});`,sites:[connect({'trust-chain':'disabled'}),connect({'server-hostname':'present'})]},
 {id:'TLS-N25',title:'secure context is configuration-only; supplied object joined without raw data',source:t+`const ctx=tls.createSecureContext({ca:['${canary}'], key:'${canary}', minVersion:'TLSv1.3',maxVersion:'TLSv1.2'}); tls.connect({secureContext:ctx, minVersion:'TLSv1.1'});`,sites:[ctx({'ca-source':'custom','configuration-conflict':'present'}),connect({'context':'supplied','ca-source':'unknown','min-version':'unknown'})]},
 {id:'TLS-N26',title:'HTTPS URL credentials and query discarded',source:h+`https.get('https://user:${canary}@domain.invalid/a?secret=${canary}', {rejectUnauthorized:false},()=>{});`,sites:[get({'trust-chain':'disabled','server-hostname':'omitted'})]},
 {id:'TLS-N27',title:'nearby Agent not automatically assigned',source:h+"const a = new https.Agent({rejectUnauthorized:false}); https.request({rejectUnauthorized:true});",sites:[agent({'trust-chain':'disabled'}),request({'trust-chain':'enabled','agent':'default'})]},
 {id:'TLS-N28',title:'bound native Agent explicit options take precedence',source:h+"const a = new https.Agent({rejectUnauthorized:false}); const alias=a; https.request({rejectUnauthorized:true,agent:alias});",sites:[agent({'trust-chain':'disabled'}),request({'trust-chain':'disabled','agent':'supplied'})]},
 {id:'TLS-N29',title:'unresolved custom/reconfigured Agent produces unknown request policy',source:h+"const a = new https.Agent({rejectUnauthorized:false}); a.options.rejectUnauthorized=true; https.request({agent:a}); https.get({agent:other,rejectUnauthorized:false});",sites:[agent({'trust-chain':'disabled'}),request({'trust-chain':'unknown','agent':'unknown'}),get({'trust-chain':'unknown','agent':'unknown'})]},
 {id:'TLS-N30',title:'literal environment scope with proven consumer, no assumed applied state',source:t+"process.env['NODE_TLS_REJECT_UNAUTHORIZED']='0'; tls.connect({});",sites:[env({'environment-policy':'explicit-disable'}),connect({'trust-chain':'default'})]},
 {id:'TLS-N31',title:'unrelated or shadowed process writes not attributed',source:t+"function f(process:any){process.env.NODE_TLS_REJECT_UNAUTHORIZED='0'; tls.connect({}); } function g(){process.env.NODE_TLS_REJECT_UNAUTHORIZED='0'; }",sites:[connect({'trust-chain':'default'})]},
 {id:'TLS-N32',title:'dynamic environment inputs omitted',source:t+`process.env.NODE_TLS_REJECT_UNAUTHORIZED=input; process.env.NODE_TLS_REJECT_UNAUTHORIZED='${canary}'; tls.connect({});`,sites:[connect({'trust-chain':'default'})]},
 {id:'TLS-N33',title:'node:process import alias and conditional assignment',source:t+"import proc from 'node:process';\nif(flag)proc.env.NODE_TLS_REJECT_UNAUTHORIZED='1'; tls.connect({});",sites:[check('node.tls.environment',{'environment-policy':'explicit-enable'},{role:'configuration-only',confidence:'conditional'}),connect({'trust-chain':'default'})]},
 {id:'TLS-N34',title:'server and misleading verification options outside scope',source:t+"tls.createServer({rejectUnauthorized:false}); const x={verify:false}; x.verify;",sites:[]},
 {id:'TLS-N35',title:'CRLF and same-line UTF-16 columns kept distinct',source:t.replace(/\n/g,'\r\n')+"const x='😀'; tls.connect({}); tls.connect({});",sites:[connect(undefined,{line:2,column:15}),connect(undefined,{line:2,column:32})]},
 {id:'TLS-N36',title:'unknown legacy option does not prove negotiation or named version',source:t+"tls.connect({secureProtocol:'TLSv1_method'}); tls.connect({minVersion:runtime});",sites:[connect({'min-version':'unknown','max-version':'unknown'}),connect({'min-version':'unknown','max-version':'default'})]},
 {id:'TLS-N37',title:'malformed TypeScript fails closed',source:t+"tls.connect({rejectUnauthorized:false, );",sites:[],limited:true},
 {id:'TLS-N38',title:'input bound discards oversize source conservatively',source:t+"/*"+'x'.repeat(180_000)+"*/ tls.connect({});",sites:[],limited:true},
 {id:'TLS-N39',title:'reassigned object alias cannot hide a prior mutation',source:t+"const opts={rejectUnauthorized:false}; let alias=opts; alias.rejectUnauthorized=true; alias={}; tls.connect(opts);",sites:[connect({'trust-chain':'unknown'})]},
 {id:'TLS-N40',title:'unknown overload and spread call do not fabricate option values',source:t+"tls.connect(...runtime); tls.connect(portMaybe, {rejectUnauthorized:false});",sites:[connect({'trust-chain':'unknown'}),connect({'trust-chain':'unknown'})]},
 {id:'TLS-N41',title:'literal strings and comments are not syntax evidence',source:"// tls.connect({rejectUnauthorized:false})\nconst s='https.get';",sites:[]},
 {id:'TLS-N44',title:'provider namespace escape is not attributed',source:t+"changeModule(tls); tls.connect({rejectUnauthorized:false});",sites:[]},
 {id:'TLS-N45',title:'legacy and explicit version conflict is not a confirmed interval',source:t+"tls.connect({secureProtocol:'TLS_method',minVersion:'TLSv1.2'});",sites:[connect({'min-version':'unknown','max-version':'unknown','configuration-conflict':'present'})]},
 {id:'TLS-N42',title:'foreign function body mutation can affect shared option values',source:t+"const opts={rejectUnauthorized:false}; mutate(); tls.connect(opts); function mutate(){opts.rejectUnauthorized=true;}",sites:[connect({'trust-chain':'unknown'})]},
];

for(const f of fixtures){
  const file=f.path??path;
  const r=analyzeJavaScriptTls([{path:file,source:f.source}]);
  assert.equal(r.limited,Boolean(f.limited),f.id+' limited');
  assert.deepEqual(r.observations.map(x=>x.consumer),f.sites.map(s=>s.consumer),f.id+' sites');
  assert.ok(!JSON.stringify(r).includes(canary),f.id+' source redaction');
  for(const [i,o] of r.observations.entries()){
    const e=f.sites[i];
    assert.deepEqual(Object.keys(o).sort(),['column','confidence','consumer','file','line','role','settings'],f.id+' row keys');
    assert.equal(o.file,file,f.id+' internal filename');
    assert.ok(o.line>=1&&o.column>=1,f.id+' coordinates');
    const m=Object.fromEntries(o.settings.map(s=>[s.name,s.value]));
    assert.equal(Object.keys(m).length,o.settings.length,f.id+' unique settings');
    for(const [name,value] of Object.entries(e.settings??{}))assert.equal(m[name],value,f.id+' '+name);
    if(e.role)assert.equal(o.role,e.role,f.id+' role');
    if(e.confidence)assert.equal(o.confidence,e.confidence,f.id+' confidence');
    if(e.line)assert.equal(o.line,e.line,f.id+' line');
    if(e.column)assert.equal(o.column,e.column,f.id+' column');
    assert.ok(!('negotiation' in o)&&!('certificate' in o)&&!('readiness' in o),f.id+' scope');
  }
  console.log(f.id+' '+f.title);
}
const multi=analyzeJavaScriptTls([
  {path:'isolated-a.ts',source:t+'tls.connect({});'},
  {path:'isolated-b.ts',source:"tls.connect({rejectUnauthorized:false});"},
]);
assert.equal(multi.limited,false);
assert.equal(multi.observations.length,1);
assert.equal(multi.observations[0].file,'isolated-a.ts');
console.log('TLS-N43 No virtual-file binding leakage');
console.log('45 Node/TypeScript TLS behavior cases passed');
