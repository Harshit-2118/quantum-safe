import assert from 'node:assert/strict';
import {scanRecoveryJavaScript} from '../src/lib/recovery-javascript.mjs';
const imported="import {webcrypto as web} from 'node:crypto';";
const call="web?.subtle?.digest('SHA-256',bytes)";
const choose=(a,b,pre='')=>"import * as cryptoApi from 'node:crypto';"+pre+
  "const selected=flag?"+a+":"+b+";selected.subtle.digest('SHA-256',bytes)";
const cases=[
  [choose('cryptoApi.webcrypto','cryptoApi.webcrypto'),true],
  [choose('cryptoApi.webcrypto','foreign.webcrypto'),false],
  [choose('cryptoApi.webcrypto','cryptoApi.other'),false],
  [choose('cryptoApi.webcrypto','cryptoApi.webcrypto','consume(cryptoApi);'),false],
  [choose('cryptoApi.webcrypto','cryptoApi.webcrypto','cryptoApi.webcrypto=other;'),false],
  [imported+call,true],
  [imported+"const x=web;x?.subtle?.digest('SHA-256',bytes)",true],
  ["import {webcrypto as web} from 'foreign';"+call,false],
  [imported+"function f(web){return "+call+"}",false],
  [imported+"const f=web?.subtle?.digest;f('SHA-256',bytes)",false],
  [imported+"web.subtle.digest=mock;"+call,false],
  [imported+"consume(web);"+call,false],
  [imported+"web?.subtle?.digest(...args)",false],
  [imported+"web?.subtle?.[key]('SHA-256',bytes)",false],
  [imported+"let w=web;w=opaque;w?.subtle?.digest('SHA-256',bytes)",false],
];
for(const language of ['javascript','typescript']){
  for(const [code,expected] of cases){
    const report=scanRecoveryJavaScript(code,language);
    const facts=report.facts.filter(x=>x.provider==='webcrypto'&&x.operation==='digest');
    assert.equal(facts.length,Number(expected),code);
    if(expected)assert.equal(facts[0].evidenceTier,'source-only');
  }
}
console.log(JSON.stringify({checks:cases.length*2}));
