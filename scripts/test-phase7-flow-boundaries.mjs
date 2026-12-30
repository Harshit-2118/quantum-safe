import assert from 'node:assert/strict';
import {annotateJavaScriptProject} from '../src/lib/javascript-project.ts';

const variants=[
  ["if(flag){f=c.createHash}else{f=c.createHash}",true],
  ["if(flag){f=c.createHash}else{f=other}",false],
  ["if(flag)f=c.createHash",false],
  ["f=c.createHash",true],
  ["f=c.createHash; f=foreign",false],
  ["f=c.createHash; expose(c)",false],
  ["c.createHash=other; f=c.createHash",false],
  ["f=c.createHash; mutate(f)",false],
  ["f=c.createHash; for(const x of []){f=c.createHash}",true],
  ["f=c.createHash; for(const x of items){f=foreign}",false],
];
const guards=[
  ['if(false)return;',true],
  ['if(flag)return;',false],
  ['if(true)return;',false],
  ['if(false)return;else return;',false],
  ['if(false)return x("sha512");',false],
  ['return;',false],
];
let passed=0;
for(const ext of ['js','ts']){
  function check(source, expected){
    const result=annotateJavaScriptProject([{path:'sample.'+ext,source,findings:[]}]);
    const f=result.files[0];
    assert.equal(f.status,'parsed');
    assert(!f.flowSummary.limitReached);
    assert.deepEqual(f.findings.filter(x=>x.dataFlow?.resolvedCallee).map(x=>[x.dataFlow.resolvedCallee,x.rule.name]),
      expected?[['node:crypto.createHash','SHA-512']]:[],source);
    passed++;
  }
  for(const [body,positive] of variants) {
    for(const form of ['c','* as c'])
      check("import "+form+" from 'node:crypto'; let f; "+body+"; f('sha512');",positive);
    check("import c from 'foreign'; let f; "+body+"; f('sha512');",false);
  }
  const obj="import {createHash as h} from 'node:crypto';const box={fn:h};";
  check(obj+" const f=box.fn; f('sha512');",true);
  check(obj+" const f=box.fn; f=other; f('sha512');",false);
  check(obj+" expose(box); const f=box.fn; f('sha512');",false);
  check(obj+" const other=box;other[k]=foreign;const f=box.fn; f('sha512');",false);
  check("import {subtle} from 'node:crypto';const box={fn:subtle.digest};const f=box.fn;f('SHA-512',data)",false);
  for(const [guard,positive] of guards)
    check("import {createHash as h} from 'node:crypto'; function use(x){"+guard+"x('sha512')} use(h)",positive);
}
console.log(JSON.stringify({passed}));
