// Independent Unicode scalar identity invariant. No parser, target or filesystem module access.
import assert from 'node:assert/strict';
import {JavaScriptProjectResolver} from '../src/lib/javascript-project-resolver.ts';
const cases=[
 ['JS04-UNICODE-DANGLING-HIGH',['main.ts','bad\uD800.ts'],'main.ts','./bad\uD800.ts','unsupported'],
 ['JS04-UNICODE-DANGLING-LOW',['main.ts','bad\uDC00.ts'],'main.ts','./bad\uDC00.ts','unsupported'],
 ['JS04-UNICODE-MALFORMED-SPECIFIER',['main.ts','helper.ts'],'main.ts','./bad\uD800.ts','unsupported'],
 ['JS04-UNICODE-MALFORMED-FROM',['main.ts','helper.ts'],'bad\uD800.ts','./helper.ts','unsupported'],
 ['JS04-UNICODE-VALID-ASTRAL',['main.ts','🙂.ts'],'main.ts','./🙂.ts','resolved','🙂.ts'],
 ['JS04-UNICODE-VALID-CJK',['main.ts','路径.ts'],'main.ts','./路径.ts','resolved','路径.ts'],
];
const records=[];
for(const [id,paths,from,spec,status,path] of cases){
 const got=new JavaScriptProjectResolver(paths).resolve(from,spec);
 const valid=got.status===status&&(path===undefined||got.path===path);
 // Do not serialize even the synthetic malformed path; only closed status.
 records.push({id,state:valid?'pass':'fail',expectedStatus:status,observedStatus:got.status,mode:'native-node-pure-resolver'});
}
const summary=Object.fromEntries(['pass','fail','skip'].map(s=>[s,records.filter(r=>r.state===s).length]));
console.log(JSON.stringify({version:'fieldproof04-unicode-scalar-v1',summary,records,nativeParserCredit:0},null,2));if(summary.fail)process.exitCode=1;
