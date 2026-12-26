import {resolve} from 'node:path';import {pathToFileURL,fileURLToPath} from 'node:url';
const root=fileURLToPath(new URL('../',import.meta.url));const load=n=>import(pathToFileURL(resolve(root,'src/lib',n)).href);
const {scanText}=await load('scanner.ts');const {annotateSource}=await load('source-context.ts');
const P='import * as c from "node:crypto"; import {promisify as p} from "node:util";\n';
const cases=[
 ['positive',P+'const s=p(c.sign);s(runtime,d,k);',true],
 ['optional',P+'const s=p(c.sign);s?.(runtime,d,k);',false],
 ['callback-called-with-extra',P+'const s=p(c.sign);s(runtime,d,k,callback);',false],
 ['verify-missing',P+'const s=p(c.verify);s(runtime,d,k);',false],
 ['spread-three',P+'const s=p(c.sign);s(runtime,d,...keys);',false],
 ['adapted-twice',P+'const s=p(p(c.sign));s(runtime,d,k);',false],
 ['promisify-shadowed',P+'function f(p){ const s=p(c.sign);s(runtime,d,k) }',false],
 ['callback-custom-mutation',P+'c.sign[Symbol.for("nodejs.util.promisify.custom")]=evil;const s=p(c.sign);s(runtime,d,k);',false],
 ['callback-alias-mutation',P+'const a=c.sign;a[Symbol.for("nodejs.util.promisify.custom")]=evil;const s=p(c.sign);s(runtime,d,k);',false],
 ['callback-defineproperty',P+'Object.defineProperty(c.sign,Symbol.for("nodejs.util.promisify.custom"),{value:evil});const s=p(c.sign);s(runtime,d,k);',false],
 ['adapted-function-custom-mutation',P+'const s=p(c.sign);s[Symbol.for("nodejs.util.promisify.custom")]=evil;s(runtime,d,k);',false],
 ['callback-direct-escape',P+'opaque(c.sign);const s=p(c.sign);s(runtime,d,k);',false],
 ['promisify-escapes',P+'opaque(p);const s=p(c.sign);s(runtime,d,k);',false],
 ['direct-sign',P+'opaque(p);c.sign(runtime,d,k);',true],
 ['foreign-optional',P+'const s=foreign?.p(c.sign);s(runtime,d,k);',false],
 ['spread-promisify',P+'const s=p(...[c.sign]);s(runtime,d,k);',false],
 ['direct-name-without-binding','const s=p(c.sign);s(runtime,d,k);',false],
];
let fail=0;for(const [id,src,expected] of cases){let r=annotateSource(src,'x.ts',scanText(src,'x.ts'));const found=r.findings.filter(f=>f.dataFlow?.resolvedCallee?.match(/^node:crypto\.(sign|verify)$/));const actual=found.length>0;const ok=actual===expected;if(!ok)fail++;console.log(JSON.stringify({id,expected,actual,ok,count:found.length,status:r.status}));}process.exitCode=fail?1:0;
