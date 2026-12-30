// Test-only adapter for the original selected real-source evaluator manifest.
// Preserve the exact original bytes; no scanner/provider substitution.
import {registerHooks} from 'node:module';
import {createHash} from 'node:crypto';
import {realpathSync,readFileSync} from 'node:fs';
import {resolve,isAbsolute} from 'node:path';
import {pathToFileURL,fileURLToPath} from 'node:url';
const root=process.env.QS_PHASE1_SOURCE_ROOT;
if(!root||!isAbsolute(root)||realpathSync(root)!==root)throw Error('explicit scoped scanner root required');
const manifest=resolve(root,'tests/real-sources/manifest.json');
const target=pathToFileURL(manifest).href;
registerHooks({load(url,context,next){
 if(url!==target)return next(url,context);
 if(realpathSync(fileURLToPath(url))!==manifest)throw Error('linked manifest');
 const bytes=readFileSync(manifest);
 if(createHash('sha256').update(bytes).digest('hex')!=='0cfede73fb0d37f2e72b74b975687c00f4bd7e07e56291216c282dc29f78f153')throw Error('wrong manifest bytes');
 return {format:'module',shortCircuit:true,source:'export default '+JSON.stringify(JSON.parse(bytes))+';'};
}});
