// Test-only data loader for the exact existing web coverage schema.
// The actual supplied Ajv validates independently; no schema alteration.
import {registerHooks} from 'node:module';import {readFileSync,realpathSync} from 'node:fs';import {fileURLToPath,pathToFileURL} from 'node:url';
const allowed=pathToFileURL(realpathSync(fileURLToPath(new URL('../schemas/web-scan-coverage-1.0.schema.json',import.meta.url)))).href;
registerHooks({load(url,ctx,next){if(url===allowed)return {format:'module',shortCircuit:true,source:'export default '+JSON.stringify(JSON.parse(readFileSync(new URL(url),'utf8')))+';'};return next(url,ctx)}});
