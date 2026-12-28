// Validate the actual local machine report using the supplied Ajv kit.
// No target source or scanner is imported or executed.
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
const root = fileURLToPath(new URL('../../', import.meta.url));
const reportPath = process.argv[2];
if (!reportPath || process.argv.length > 4) process.exit(2);
const runtime = process.argv[3] || root;
const require = createRequire(resolve(runtime, 'package.json'));
const Ajv = require('ajv');
const ajv = new Ajv({allErrors: true, jsonPointers: true, logger: false});
const schema = JSON.parse(readFileSync(resolve(root, 'schemas/development-parity-1.0.schema.json'),'utf8'));
const report = JSON.parse(readFileSync(reportPath,'utf8'));
const validate = ajv.compile(schema);
const copy = x => JSON.parse(JSON.stringify(x));
const tests = {
  'machine-schema-real-report':validate(report)===true,
  'machine-schema-unknown-mode': (()=>{const x=copy(report);x.scanModes=['invented'];return !validate(x);})(),
  'machine-schema-extra-source-field': (()=>{const x=copy(report);x.rawSource='SYNTHETIC-PRIVACY-SENTINEL';return !validate(x);})(),
  'machine-schema-negative-count': (()=>{const x=copy(report);x.coverage[0].plannedFiles=-1;return !validate(x);})(),
};
console.log(JSON.stringify(tests));
process.exitCode=Object.values(tests).every(Boolean)?0:1;
