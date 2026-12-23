/** Test-only real Node/TS/Ajv scanner launcher; not installed tsx. No target code imports. */
import {fileURLToPath,pathToFileURL} from 'node:url';import {join} from 'node:path';
const root=fileURLToPath(new URL('../',import.meta.url));const entry=join(root,'scripts','cli.ts');
globalThis.__dirname=join(root,'src','lib');process.argv=[process.execPath,entry,...process.argv.slice(2)];await import(pathToFileURL(entry).href);
