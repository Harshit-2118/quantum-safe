// Test-only native Node type-strip entry point for the actual scanner CLI.
// Real installed TS and Ajv are loaded from the explicit disposable checkout;
// tsx is absent, no alternate validator or target program execution.
import {join,isAbsolute} from "node:path";
import {pathToFileURL} from "node:url";
const [root,...args]=process.argv.slice(2);
if(!root||!isAbsolute(root))throw Error("explicit scanner root");
globalThis.__dirname=join(root,"src/lib");
process.argv=[process.execPath,join(root,"scripts/cli.ts"),...args];
await import(pathToFileURL(join(root,"scripts/cli.ts")).href);
