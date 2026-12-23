// Test-only loader for one scanner-owned inert synthetic fixture JSON.
import "./pq-test-register.mjs";
import {registerHooks} from "node:module";import{readFileSync}from "node:fs";
const fixture=new URL("./fixtures/cross-js-aes.json",import.meta.url).href;
registerHooks({load(url,context,next){if(url===fixture){const data=JSON.parse(readFileSync(new URL(url),"utf8"));return{format:"module",shortCircuit:true,source:"export default "+JSON.stringify(data)+";"};}return next(url,context);}});
