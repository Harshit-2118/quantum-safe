// Native Node type-strip test resolver for scanner-owned modules only.
// Existing JSON rule identifiers are data, not an analyzer/application substitute.
import "./review-desk-register.mjs";
import {registerHooks} from "node:module";
import {readFileSync} from "node:fs";
const trustedRuleIdentifiers=new URL("../src/lib/rule-identifiers.json",import.meta.url).href;
// Only versioned JSON schemas inside the trusted scanner checkout.
const trustedSchemas = new Set(["inventory-1.13","source-tls-1.0","actions-1.0","staging-1.0","reviews-1.0","redacted-1.0","python-snapshot-1.0"].map(
 name=>new URL("../schemas/"+name+".schema.json",import.meta.url).href
));
registerHooks({load(url,context,next){
 if(url===new URL("../package.json",import.meta.url).href || url===trustedRuleIdentifiers || trustedSchemas.has(url)){
   const bytes=readFileSync(new URL(url),"utf8");
   return {format:"module",shortCircuit:true,source:"export default "+JSON.stringify(JSON.parse(bytes))+";"};
 }
 return next(url,context);
}});
