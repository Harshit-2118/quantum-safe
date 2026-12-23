import assert from "node:assert/strict";
import {projectTlsPolicy,validTlsPolicyFact} from "../src/lib/policy-diff-tls";
import {restrictTlsSource,TLS_SOURCE_UNVERIFIED,type TlsSourceReport,type TlsSourceSite} from "../src/lib/source-tls-report";

const baseRow: TlsSourceSite={input:1,line:2,column:4,consumer:"python.requests.request",role:"client",
 confidence:"high",settings:[{name:"trust-chain",value:"disabled"}]};
const report=(rows:TlsSourceSite[]):TlsSourceReport=>({
 version:"tls-source-1",evidenceKind:"static-configuration",scope:"local-project",
 coverage:{python:{mode:"bounded",inputs:2,reasons:[]},node:{mode:"bounded",inputs:1,reasons:[]}},
 boundaries:TLS_SOURCE_UNVERIFIED,observations:rows,
 projectGraph:{version:"tls-project-1",inputs:3,python:{members:[1,2],reasons:[]},node:{members:[3],reasons:[]}},
});
const node: TlsSourceSite={...baseRow,input:3,consumer:"node.https.get"};
const scoped=(rows:TlsSourceSite[])=>projectTlsPolicy(report(rows));
const fact=(value:string)=>({provider:"python.requests.request",operation:"client",
 context:"direct-or-uncalled:high",setting:"trust-chain",value});
const label=(name:string)=>console.log("POL-TLS "+name);
assert(scoped([]).every(x=>x.coverage==="complete"&&!x.facts.length));
assert(projectTlsPolicy(undefined).every(x=>x.coverage==="unavailable"&&!x.facts.length));
label("empty-inspected-vs-absent");

const opposite:TlsSourceSite={...baseRow,settings:[{name:"trust-chain",value:"enabled"}]};
assert.deepEqual(scoped([baseRow])[0].facts,[{...fact("disabled"),count:1}]);
assert.deepEqual(scoped([opposite])[0].facts,[{...fact("enabled"),count:1}]);
label("same-count-different-policy");
const later={...baseRow,column:20};
assert.deepEqual(scoped([baseRow,{...opposite,column:20}]),scoped([opposite,later]));
label("same-histogram-opposite-policy-order");
assert.equal(scoped([baseRow,later])[0].facts[0].count,2);
assert.deepEqual(scoped([baseRow,node,later]),scoped([later,node,baseRow]));
label("same-line-multiplicity-and-input-order");

const lexical=baseRow;
const caller1={...opposite,invocation:{line:5,column:5}};
const caller2={...baseRow,confidence:"conditional" as const,invocation:{input:2,line:2,column:4}};
const projected=scoped([lexical,caller1,caller2])[0].facts;
assert.equal(projected.reduce((n,x)=>n+x.count,0),3);
assert.deepEqual(new Set(projected.map(x=>x.context)),
 new Set(["lexical-with-invocations:high","same-file-invocation:high","cross-file-invocation:conditional"]));
assert.equal(projected.find(x=>x.context.startsWith("same-file"))?.value,"enabled");
assert.equal(projected.find(x=>x.context.startsWith("cross-file"))?.value,"disabled");
label("lexical-and-invoked-roles-remain-separate");
const uncalled={...baseRow,line:40};
assert.equal(scoped([uncalled])[0].facts[0].context,"direct-or-uncalled:high");
label("missing-invocation-is-not-proof-of-direct-execution");

const partial=report([baseRow,node]);
partial.coverage.python={mode:"partial",inputs:2,reasons:["bounded-analysis"]};
partial.projectGraph!.python.reasons=["local-missing"];
assert.deepEqual(projectTlsPolicy(partial).map(x=>[x.family,x.coverage,x.facts.length]),
 [["python-tls","partial",1],["node-tls","complete",1]]);
label("one-partial-language-does-not-erase-other-facts");

const agent:TlsSourceSite={...node,consumer:"node.https.agent",role:"configuration-only",
 settings:[{name:"ca-source",value:"custom"},{name:"min-version",value:"tls1.2"}]};
const status=scoped([agent,node])[1].facts;
assert.equal(status.filter(x=>x.operation==="configuration-only").length,2);
assert.equal(status.filter(x=>x.operation==="client").length,1);
label("agent-configuration-is-not-a-client-connection");

const unknown:TlsSourceSite={...baseRow,settings:[{name:"trust-chain",value:"unknown"},{name:"server-hostname",value:"omitted"}]};
const defaults:TlsSourceSite={...opposite,column:80,settings:[{name:"trust-chain",value:"default"}]};
const missing:TlsSourceSite={...baseRow,column:90,settings:[]};
assert.deepEqual(new Set(scoped([unknown,defaults,missing])[0].facts.map(x=>x.value)),new Set(["unknown","default","omitted"]));
label("unknown-default-omitted-and-absent-are-distinct");
assert(projectTlsPolicy(restrictTlsSource(report([baseRow]))).every(x=>x.coverage==="unavailable"&&!x.facts.length));
label("restricted-counts-are-not-setting-level-facts");

assert.throws(()=>scoped([baseRow,baseRow]),/^Error: Invalid static TLS evidence\.$/);
assert.throws(()=>scoped([{...baseRow,settings:[...baseRow.settings,...baseRow.settings]}]));
label("duplicate-sites-and-settings-rejected");
assert.throws(()=>scoped([{...baseRow,invocation:{input:3,line:5,column:1}}]));
assert.throws(()=>scoped([{...baseRow,line:0}]));
label("cross-language-caller-and-invalid-position-rejected");
assert.throws(()=>projectTlsPolicy({...report([baseRow]),"PRIVATE_CANARY":"raw-synthetic"}));
assert.throws(()=>scoped([{...baseRow,settings:[{name:"trust-chain",value:"PRIVATE_CANARY" as "disabled"}]}]));
label("closed-vocabulary-and-generic-errors");
assert(validTlsPolicyFact("python-tls",fact("enabled")));
assert(!validTlsPolicyFact("node-tls",fact("enabled")));
assert(!validTlsPolicyFact("python-tls",{...fact("enabled"),operation:"server"}));
assert(!validTlsPolicyFact("python-tls",{...fact("enabled"),context:"source:secret"}));
assert(!validTlsPolicyFact("python-tls",{...fact("enabled"),count:1}));
label("strict-fact-ingress");

const byteWire=JSON.stringify(projected);
assert(!/(?:input|column|line|PRIVATE_CANARY|wrongCaller)/.test(byteWire));
assert(!Object.hasOwn(projected[0],"caller"));
label("projection-retains-no-provider-or-caller-identities");
