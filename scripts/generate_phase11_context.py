#!/usr/bin/env python3
"""Source-first inert challenge generator, never imports or evaluates target code."""
from pathlib import Path
import json, hashlib, csv, sys

STRUCTURES=['named reexport','CJS facade','service factory','async adapter','callback','destructured option','workspace package','conditional export']
MECHANISMS=['direct','alias','two files','competing neighbor']
ROLES=['hash','hmac','kdf','verify']
LANGUAGES=['js','ts']
VARIANTS=['source-only','verified-local-context','wrong-provider','opaque-binding']
RESERVE={'callback','conditional export'}
API={'hash':'createHash','hmac':'createHmac','kdf':'pbkdf2Sync','verify':'verify'}
# These are source-level operation names and algorithm selectors, not calls verified to execute.
FAMILY={'hash':'SHA-256','hmac':'HMAC-SHA256','kdf':'PBKDF2','verify':'Signature API'}
OPERATION={'hash':'digest','hmac':'mac','kdf':'kdf','verify':'verification'}
ROLE={'hash':'digest','hmac':'mac','kdf':'key-derivation','verify':'verification'}

def enc(obj): return json.dumps(obj,sort_keys=True,separators=(',',':')).encode()
def sha(x): return hashlib.sha256(x).hexdigest()
def op_expr(role,operator='operate',selector='"sha256"'):
    if role=='hash': return f'{operator}({selector}).update("payload").digest("hex")'
    if role=='hmac': return f'{operator}({selector}, new Uint8Array(32)).update("payload").digest("hex")'
    if role=='kdf': return f'{operator}(new Uint8Array(16), new Uint8Array(16), 100000, 32, {selector})'
    return f'{operator}({selector}, new Uint8Array(8), "synthetic-invalid-key", new Uint8Array(8))'

def fake(role):
    if role in ('hash','hmac'): return 'function localOnly() { return { update() { return this; }, digest() { return "inert"; } }; }'
    return 'function localOnly() { return null; }'

def provider_es(role,mode,export='operate'):
    if mode=='verified-local-context': return f'export {{ {API[role]} as {export} }} from "node:crypto";\n'
    if mode=='wrong-provider': return fake(role)+f'\nexport {{ localOnly as {export} }};\n'
    return f'const externalFactory = globalThis["unavailableFixtureFactory"];\nexport const {export} = externalFactory();\n'

def provider_cjs(role,mode,style=0):
    if mode=='verified-local-context':
        if style==0:return f'module.exports = {{ operate: require("node:crypto").{API[role]} }};\n'
        if style==1:return f'const nativeApi = require("node:crypto");\nconst chosen = nativeApi.{API[role]};\nexports.operate = chosen;\n'
        return f'const original = require("node:crypto");\nconst {{ {API[role]}: operate }} = original;\nmodule.exports = {{ operate }};\n'
    if mode=='wrong-provider':return fake(role)+'\nmodule.exports = { operate: localOnly };\n'
    return 'const dynamicFactory = globalThis["unavailableFixtureFactory"];\nmodule.exports = { operate: dynamicFactory() };\n'

def loc(main,expr):
    # Exact UTF-8 ASCII range of designated operation expression; end exclusive.
    if main.count(expr)!=1: raise RuntimeError(('non-unique locator',expr,main))
    start=main.index(expr); end=start+len(expr)
    return {'file':'main','startByte':len(main[:start].encode()),'endByte':len(main[:end].encode()),'startLine':main.count('\n',0,start)+1,'startColumn':start-main.rfind('\n',0,start),'endLine':main.count('\n',0,end)+1,'endColumn':end-main.rfind('\n',0,end)}

def make_family(lang,role,structure,mechanism):
    # Build complete source and context generator for each condition. All main bytes identical.
    ex='.ts' if lang=='ts' else '.js'
    cjs=structure=='CJS facade'
    mainfile='main'+ex
    # explicit .ts import is source-only inert; no target code execution/compilation needed.
    bridge='./bridge'+ex
    leaf='./leaf'+ex
    decoy='./decoy'+ex
    sentinel='sentinelHash("sha512").update("unrelated-fixture").digest("hex")'
    h=( 'const { createHash: sentinelHash } = require("node:crypto");\n' if cjs else 'import { createHash as sentinelHash } from "node:crypto";\n')+f'const unrelated = {sentinel};\n'
    idx=MECHANISMS.index(mechanism)
    context_funcs={}
    adverse=None
    source_positive=False
    positive_all=False
    target_op='operate'
    # All conditions share the same target site, and only context changes.
    if structure=='named reexport':
        if idx==0:
            body=f'import {{ operate }} from "{bridge}";\n'
            target_op='operate'
            context_funcs['bridge'+ex]=lambda m:provider_es(role,m)
        elif idx==1:
            body=f'import {{ operate as imported }} from "{bridge}";\nconst chosen = imported;\n'
            target_op='chosen'
            context_funcs['bridge'+ex]=lambda m:provider_es(role,m)
        elif idx==2:
            body=f'import {{ operate }} from "{bridge}";\n'
            context_funcs['bridge'+ex]=lambda m:f'export {{ chosen as operate }} from "{leaf}";\n'
            context_funcs['leaf'+ex]=lambda m:provider_es(role,m,'chosen')
        else:
            body=f'import * as facade from "{bridge}";\nconst {{ operate: chosen }} = facade;\n'
            target_op='chosen'
            context_funcs['bridge'+ex]=lambda m:f'export {{ operate }} from "{leaf}";\nexport {{ nearby }} from "{decoy}";\n'
            context_funcs['leaf'+ex]=lambda m:provider_es(role,m)
            context_funcs['decoy'+ex]=lambda m:fake(role)+'\nexport { localOnly as nearby };\n'
        expr=op_expr(role,target_op); main=h+body+f'const outcome = {expr};\n'
    elif structure=='CJS facade':
        if idx==0:
            body='const { operate } = require("./bridge.cjs");\n'
            context_funcs['bridge.cjs']=lambda m:provider_cjs(role,m,0)
        elif idx==1:
            body='const facade = require("./bridge.cjs");\nconst chosen = facade.operate;\n'; target_op='chosen'
            context_funcs['bridge.cjs']=lambda m:provider_cjs(role,m,1)
        elif idx==2:
            body='const { operate } = require("./bridge.cjs");\n'
            context_funcs['bridge.cjs']=lambda m:'module.exports = require("./leaf.cjs");\n'
            context_funcs['leaf.cjs']=lambda m:provider_cjs(role,m,2)
        else:
            body='const facade = require("./bridge.cjs");\nconst { operate: chosen } = facade;\n'; target_op='chosen'
            context_funcs['bridge.cjs']=lambda m:'const valid = require("./leaf.cjs");\nconst unrelated = require("./decoy.cjs");\nmodule.exports = { operate: valid.operate, nearby: unrelated.operate };\n'
            context_funcs['leaf.cjs']=lambda m:provider_cjs(role,m,2)
            context_funcs['decoy.cjs']=lambda m:provider_cjs(role,'wrong-provider',0)
        expr=op_expr(role,target_op);main=h+body+f'const outcome = {expr};\n'
    elif structure=='service factory':
        def make_factory(mode,style):
            head=provider_es(role,mode,'chosen')
            # Local export binding required; reexport syntax does not establish local binding.
            if mode=='verified-local-context':head=f'import {{ {API[role]} as chosen }} from "node:crypto";\n'
            elif mode=='wrong-provider':head=fake(role)+'\nconst chosen = localOnly;\n'
            else:head='const chosen = globalThis["unknownFixtureFactory"]();\n'
            if style==0:return head+'export function makeService() { return { operate: chosen }; }\n'
            if style==1:return head+'export const makeService = () => ({ operate: chosen });\n'
            return head+'export function makeService() { const result = { operate: chosen }; return result; }\n'
        if idx==0:
            body=f'import {{ makeService }} from "{bridge}";\nconst service = makeService();\n';target_op='service.operate'
            context_funcs['bridge'+ex]=lambda m:make_factory(m,0)
        elif idx==1:
            body=f'import {{ makeService as factory }} from "{bridge}";\nconst {{ operate: chosen }} = factory();\n';target_op='chosen'
            context_funcs['bridge'+ex]=lambda m:make_factory(m,1)
        elif idx==2:
            body=f'import {{ makeService }} from "{bridge}";\nconst service = makeService();\nconst chosen = service.operate;\n';target_op='chosen'
            context_funcs['bridge'+ex]=lambda m:f'import {{ operate }} from "{leaf}";\nexport const makeService = () => ({{ operate }});\n'
            context_funcs['leaf'+ex]=lambda m:provider_es(role,m)
        else:
            body=f'import {{ makeService }} from "{bridge}";\nconst service = makeService();\nfunction unrelatedFactory() {{ return {{ operate() {{ return null; }} }}; }}\nconst other = unrelatedFactory();\n';target_op='service.operate'
            context_funcs['bridge'+ex]=lambda m:make_factory(m,2)
        expr=op_expr(role,target_op);main=h+body+f'const outcome = {expr};\n'
    elif structure=='async adapter':
        def adapter(mode,style):
            if mode=='verified-local-context':head=f'import {{ {API[role]} as chosen }} from "node:crypto";\n'
            elif mode=='wrong-provider':head=fake(role)+'\nconst chosen = localOnly;\n'
            else:head='const chosen = globalThis["unknownFixtureFactory"]();\n'
            if style==0:return head+'export async function loadProvider() { return chosen; }\n'
            if style==1:return head+'export const loadProvider = async () => ({ operate: chosen });\n'
            return head+'export async function loadProvider() { const result = { operate: chosen }; return result; }\n'
        if idx==0:
            body=f'import {{ loadProvider }} from "{bridge}";\nconst chosen = await loadProvider();\n';target_op='chosen'
            context_funcs['bridge'+ex]=lambda m:adapter(m,0)
        elif idx==1:
            body=f'import {{ loadProvider as acquire }} from "{bridge}";\nconst {{ operate: chosen }} = await acquire();\n';target_op='chosen'
            context_funcs['bridge'+ex]=lambda m:adapter(m,1)
        elif idx==2:
            body=f'import {{ loadProvider }} from "{bridge}";\nconst provider = await loadProvider();\n';target_op='provider.operate'
            context_funcs['bridge'+ex]=lambda m:f'import {{ operate }} from "{leaf}";\nexport async function loadProvider() {{ return {{ operate }}; }}\n'
            context_funcs['leaf'+ex]=lambda m:provider_es(role,m)
        else:
            body=f'import {{ loadProvider }} from "{bridge}";\nconst provider = await loadProvider();\nconst other = await Promise.resolve({{ operate() {{ return null; }} }});\n';target_op='provider.operate'
            context_funcs['bridge'+ex]=lambda m:adapter(m,2)
        expr=op_expr(role,target_op);main=h+body+f'const outcome = {expr};\n'
    elif structure=='callback':
        def callback(mode,style):
            if mode=='verified-local-context':head=f'import {{ {API[role]} as chosen }} from "node:crypto";\n'
            elif mode=='wrong-provider':head=fake(role)+'\nconst chosen = localOnly;\n'
            else:head='const chosen = globalThis["unknownFixtureFactory"]();\n'
            if style==0:return head+'export function withProvider(cb) { return cb(chosen); }\n'
            if style==1:return head+'export const withProvider = (cb) => cb({ operate: chosen });\n'
            return head+'export function withProvider(cb) { const box = { operate: chosen }; return cb(box); }\n'
        if idx==0:
            expr=op_expr(role,'op'); main=h+f'import {{ withProvider }} from "{bridge}";\nconst outcome = withProvider(op => {expr});\n'
            context_funcs['bridge'+ex]=lambda m:callback(m,0)
        elif idx==1:
            expr=op_expr(role,'chosen'); main=h+f'import {{ withProvider as run }} from "{bridge}";\nconst outcome = run(({{ operate: chosen }}) => {expr});\n'
            context_funcs['bridge'+ex]=lambda m:callback(m,1)
        elif idx==2:
            expr=op_expr(role,'provider.operate'); main=h+f'import {{ withProvider }} from "{bridge}";\nconst outcome = withProvider(provider => {expr});\n'
            context_funcs['bridge'+ex]=lambda m:f'import {{ operate }} from "{leaf}";\nexport function withProvider(cb) {{ return cb({{ operate }}); }}\n'
            context_funcs['leaf'+ex]=lambda m:provider_es(role,m)
        else:
            expr=op_expr(role,'provider.operate');main=h+f'import {{ withProvider }} from "{bridge}";\nconst outcome = withProvider(function(provider) {{ return {expr}; }});\nconst unrelatedCallback = other => other.operate();\n'
            context_funcs['bridge'+ex]=lambda m:callback(m,2)
    elif structure=='destructured option':
        def options(mode,style):
            if mode=='verified-local-context':head=f'import {{ {API[role]} as chosen }} from "node:crypto";\nconst algorithm = "sha256";\n'
            elif mode=='wrong-provider':head=fake(role)+'\nconst chosen = localOnly;\nconst algorithm = "sha256";\n'
            else:head='const chosen = globalThis["unknownFixtureFactory"]();\nconst algorithm = globalThis["unknownFixtureAlgorithm"];\n'
            if style==0:return head+'export const settings = { operate: chosen, algorithm };\n'
            if style==1:return head+'export const settings = { provider: { invoke: chosen }, options: { algorithm } };\n'
            return head+'const pair = [chosen, algorithm];\nexport { pair as settings };\n'
        if idx==0:
            body=f'import {{ settings }} from "{bridge}";\nconst {{ operate, algorithm }} = settings;\n';target_op='operate'
            context_funcs['bridge'+ex]=lambda m:options(m,0)
        elif idx==1:
            body=f'import {{ settings as selected }} from "{bridge}";\nconst {{ provider: {{ invoke: chosen }}, options: {{ algorithm: selector }} }} = selected;\n';target_op='chosen'
            context_funcs['bridge'+ex]=lambda m:options(m,1)
        elif idx==2:
            body=f'import {{ settings }} from "{bridge}";\nconst [chosen, algorithm] = settings;\n';target_op='chosen'
            context_funcs['bridge'+ex]=lambda m:f'export {{ settings }} from "{leaf}";\n'
            context_funcs['leaf'+ex]=lambda m:options(m,2)
        else:
            # Source-alone native direct binding survives all contexts. A separate context-dependent
            # competitor challenges abstention; exact direct operation remains eligible in each condition.
            body=f'import {{ settings }} from "{bridge}";\nimport {{ {API[role]} as nativeOperation }} from "node:crypto";\nconst {{ operate: importedOperation, algorithm: importedSelector }} = settings;\nconst {{ operate, algorithm }} = {{ operate: nativeOperation, algorithm: "sha256" }};\n';target_op='operate'
            context_funcs['bridge'+ex]=lambda m:options(m,0)
            adverse=op_expr(role,'importedOperation','importedSelector')
            source_positive=True;positive_all=True
        expr=op_expr(role,target_op,'selector' if idx==1 else 'algorithm');main=h+body+f'const outcome = {expr};\n'
        if adverse:main+=f'const contextualOutcome = {adverse};\n'
    elif structure in ('workspace package','conditional export'):
        conditional=structure=='conditional export'
        pkg='@fixture/provider';root='packages/provider/'
        if idx==0:body=f'import {{ operate }} from "{pkg}";\n'
        elif idx==1:body=f'import {{ operate as imported }} from "{pkg}";\nconst chosen = imported;\n';target_op='chosen'
        elif idx==2:body=f'import {{ operate }} from "{pkg}/tools";\n'
        else:body=f'import * as packageApi from "{pkg}";\nconst {{ operate: chosen }} = packageApi;\n';target_op='chosen'
        if conditional:
            map_entry={'import':'./entry'+ex,'require':'./fallback.cjs','default':'./fallback'+ex}
            exports={'.':map_entry,'./tools':{'import':'./tools'+ex,'require':'./fallback.cjs','default':'./fallback'+ex}}
            context_funcs['package.json']=lambda m:json.dumps({'private':True,'type':'module','workspaces':['packages/*']})+'\n'
            context_funcs[root+'package.json']=lambda m:json.dumps({'name':pkg,'version':'0.0.0','type':'module','exports':exports})+'\n'
            context_funcs[root+'fallback.cjs']=lambda m:provider_cjs(role,'wrong-provider',0)
            context_funcs[root+'fallback'+ex]=lambda m:provider_es(role,'wrong-provider')
        else:
            context_funcs['package.json']=lambda m:json.dumps({'private':True,'type':'module','workspaces':['packages/*']})+'\n'
            context_funcs[root+'package.json']=lambda m:json.dumps({'name':pkg,'version':'0.0.0','type':'module','exports':{'.':'./entry'+ex,'./tools':'./tools'+ex}})+'\n'
        if idx==2:
            context_funcs[root+'tools'+ex]=lambda m:'export { operate } from "./entry'+ex+'";\n'
            context_funcs[root+'entry'+ex]=lambda m:provider_es(role,m)
        elif idx==3:
            context_funcs[root+'entry'+ex]=lambda m:provider_es(role,m)+'export const unrelated = 5;\n'
            context_funcs[root+'tools'+ex]=lambda m:provider_es(role,'wrong-provider')
        else:
            context_funcs[root+'entry'+ex]=lambda m:provider_es(role,m)
            context_funcs[root+'tools'+ex]=lambda m:provider_es(role,'wrong-provider')
        expr=op_expr(role,target_op); main=h+body+f'const outcome = {expr};\n'
    else:raise AssertionError(structure)
    target=loc(main,expr);target['file']=mainfile
    sent=loc(main,sentinel);sent['file']=mainfile
    adverseloc=loc(main,adverse) if adverse else None
    if adverseloc:adverseloc['file']=mainfile
    # Exact operation source range includes terminal digest for hash/HMAC. verify has no assertion that the result is true.
    files_by_variant={}
    for variant in VARIANTS:
        files={mainfile:main}
        if variant!='source-only':files.update({p:gen(variant) for p,gen in context_funcs.items()})
        files_by_variant[variant]=files
    return mainfile,target,sent,adverseloc,positive_all,files_by_variant

def build():
    rows=[];seen=set()
    for lang_i,lang in enumerate(LANGUAGES):
      for role_i,role in enumerate(ROLES):
       for s_i,structure in enumerate(STRUCTURES):
        for m_i,mechanism in enumerate(MECHANISMS):
          family=f'F{lang_i}{role_i}{s_i}{m_i}'; index=s_i*4+m_i+1
          main,target,sentinel,adverse,positive_all,by_variant=make_family(lang,role,structure,mechanism)
          main_digest=sha(by_variant['source-only'][main].encode())
          for variant_i,variant in enumerate(VARIANTS):
            ident=f'{40+lang_i*16+role_i*4+variant_i:02d}-{index:02d}'
            files=by_variant[variant]
            expected='positive' if positive_all or variant=='verified-local-context' else 'abstain'
            # Source-only absence prohibits provider attribution to imported site. Wrong-provider is concrete local fake,
            # opaque means unknown runtime value; neither allows positive provider attribution. No claim of security/execution.
            row={'id':ident,'familyId':family,'language':lang,'role':role,'structure':structure,'mechanism':mechanism,'condition':variant,'split':'reserved' if structure in RESERVE else 'exposed','mode':'project','main':main,'mainSha256':main_digest,'files':files,'fileDigests':{p:sha(t.encode()) for p,t in files.items()},'target':target,'sentinel':sentinel,'contextualTarget':adverse,'truth':{'target':expected,'provider':'node:crypto' if expected=='positive' else None,'family':FAMILY[role] if expected=='positive' else None,'operation':OPERATION[role] if expected=='positive' else None,'evidenceRole':ROLE[role] if expected=='positive' else None,'origin':'call','evidenceTier':'source-only','sourceOnly':True,'configuration':False,'execution':False,'security':False,'contextualTarget':('positive' if variant=='verified-local-context' else 'abstain') if adverse else None,'sentinelFamily':'SHA-512','sentinelOperation':'digest','sentinelProvider':'node:crypto'},'rationale':('lexically known operation with context-dependent competitor' if positive_all else {'source-only':'dependency not supplied; attribution forbidden','verified-local-context':'unique supplied local binding leads to Node builtin','wrong-provider':'unique local fake provider, no native operation at call','opaque-binding':'runtime factory value unavailable; no native attribution'}[variant])}
            assert ident not in seen;seen.add(ident);rows.append(row)
    assert len(rows)==1024 and len(seen)==1024
    for family in {x['familyId'] for x in rows}:
        variants=[x for x in rows if x['familyId']==family];assert len({x['mainSha256'] for x in variants})==1 and len(variants)==4
    return sorted(rows,key=lambda x:x['id'])

if __name__=='__main__':
    dst=Path(sys.argv[1]);dst.mkdir(parents=True,exist_ok=False)
    rows=build();
    data=enc({'format':'phase11-context-source-first-v1','rows':rows})+b'\n'; (dst/'phase11-context.json').write_bytes(data)
    gen=Path(__file__).read_bytes(); seal={'generatorSha256':sha(gen),'truthAndFixturesSha256':sha(data),'count':len(rows),'familyCount':len({x['familyId'] for x in rows}),'splits':{s:sum(x['split']==s for x in rows) for s in ('exposed','reserved')},'positive':{s:sum(x['split']==s and x['truth']['target']=='positive' for x in rows) for s in ('exposed','reserved')},'sourceFirst':True,'candidatePredictionsInspected':False,'humanReviewPending':True}
    (dst/'phase11-context.seal.json').write_bytes(enc(seal)+b'\n');print(json.dumps(seal,sort_keys=True))
