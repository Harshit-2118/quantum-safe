"""Original deterministic inert structural pairs. No scanner imports or execution."""
import hashlib,json,pathlib,sys,collections
P=pathlib.Path
out=P(sys.argv[1]);out.mkdir(parents=True,exist_ok=True)
structures=['ESM facade','CJS bridge','service method','factory','callback','barrel','handler','async helper']
transforms=['rename','two aliases','object member','local selector','conditional','closure','dependency boundary','neighbor operation']
roles=['digest','HMAC','KDF','verify']
reserve={'factory':'reserved-A','handler':'reserved-B'}
sha=lambda x:hashlib.sha256(x.encode()).hexdigest()
def render_call(expr,role,idx):
 alg=['sha256','sha384','sha512'][idx%3];fam=alg.upper().replace('SHA','SHA-')
 if role=='digest':
  if idx%2:return 'createHash',f"{expr}('{alg}').update(payload).digest()",fam,'digest','digest'
  return 'hash',f"{expr}('{alg}', payload)",fam,'digest','digest'
 if role=='HMAC':return 'createHmac',f"{expr}('{alg}', key).update(payload).digest()", 'HMAC-'+alg.upper(),'mac','mac'
 if role=='KDF':
  if idx%2:return 'hkdfSync',f"{expr}('{alg}', key, salt, payload, 32)",'HKDF','kdf','key-derivation'
  return 'pbkdf2Sync',f"{expr}(payload, salt, 2048, 32, '{alg}')",'PBKDF2','kdf','key-derivation'
 if idx%2:return 'createVerify',f"{expr}('{alg}').update(payload).verify(key, signature)",'Signature API','verification','verification'
 return 'verify',f"{expr}('{alg}', payload, key, signature)",'Signature API','verification','verification'
def mark(s,label):return f'/*Q10_{label}*/'+s+f'/*Q10_{label}_END*/'
def span(source,label):
 a=f'/*Q10_{label}*/';b=f'/*Q10_{label}_END*/'
 assert source.count(a)==source.count(b)==1
 start=source.index(a)+len(a);end=source.index(b,start)
 assert end>start
 return {'start':start,'end':end}
def expected(source,label,family,operation,role):
 return dict(**span(source,label),provider='node:crypto',family=family,operation=operation,role=role,origin='call',evidenceTier='source-only')
def build(lang,role,sidx,tidx,adverse):
 structure=structures[sidx];transform=transforms[tidx];ts=lang=='ts';cjs=sidx==1
 target='main.'+('cts' if ts else 'cjs') if cjs else 'main.'+('ts' if ts else 'js')
 ext='cts' if ts and cjs else 'cjs' if cjs else 'ts' if ts else 'js'
 n=sidx*8+tidx;api,inv,family,op,oprole=render_call('selected',role,n)
 dirs={}
 ann=': any' if ts else ''
 spread=': any[]' if ts else ''
 bind=f"import {{ {api} as sourceApi }} from 'node:crypto';"
 if sidx==0:
  dirs['facade.'+ext]=f"import {{ {api} as primitive }} from 'node:crypto';\nexport const supplied = primitive;\n"
  bind=f"import {{ supplied as sourceApi }} from './facade.{ext}';"
 if sidx==1:
  dirs['bridge.'+ext]=f"const {{ {api}: primitive }} = require('node:crypto');\nmodule.exports = {{ supplied: primitive }};\n"
  bind=f"const {{ supplied: sourceApi }} = require('./bridge.{ext}');"
 if sidx==5:
  dirs['leaf.'+ext]=f"export {{ {api} as supplied }} from 'node:crypto';\n"
  dirs['barrel.'+ext]=f"export {{ supplied as deliver }} from './leaf.{ext}';\n"
  bind=f"import {{ deliver as sourceApi }} from './barrel.{ext}';"
 sentinelImport="const {randomBytes: unrelatedEntropy}=require('node:crypto');" if cjs else "import {randomBytes as unrelatedEntropy} from 'node:crypto';"
 head=bind+'\n'+sentinelImport+'\n'
 # All unknown values are nonprovider data. Keep key, signature and runtime
 # validity unresolved; no claim of verification success or key quality.
 g='(globalThis as any)' if ts else 'globalThis'
 head+=f"const input{ann}={g}.rawInput; const key{ann}={g}.inputKey; const salt{ann}={g}.inputSalt; const signature{ann}={g}.inputSignature;\n"
 if ts:head+="type Packet = { bytes: Uint8Array };\n"
 head+=f"function localPreview(...unused{spread}) {{ return {{ update() {{ return this; }}, digest() {{ return new Uint8Array(0); }}, verify() {{ return false; }} }}; }}\n"
 head+=mark("unrelatedEntropy(9)","SENTINEL")+";\n"
 base='sourceApi'
 if sidx==3:
  head+=f"function buildProvider() {{ return sourceApi; }}\nconst factoryResult = buildProvider();\n"
  base='factoryResult'
 # Exact single adverse difference. The transform, not the provider module,
 # carries the contrast. Conditional is undecidable rather than false-only.
 counterpart='localPreview' if adverse else base
 if tidx==0:transformSrc=f"const selected = {counterpart};\n"
 elif tidx==1:transformSrc=f"const hop = {base};\nconst selected = {'localPreview' if adverse else 'hop'};\n"
 elif tidx==2:transformSrc=f"const services = {{ active: {counterpart}, fallback: localPreview }};\nconst selected = services.active;\n"
 elif tidx==3:transformSrc=f"const providers = {{ active: {base}, preview: localPreview }};\nconst selector = '{'preview' if adverse else 'active'}';\nconst selected = providers[selector];\n"
 elif tidx==4:transformSrc=f"const selected = {g}.featureFlag ? {base} : {counterpart};\n"
 elif tidx==5:transformSrc=f"const choose = () => {counterpart};\nconst selected = choose();\n"
 elif tidx==6:
  ret='fallback' if adverse else 'admitted'
  params=f"admitted{ann}, fallback{ann}"
  dirs['selector.'+ext]=f"module.exports={{ pick: ({params})=>{ret} }};\n" if cjs else f"export function pick({params}) {{ return {ret}; }}\n"
  head+=(f"const {{ pick: chooseAcross }} = require('./selector.{ext}');\n" if cjs else f"import {{ pick as chooseAcross }} from './selector.{ext}';\n")
  transformSrc=f"const selected = chooseAcross({base}, localPreview);\n"
 else:
  _,neighbor,_,_,_=render_call(base,role,n)
  transformSrc=mark(neighbor,'NEIGHBOR')+";\n"+f"const selected = {counterpart};\n"
 marked=mark(inv,'TARGET')
 caller=None
 if sidx==2:
  body=f"const service = {{ run(payload{ann}) {{\n{transformSrc}return {marked};\n}} }};\n"+mark("service.run(input)","CALLER")+";\n"
  caller='unique-lexical'
 elif sidx==4:
  body=f"{g}.queue.register((payload{ann}) => {{\n{transformSrc}return {marked};\n}});\n"
  caller='unresolved-external'
 elif sidx==6:
  body=f"export function requestHandler(request{ann}) {{\nconst payload = request.bytes;\n{transformSrc}return {marked};\n}}\n{g}.host.attach(requestHandler);\n"
  caller='unresolved-external'
 elif sidx==7:
  body=f"async function launch(payload{ann}) {{\n{transformSrc}return {marked};\n}}\n"+mark("launch(input)","CALLER")+";\n"
  caller='unique-lexical'
 else:
  body=f"const payload = input;\n{transformSrc}{marked};\n"
  caller='top-level'
 # Deliberate coordinate diversity: selected cases use actual astral and CRLF,
 # independently of truth state; pair bytes differ only at decisive selector.
 source=head+body
 if (sidx+tidx)%4==0:source="// packet marker 🚀\n"+source
 if (sidx+tidx)%5==0:source=source.replace('\n','\r\n')
 dirs[target]=source
 targets=expected(source,'TARGET',family,op,oprole)
 sentinel=expected(source,'SENTINEL','CSPRNG','randomness','generation')
 neighbor=expected(source,'NEIGHBOR',family,op,oprole) if tidx==7 else None
 return dict(files=dirs,hashes={p:sha(b) for p,b in dirs.items()},target=target,expected=targets,sentinel=sentinel,neighbor=neighbor,
  callerTruth={'kind':caller,'path':target,'span':span(source,'CALLER') if caller=='unique-lexical' else None},
  isolatedEligible=sidx not in (0,1,5) and tidx!=6,
  adverseKind='ambiguous-branch' if adverse and tidx==4 else 'definite-local' if adverse else None,
  truthStatement='No definite crypto-provider target at the anchor; candidate owner may be conditional.' if adverse and tidx==4 else 'Selected value is a known local nonprovider; no provider/terminal role at target.' if adverse else 'A source-only call of the uniquely selected recognized provider; no runtime success or key assurance.')
rows=[];pairs=[]
for li,lang in enumerate(['js','ts']):
 for ri,role in enumerate(roles):
  for si,structure in enumerate(structures):
   for ti,transform in enumerate(transforms):
    baseTrack=24+li*8+ri*2;no=si*8+ti+1
    pair=f'{baseTrack:02}-{no:02}';group=reserve.get(structure,'development')
    sides=[]
    for adv in (False,True):
     v=build(lang,role,si,ti,adv);track=baseTrack+int(adv)
     v.update(id=f'{track:02}-{no:02}',pair=pair,language=lang,role=role,structure=structure,transform=transform,split=group,state='adverse' if adv else 'positive')
     sides.append(v);rows.append(v)
    a,b=sides;changed=[p for p in a['hashes'] if a['hashes'][p]!=b['hashes'][p]]
    assert len(changed)==1 and a['hashes'].keys()==b['hashes'].keys()
    # Each pair has a single contiguous byte substitution. Common prefix/
    # suffix, excluding coordinate offsets, capture the decisive source span.
    x,y=a['files'][changed[0]],b['files'][changed[0]];pre=0
    while pre<min(len(x),len(y)) and x[pre]==y[pre]:pre+=1
    post=0
    while post<min(len(x)-pre,len(y)-pre) and x[len(x)-post-1]==y[len(y)-post-1]:post+=1
    xdiff=x[pre:len(x)-post];ydiff=y[pre:len(y)-post]
    assert xdiff!=ydiff and len(xdiff)<64 and len(ydiff)<64
    pairs.append(dict(pair=pair,positive=a['id'],adverse=b['id'],split=group,decisiveFile=changed[0],positiveChangeLength=len(xdiff),adverseChangeLength=len(ydiff),changedSpanStart=pre,adverseKind=b['adverseKind']))
rows.sort(key=lambda x:x['id'])
assert len(rows)==1024 and len(pairs)==512 and len({r['id'] for r in rows})==1024
assert len({hashlib.sha256(json.dumps(r['hashes'],sort_keys=True).encode()).hexdigest() for r in rows})==1024
assert collections.Counter(r['split'] for r in rows)=={'development':768,'reserved-A':128,'reserved-B':128}
# Pair descriptors contain only fixture metadata; source remains in fixtures.
(out/'phase10-fresh.json').write_text(json.dumps(rows,separators=(',',':'),ensure_ascii=False)+'\n')
(out/'phase10-fresh-pairs.json').write_text(json.dumps(pairs,separators=(',',':'),ensure_ascii=False)+'\n')
print(json.dumps({'cases':len(rows),'pairs':len(pairs),'split':dict(collections.Counter(r['split'] for r in rows)),'adverse':dict(collections.Counter(r['adverseKind'] for r in rows if r['state']=='adverse'))}))
