#!/usr/bin/env python3
"""Adversarial second-pass synthetic set; separate from sealed primary and reserve."""
import json,hashlib,pathlib,sys
h=lambda b:hashlib.sha256(b).hexdigest()
rows=[]
for lang in ('js','ts'):
 e='.'+lang;main='main'+e;bridge='bridge'+e;leaf='leaf'+e;decoy='decoy'+e
 sentinel='sentinelHash("sha512").update("unrelated").digest("hex")';target='chosen(new Uint8Array(16),new Uint8Array(16),100000,32,"sha256")'
 top='import {createHash as sentinelHash} from "node:crypto";\nconst witness = '+sentinel+';\n'
 imp=f'import * as ns from "./{bridge}";\n';native='export {pbkdf2Sync as operate} from "node:crypto";\n';fake='export function operate() { return null; }\n';bridge_good=f'export {{operate}} from "./{leaf}";\nexport {{other}} from "./{decoy}";\n';files={bridge:bridge_good,leaf:native,decoy:'export function other(){return null;}\n'}
 variants=[
 ('literal-direct','positive',imp+'const {operate:chosen}=ns;\n',files),
 ('copied-namespace','positive',imp+'const alias=ns;\nconst {operate:chosen}=alias;\n',files),
 ('reassigned-destructure','adverse',imp+'let {operate:chosen}=ns;\nchosen=()=>null;\n',files),
 ('opaque-computed','adverse',imp+'const key=globalThis["unknownFixtureKey"];\nconst {[key]:chosen}=ns;\n',files),
 ('mutated-object-copy','adverse',imp+'const copy={...ns};\nglobalThis["unknownMutator"](copy);\nconst {operate:chosen}=copy;\n',files),
 ('live-alias-reassignment','adverse',imp+'let alias=ns;\nalias={operate(){return null;}};\nconst {operate:chosen}=alias;\n',files),
 ('competing-fake-export','adverse',imp+'const {operate:chosen}=ns;\n',{bridge:bridge_good,leaf:fake,decoy:'export {pbkdf2Sync as other} from "node:crypto";\n'}),
 ('duplicate-export','adverse',imp+'const {operate:chosen}=ns;\n',{bridge:f'export {{operate}} from "./{leaf}";\nexport {{operate}} from "./{decoy}";\n',leaf:native,decoy:fake}),
 ]
 if lang=='ts':variants.append(('erased-type-namespace','adverse',f'import type * as ns from "./{bridge}";\nconst {{operate:chosen}}=ns;\n',files))
 # Explicit lexical parameter shadow, target within nested body, direct main call not imported proof.
 variants.append(('parameter-shadow','adverse',imp+'function run(ns'+(': any' if lang=='ts' else '')+') { const {operate:chosen}=ns;\n',files))
 for name,truth,body,support in variants:
  tail=f'const result={target};\n';
  if name=='parameter-shadow':tail+='return result; }\nrun({operate(){return null;}});\n'
  source=top+body+tail; allfiles={main:source,**support};loc=lambda s:{'start':source.index(s),'end':source.index(s)+len(s)}
  rows.append({'id':f'{lang}-{name}','language':lang,'truth':truth,'files':allfiles,'hashes':{p:h(s.encode()) for p,s in allfiles.items()},'main':main,'target':loc(target),'sentinel':loc(sentinel)})
out=pathlib.Path(sys.argv[1]);out.mkdir();data=(json.dumps(rows,sort_keys=True,separators=(',',':'))+'\n').encode();(out/'context-skeptic.json').write_bytes(data);(out/'context-skeptic.seal.json').write_text(json.dumps({'fixtureSha256':h(data),'generatorSha256':h(pathlib.Path(__file__).read_bytes()),'rows':len(rows),'sourceFirst':True,'postPrimaryExposure':True,'reservedIndependent':False},sort_keys=True)+'\n');print(len(rows),h(data))
