from pathlib import Path
import json,hashlib,re
r=Path(__import__('sys').argv[1]).resolve()
truth=[json.loads(l) for l in (r/'truth.jsonl').read_text().splitlines()]
rolemap={
 'hmac-create':('mac','mac'),
 'digest-factory':('mac','mac'),
 'hmac-key-import':('key-import','key-import'),
 'hmac-key-generate':('key-generation','key-generation'),
 'hmac-sign':('signing','mac-signing'),
 'hmac-verify':('verification','mac-verification'),
 'jose-sign':('signing','mac-signing'),
 'jose-verify':('verification','mac-verification')
}
provmap={'node:crypto':'node:crypto','node:crypto/webcrypto':'webcrypto','jose':'jose','@noble/hashes':None,'crypto-js':None}
def closing(line,i):
 assert line[i]=='('
 depth=0; quote=None; escape=False
 for j in range(i,len(line)):
  c=line[j]
  if quote:
   if escape: escape=False
   elif c=='\\': escape=True
   elif c==quote: quote=None
   continue
  if c in "'\"\x60": quote=c
  elif c=='(': depth+=1
  elif c==')':
   depth-=1
   if depth==0: return j+1
 raise AssertionError(line)
normalized=[]
idx={x['assertion_id']:x for x in truth}
for row in truth:
 x=row['endpoint']; raw=(r/'source'/row['file']).read_bytes(); assert hashlib.sha256(raw).hexdigest()==row['source_sha256']; src=raw.decode('ascii'); ls=src.splitlines(keepends=True); line=ls[x['line']-1]; base=sum(map(len,ls[:x['line']-1]))
 start=x['column']-1; anchor=x['text']
 if anchor.endswith('('): op=start+len(anchor)-1
 elif anchor.endswith('()'): op=start+len(anchor)-2
 else: op=start+len(anchor)
 assert line[op]=='(',(row['assertion_id'],anchor,line[op:])
 end=closing(line,op)
 if anchor=='.sign':
  start=line.index(' = ')+3
 # ultimate higher order invocation is semantic endpoint for these outer-call assertions
 if row['state']=='uncertain' and end<len(line) and line[end]=='(':
  end=closing(line,end)
 call=line[start:end]
 assert '\n' not in call
 operation,role=rolemap[row['role']]
 provider=provmap[row['target_provider']]
 # Exact key's negative forbidden family mirrors its positive twin. For uncertainty undefined digest is null; HMAC generic prohibits definite targeted family.
 family=row['target_family'] if row['state']!='uncertain' else None
 core={'provider':provider,'family':family,'operation':operation,'role':role,'origin':'call'}
 expected={**core,'family':row['expected_family']} if row['state']=='positive' else None
 # Verification policy calls are callable endpoints; semantic role specifies permitted keyed signature.
 normalized.append({'assertion_id':row['assertion_id'],'project':row['project'],'file':row['file'],'language':row['language'],'source_sha256':row['source_sha256'],'state':row['state'],'endpoint':{'start_utf16':base+start,'end_utf16_exclusive':base+end,'line':x['line'],'column':start+1,'end_line':x['line'],'end_column_exclusive':end+1,'text':call},'callee_endpoint':x,'expected_key':expected,'forbidden_key':core if row['state']!='positive' else None,'mapping_note':'Closed provider vocabulary does not represent semantic provider; no exact-credit claim' if provider is None else 'Source-only pre-output ontology translation','semantic_provider':row['target_provider'],'semantic_role':row['role'],'negative_twin':row['negative_twin'],'uncertainty_scope':'Any definite HMAC family at endpoint in indicated operation/role, including when provider is not representable; unknown hash family remains null' if row['state']=='uncertain' else None})
(r/'normalized-labels.jsonl').write_text(''.join(json.dumps(x,sort_keys=True)+'\n' for x in normalized),newline='\n')
(r/'normalized-mapping.json').write_text(json.dumps({'schema':'phase8-transfer-normalized-v1','state':'author-first; closed-contract translation before scanner output','provider_mapping':provmap,'role_mapping':{k:{'operation':v[0],'role':v[1],'origin':'call'} for k,v in rolemap.items()},'endpoint':'UTF-16 full call expression from callee receiver start to matching closing parenthesis, excluding semicolon; outer immediate invocation included for uncertain higher-order expressions; original callee spans preserved','family':'HMAC-SHA256/384/512 exact semantic family; unresolved null fields never grant exact positive credit','negative':'forbidden_key contains target family, provider, normalized operation/role; twin retained; distinct other crypto claims may be emitted','uncertain':'forbidden_key.family null indicates wildcard against any definite HMAC family, not an exact family claim; provider null means closed provider taxonomy unsupported, not exact credit','origins':'All endpoints are calls, not static config declarations. No configuration-only endpoint falsely labeled call.'},indent=2,sort_keys=True)+'\n',newline='\n')
print('normalized',len(normalized),'unsupported provider positives',sum(x['expected_key'] is not None and x['expected_key']['provider'] is None for x in normalized))
