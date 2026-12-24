"""Regenerate closed v1 report schema from trusted model vocabulary."""
import json,runpy
from pathlib import Path
R=Path(__file__).resolve().parents[2];M=runpy.run_path(str(R/'scripts/xxl/inventory_model.py'))
def e(v):return {'enum':list(v)}
def null(x):return {'anyOf':[x,{'type':'null'}]}
def obj(props):return {'type':'object','additionalProperties':False,'required':list(props),'properties':props}
def arr(x,max):return {'type':'array','maxItems':max,'items':x}
pos={'type':'integer','minimum':1,'maximum':1000000};ord={'type':'integer','minimum':1,'maximum':128}
position=null(obj({'ordinal':ord,'line':pos,'column':pos}));lang=e(M['LANG']);family=e(M['FAMILIES']);parameter=null(e(M['PARAMETERS']));provider=e(M['PROVIDERS']);ev=e(M['EVIDENCE']);reason=null(e(M['REASONS']));ident={'type':'string','pattern':'^c[0-9]{5}$'}
detail_file=R/'schemas/advanced-classical-detail-v1.schema.json'
detail=json.loads(detail_file.read_text()) if detail_file.is_file() else {'type':'null'}
detail={k:v for k,v in detail.items() if k not in ('$schema','title')}
protocol_file=R/'schemas/advanced-protocol-detail-v1.schema.json'
protocol_detail=json.loads(protocol_file.read_text()) if protocol_file.is_file() else {'type':'null'}
protocol_detail={k:v for k,v in protocol_detail.items() if k not in ('$schema','title')}
components={
 'algorithm':{'family':family,'parameter':parameter},
 'provider':{'provider':provider},
 'library':{'library':e(M['LIBRARIES']),'version':{'type':'null'}},
 'operation':{'operation':e(M['OPERATIONS']),'family':family,'parameter':parameter,'provider':provider,'evidence':ev,'reason':reason,'context':e(('test','conditional','declaration','application-or-unknown','unknown')),'detail':null(detail) if detail_file.is_file() else {'type':'null'},'protocolDetail':null(protocol_detail) if protocol_file.is_file() else {'type':'null'},'policy':null({'oneOf':[obj({'consumer':e(M['TLS_CONSUMERS']),'setting':{'const':k},'value':e(v)}) for k,v in M['TLS_SETTINGS'].items()]}),'position':position,'language':lang},
 'key':{'position':position,'role':e(M['KEY_ROLES']),'origin':e(M['ORIGINS'])},
 'certificate':{'position':position,'role':e(M['CERT_ROLES']),'publicKeyFamily':family,'signatureFamily':family,'usage':dict(arr(e(M['USAGES']),len(M['USAGES'])),uniqueItems=True)},
 'protocol':{'name':e(M['PROTOCOLS']),'endpointRole':e(M['ENDPOINT_ROLES'])},
 'service':{'ordinal':null(ord)},
 'configuration':{'source':e(('source','manifest','framework','unknown')),'position':position},
 'source':{'language':lang,'position':position}
}
inv=obj({'version':{'const':1},'kind':{'const':'quantumsafe-advanced-inventory'},'disclosure':e(('local','restricted')),'sourceIdentity':null({'type':'string','pattern':'^[0-9a-f]{64}$'}),'status':e(('complete','partial')),'coverage':arr(obj({'ordinal':ord,'language':lang,'status':e(M['STATUSES']),'reason':reason}),128),'components':arr({'oneOf':[obj({'id':ident,'kind':{'const':k},**v}) for k,v in components.items()]},M['MAX_COMPONENTS']),'relationships':arr(obj({'from':ident,'type':e(M['RELATIONS']),'to':ident}),M['MAX_EDGES']),'deploymentEvidence':{'const':'not-collected'},'humanReview':{'const':'pending'},'score':{'type':'null'}})
meta={'$schema':'http://json-schema.org/draft-07/schema#','title':'QuantumSafe native source-only advanced inventory v1',**inv}
cbom={'$schema':'http://json-schema.org/draft-07/schema#','title':'QuantumSafe native CBOM v1',**obj({'version':{'const':1},'kind':{'const':'quantumsafe-native-cbom'},'inventory':inv,'interop':{'const':{'cycloneDX':'not-claimed','unmapped':['external-standard-schema','runtime-provider-version','deployed-protection']}}})}
for name,data in (('advanced-inventory-v1.schema.json',meta),('advanced-cbom-v1.schema.json',cbom)):
 (R/'schemas'/name).write_text(json.dumps(data,sort_keys=True,indent=2)+'\n')
