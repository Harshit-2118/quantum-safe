"""Closed detail validator; trusted bundled schema, no target/environment access."""
import json
from pathlib import Path
SCHEMA=json.loads((Path(__file__).resolve().parents[2]/'schemas/advanced-classical-detail-v1.schema.json').read_bytes())
def _validate(v,s):
    if 'oneOf' in s:return sum(_validate(v,x) for x in s['oneOf'])==1
    if 'const' in s:return type(v) is type(s['const']) and v==s['const']
    if 'enum' in s:return any(type(v) is type(x) and v==x for x in s['enum'])
    kind=s.get('type')
    if kind=='object':
        return type(v) is dict and set(s['required'])<=set(v)<=set(s['properties']) and all(_validate(x,s['properties'][k]) for k,x in v.items())
    if kind=='array':
        return type(v) is list and len(v)<=s['maxItems'] and len({json.dumps(x,sort_keys=True,separators=(',',':')) for x in v})==len(v) and all(_validate(x,s['items']) for x in v)
    if kind=='integer':return type(v) is int and s['minimum']<=v<=s['maximum']
    if kind=='boolean':return type(v) is bool
    return False
def valid_detail(value):
    try:return _validate(value,SCHEMA)
    except (TypeError,ValueError,KeyError,RecursionError):return False

def detail_family_ok(family,operation,detail):
    """Check semantic membership after closed shape; no detached detail claims."""
    if detail is None:return True
    if not valid_detail(detail):return False
    d=detail;k=d['kind'];p=d.get('parameters',{})
    if k=='aes':
        wanted={'encrypt':'encryption','decrypt':'decryption','tag-verify':'verification','key-generate':'symmetric-key-generation'}.get(d['role'],'aead-configuration')
        if d['role']=='update' and d['direction']!='unknown':wanted={'encrypt':'encryption','decrypt':'decryption'}[d['direction']]
        return family==('AES-GCM' if d['mode']=='GCM' else 'AES API') and operation==wanted
    if k=='kdf':
        required={'PBKDF2 API':{'iterations','outputBytes','saltLiteral','digest'},'scrypt API':{'N','r','p','outputBytes','saltLiteral'},'HKDF API':{'outputBytes','saltLiteral','digest'}}[d['family']]
        return family==d['family'] and operation=='key-derivation' and d['purpose']==('key-expansion' if family=='HKDF API' else 'password-based-derivation') and set(p)<=required|{'saltBytes'} and set(d['unknownParameters'])==required-set(p)
    if k=='password':
        wanted={'salt-generation':'salt-generation','hashing':'password-hashing','raw-derivation':'password-hashing','verification':'password-verification','rehash-policy':'rehash-check'}[d['purpose']]
        fields={'saltSource','saltBytes'}|({'rounds'} if family=='bcrypt API' else {'timeCost','memoryKiB','parallelism','outputBytes','variant'})
        return family==d['family'] and operation==wanted and set(p)<=fields and not (family=='bcrypt API' and d['purpose'] in ('raw-derivation','rehash-policy')) and not (family=='Argon2 API' and d['purpose']=='salt-generation')
    if k=='jwt':
        return family=='PyJWT API' and operation==d['role'] and (d['algorithmSelection']!='omitted' or not d['algorithms']) and (d['role']!='token-encoding' or not set(d)&{'verifySignature','strictAudience','claimChecks','requiredClaims','requiredClaimsStatus','claimArguments'}) and (d.get('requiredClaimsStatus')!='omitted' or not d.get('requiredClaims'))
    if k=='digest':
        return family==d['family'] and operation==d['role'] and ((d['role']=='digest' and not family.startswith('HMAC-') and d['purpose']=='digest-consumer-unknown' and d['keyEvidence']=='not-applicable') or (d['role']!='digest' and family in ('HMAC-MD5','HMAC-SHA1','HMAC-SHA256','HMAC-SHA512') and d['purpose']=='authentication-role' and d['keyEvidence']=={'mac':'unknown','mac-key-generation':'configured','mac-signing':'static-provenance','mac-verification':'static-provenance'}[d['role']]))
    if k=='symmetric':
        return family=='ChaCha20-Poly1305' and operation in ('aead-configuration','encryption','decryption','symmetric-key-generation') and (operation!='encryption' or d['direction']=='encrypt') and (operation!='decryption' or d['direction']=='decrypt')
    if k=='key-lifecycle-request':
        return family=='KMS' and operation==d['request'] and (d['state']=='literal')==('days' in d)
    if k=='jose':
        wanted={'jwt-signing':'signing','jwt-verification':'verification','jws-signing':'signing','jws-verification':'verification','jwe-encryption':'encryption','jwe-decryption':'decryption','jwk-import':'key-import','jwks-resolver':'configuration'}[d['role']]
        jwe=d['role'].startswith('jwe-')
        return family=='JWT' and operation==wanted and (d['algorithmState']!='omitted' or not d['algorithms']) and (d['contentEncryptionState']!='omitted' or not d['contentEncryptionAlgorithms']) and (jwe or d['contentEncryptionState']=='omitted' and not d['contentEncryptionAlgorithms']) and (d['role']=='jwt-verification' or not set(d)&{'issuerState','audienceState','clockToleranceSeconds'}) and (d['role']=='jwks-resolver' or not set(d)&{'resolver','cacheMaxAgeMs'}) and (d['role']!='jwks-resolver' or 'resolver'in d and d['algorithmState']=='omitted')
    return False
