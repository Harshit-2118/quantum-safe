#!/usr/bin/env python3
"""Source-only follow-up triage of unlisted AST call sites. No source snippets returned."""
import argparse,collections,hashlib,json,re
from pathlib import Path
def sha(x):return hashlib.sha256(x).hexdigest()
def rows(p):return [json.loads(x) for x in p.read_text(encoding='utf-8').splitlines()]
def check(ok,msg):
    if not ok:raise ValueError(msg)
# These are selector shapes for review, not operation or provider evidence.
known={
 'public-or-wrapper-selector':{'createHash','createHmac','sign','verify','oneShotSign','oneShotVerify','timingSafeEqual','createSign','createVerify','randomBytes','randomUUID','getRandomValues','createSecretKey','createPrivateKey','createPublicKey','generateKey','deriveBits','deriveKey','encrypt','decrypt','encapsulateKey','encapsulateBits','decapsulateKey','decapsulateBits','digest','update','decode','_randomUUID','_getRandomValues','Hmac','Hash'},
 'key-lifecycle-candidate':{'importSecretKey','importJwkSecretKey','validateJwk','InternalCryptoKey','getCryptoKeyHandle','getCryptoKeyAlgorithm','getCryptoKeyExtractable','getCryptoKeyUsagesMask','getCryptoKeyType','importJWK','prepareSecretKey','preparePrivateKey','preparePublicOrPrivateKey','exportKeyJWK','importGenericSecretKey','exportJwk','export','import','getSymmetricKeySize','getPublicKey'},
 'configuration-or-validation-selector':{'validateAlgorithm','validateAlgorithms','normalizeAlgorithm','normalizeHashName','validateAsymmetricKey','checkKeyTypeWithJwk','validateKmacKeyLength','validateKeyUsages','validateUsagesNotEmpty','hasCryptoKeyUsage','getSignKey','getVerifyKey','hmacDigest','nodeDigest','nodeKey','getPadding','getSaltLength'},
 'job-or-dispatch-candidate':{'HashJob','TurboShakeJob','KangarooTwelveJob','HKDFJob','PBKDF2Job','HmacJob','KmacJob','SignJob','SecretKeyGenJob','createHkdfJob','run','jobPromise','jobPromiseThen','asyncDigest','_Hmac','_Hash','_Sign','_Verify','rsaKeyGenerate','cfrgGenerateKey','ecGenerateKey','hmacGenerateKey','aesGenerateKey','c20pGenerateKey','mlDsaGenerateKey','mlKemGenerateKey','kemHybridGenerateKey','kmacGenerateKey','ecdhDeriveBits','hkdfDeriveBits','pbkdf2DeriveBits','argon2DeriveBits','kemHybridExportKey','rsaImportKey','ecImportKey','cfrgImportKey','macImportKey','aesImportKey','c20pImportKey','mlDsaImportKey','mlKemImportKey','kemHybridImportKey','rsaSignVerify','ecdsaSignVerify','eddsaSignVerify','hmacSignVerify','mlDsaSignVerify','kmacSignVerify','rsaCipher','aesCipher','c20pCipher','kemHybridGetPublicKey','mlKemEncapsulate','kemHybridEncaps','mlKemDecapsulate','kemHybridDecaps'}
}
def main():
 p=argparse.ArgumentParser();p.add_argument('--input',type=Path,required=True);p.add_argument('--first',type=Path,required=True);p.add_argument('--out',type=Path,required=True);a=p.parse_args()
 root=a.input.resolve();first=a.first.resolve();out=a.out.resolve()
 check(root not in out.parents and root!=out and first not in out.parents and first!=out,'output boundary')
 seal=rows(first/'detail-jsbench-source-seal.jsonl')[0]; census=first/'detail-jsbench-source-census.jsonl'
 check(sha(census.read_bytes())==seal['members'][census.name],'sealed census')
 entries={x['id']:x for x in json.loads((root/'expansion.json').read_text())}
 src={}
 result=[]
 for x in rows(census):
    if x['category']!='call-or-construction' or x['queueIds']:continue
    e=entries[x['file']]
    if e['id'] not in src:
        path=root/e['path']; check(path.resolve()==path and root in path.parents,'source path')
        b=path.read_bytes(); check(sha(b)==e['sha256'],'source digest');src[e['id']]=b.decode('utf-8')
    text=src[e['id']]
    selector=x['selectorSpan']; s=text[selector[0]:selector[1]] if selector else ''
    check((sha(s.encode()) if selector else None)==x['selectorTokenSha256'],'selector digest')
    kinds=[k for k,v in known.items() if s in v]
    # A literal internal loader request is a module access observation, not a
    # cryptographic operation even when it mentions a crypto module.
    if s in ('require','internalBinding'):
        call=text[x['span'][0]:x['span'][1]]
        if re.fullmatch(r"(?:require|internalBinding)\(\s*(['\"])(?:node:crypto|crypto|internal/crypto/[A-Za-z0-9_]+)\1\s*\)",call):
            kinds.append('literal-crypto-module-request')
    row={k:x[k] for k in ('id','file','split','sourceSha256','span','selectorSpan','selectorTokenSha256','kind')}
    row.update({"reviewCandidate":bool(kinds),"triageKinds":kinds,"classification":"source-selector-triage-not-reference-label" if kinds else "not-selected-by-closed-triage-not-negative",
                "sourceEvidence":"exact AST node in sealed census", "runtimeEvidence":"unavailable", "authenticatedAuthority":"not-established",
                "exposure":"post-first-seal; historical outcomes known; no scanner predictions consumed by this tool",
                "counterexample":"same selector on arbitrary local object, shadowed module loader, or unexecuted branch; requires further origin and role review"})
    result.append(row)
 check(len(result)==seal['unlistedCalls'],'unlisted census partition')
 check(len({r['id'] for r in result})==len(result),'duplicate call IDs')
 with out.open('x',encoding='utf-8') as f:
    for r in sorted(result,key=lambda x:x['id']):f.write(json.dumps(r,sort_keys=True,separators=(',',':'))+'\n')
 print(json.dumps({"unlistedCalls":len(result),"reviewCandidates":sum(r['reviewCandidate'] for r in result),"triage":dict(collections.Counter(t for r in result for t in r['triageKinds'])),"candidateFiles":len({r['file'] for r in result if r['reviewCandidate']}),"negativeClaims":0},sort_keys=True))
if __name__=='__main__':main()
