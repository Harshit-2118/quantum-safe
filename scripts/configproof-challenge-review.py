#!/usr/bin/env python3
"""Source-only post-exposure adjudication without altering the sealed challenge oracle."""
import argparse,json,pathlib,collections
p=argparse.ArgumentParser();p.add_argument('first',type=pathlib.Path);p.add_argument('post',type=pathlib.Path);p.add_argument('out',type=pathlib.Path);a=p.parse_args()
read=lambda q:{r['id']:r for r in (json.loads(x) for x in q.read_text(encoding='utf8').splitlines())}
first,post=read(a.first),read(a.post);assert set(first)==set(post)
# These are adjudication notes, not rewritten expectations or promotion rules.
# In particular supplied opaque expressions do not identify effective values.
taxonomy={
'CP-002':'HMAC digest selector is classified as generic algorithm-selector, not a loss of syntax.',
'CP-028':'randomBytes argument is a byte-count; the source-only oracle key-length category was too strong.',
'CP-040':'AES-CTR counter selector is a counter, not a nonce; revised category separates this without runtime counter safety.',
'CP-041':'AES-CTR length denotes counter bits, not key length. The original expectation was too strong; the revised closed counter-length category is correct.',
'CP-044':'HMAC sign does not accept hash as a sign algorithm object option; the imported key controls hash. A source field alone is not typed operation configuration.',
'CP-045':'HMAC verify does not accept hash as a verify algorithm object option; the imported key controls hash. A source field alone is not typed operation configuration.',
'CP-053':'Opaque salt expression does not prove salt length. The original oracle was too specific.',
'CA-002':'This fixture lacks a known algorithm name. Source suffix field exists but is not supported typed operation configuration; independent valid named algorithm lifetime control preserves explicit suffix syntax after spread.',
'CA-039':'Unbound WebCrypto method alias escaped to an opaque callee. Require conservative handling rather than claiming usable receiver.',
'CP-136':'Optional call has an additional possible non-execution branch; a withheld qualification is defensible.',
'CP-144':'The scenario name says computed but fixture uses a direct dot selector. No computed-selector credit.',
}
rows=[]
for id in sorted(first):
    f,n=first[id],post[id]
    base=id.rsplit('-',1)[0]
    logical=base[:-1] if f['kind'] in ('positive','negative') else base
    if f['exact'] and n['exact'] and logical!='CP-144':continue
    facts=n['observation']['facts'];target=n['target']
    same=[x for x in facts if [x['anchorStart'],x['anchorEnd']]==target['sel'] and x['category']==target['category'] and x['relation']==target['relation']]
    reason=taxonomy.get(logical)
    if logical.startswith('CP-') and 91 <= int(logical[3:]) <= 130 and f['kind']=='positive' and not n['exact']:
        classification='source-oracle-invalid-purpose';reason='Original composition fixture omitted or left opaque the WebCrypto algorithm name. Revised typed-option recognition conservatively withholds the field; valid named-options lifetime controls independently demonstrate spread, alias, computed and mutation mechanisms. The frozen first and post assertions remain unchanged.'
    elif reason:classification='source-oracle-or-boundary-dispute'
    elif same and all(x['completeness']!='explicit' for x in same):
        classification='visible-uncertain';reason='Exact configuration syntax is visible but its expression is opaque; retain uncertainty instead of value/effect inference.'
    elif n['exact'] and not f['exact']:classification='repaired';reason='The original sealed expectation now passes; native facts changed at the target.'
    elif f['exact'] and not n['exact']:classification='regression';reason='The original exact challenge control was lost; review configuration semantics before crediting.'
    elif n['expectation']=='withhold':classification='unresolved-negative';reason='An explicit target fact conflicts with the sealed withhold expectation; requires independent authority/composition review.'
    elif n['observation']['anchored']:classification='taxonomy-or-geometry-dispute';reason='Some syntax is recognized but category/relation/completeness or exact span is different; no credit for proximity.'
    else:classification='unsupported';reason='No qualifying target syntax fact; support boundary or missing recognition, not inferred absence of configuration.'
    rows.append({'id':id,'feature':n['feature'],'sourceSha256':n['sourceSha256'],'mode':n['mode'],'firstExact':f['exact'],'postExact':n['exact'],'classification':classification,'reason':reason,'target':n['target'],'observedFacts':len(facts),'relatedFacts':len(same)})
a.out.write_text(''.join(json.dumps(r,sort_keys=True,separators=(',',':'))+'\n' for r in rows),encoding='utf8')
print(json.dumps({'rows':len(rows),'classification':dict(collections.Counter(r['classification'] for r in rows))},sort_keys=True))
