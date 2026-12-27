#!/usr/bin/env python3
"""Replay source-only review A. Manual observations are pinned to exact admitted bytes.
No prediction or reference labels are read by this program. No source values are emitted.
"""
import argparse
import collections
import hashlib
import json
from pathlib import Path
def sha(b):
    return hashlib.sha256(b).hexdigest()
# Categorization made from direct source reading, not previous matching decisions.
# id suffix -> operation, category, relation, qualification, completeness, reason.
OBS = {
    'R07-0100': ('signature', 'key-type', 'validation-call', 'relative-import', 'partial', 'callee-body-not-established'),
    'R08-0103': ('signature', 'algorithm-allowlist', 'validation-call', 'relative-import', 'partial', 'callee-body-not-established'),
    'R08-0104': ('signature', 'algorithm-allowlist', 'membership-check', 'local-binding', 'partial', 'opaque-return-and-conditional-guard'),
    'R08-0106': ('signature', 'key-type', 'validation-call', 'relative-import', 'partial', 'callee-body-not-established'),
    'R08-0108': ('signature', 'key-type', 'validation-call', 'relative-import', 'partial', 'callee-body-not-established'),
    'R17-0138': ('signature', 'algorithm-allowlist', 'declaration', 'local-binding', 'syntax-complete', 'literal-object-of-literal-lists'),
    'R17-0139': ('signature', 'curve', 'declaration', 'local-binding', 'syntax-complete', 'literal-object-of-literal-selectors'),
    'R17-0140': ('signature', 'algorithm-allowlist', 'membership-check', 'local-binding', 'partial', 'dynamic-key-selection-and-guard'),
    'R18-0144': ('signature', 'algorithm-allowlist', 'declaration', 'local-binding', 'syntax-complete', 'literal-list-later-conditional-mutation'),
    'R18-0145': ('signature', 'algorithm-allowlist', 'mutation', 'local-binding', 'partial', 'runtime-support-guard'),
    'R18-0146': ('signature', 'algorithm-allowlist', 'forwarding', 'module-request', 'partial', 'bound-external-helper-unresolved'),
    'R18-0152': ('signature', 'key-type', 'validation-call', 'module-request', 'partial', 'conditional-relative-helper'),
    'R19-0157': ('signature', 'algorithm-allowlist', 'declaration', 'local-binding', 'syntax-complete', 'literal-list-later-conditional-mutation'),
    'R19-0158': ('signature', 'algorithm-allowlist', 'declaration', 'local-binding', 'syntax-complete', 'literal-list'),
    'R19-0159': ('signature', 'algorithm-allowlist', 'declaration', 'local-binding', 'syntax-complete', 'literal-list-later-conditional-mutation'),
    'R19-0160': ('signature', 'algorithm-allowlist', 'declaration', 'local-binding', 'syntax-complete', 'literal-list'),
    'R19-0161': ('signature', 'algorithm-allowlist', 'mutation', 'local-binding', 'partial', 'runtime-support-guard'),
    'R19-0162': ('signature', 'algorithm-allowlist', 'mutation', 'local-binding', 'partial', 'runtime-support-guard'),
    'R19-0168': ('signature', 'algorithm-allowlist', 'default-assignment', 'local-binding', 'partial', 'conditional-key-kind-callback'),
    'R19-0169': ('signature', 'algorithm-allowlist', 'default-assignment', 'local-binding', 'partial', 'conditional-key-kind-callback'),
    'R19-0170': ('signature', 'algorithm-allowlist', 'default-assignment', 'local-binding', 'partial', 'conditional-key-kind-callback'),
    'R19-0171': ('signature', 'algorithm-allowlist', 'default-assignment', 'local-binding', 'partial', 'conditional-key-kind-callback'),
    'R19-0172': ('signature', 'algorithm-allowlist', 'membership-check', 'local-binding', 'partial', 'opaque-option-and-conditional-guard'),
    'R19-0173': ('signature', 'key-type', 'validation-call', 'module-request', 'partial', 'conditional-relative-helper'),
    'R25-0311': ('mac', 'jwk-validation', 'validation-call', 'privileged-module-request-unresolved', 'partial', 'module-request-not-authenticated'),
    'R27-0326': ('signature', 'salt-length', 'default-assignment', 'privileged-binding-unresolved', 'partial', 'conditional-default-internal-binding'),
}
def review(root: Path):
    files = {x['id']:x for x in json.loads((root/'expansion.json').read_text())}
    rows=[]
    for line in (root/'configuration-queue.jsonl').read_text().splitlines():
        q=json.loads(line)
        f=files[q['file']]
        b=(root/f['path']).read_bytes()
        s=b.decode('utf-8')
        assert sha(b)==q['sourceSha256']==f['sha256']
        assert 0<=q['start']<=q['anchorStart']<q['anchorEnd']<=q['end']<=len(s)
        assert q['id'].startswith('V3-')
        op,cat,rel,qual,comp,why=OBS[q['id'][3:]]
        rows.append(dict(q, operation=op, category=cat, relation=rel, qualification=qual,
              completeness=comp, reason=why, sourceSyntaxSupported=True,
              packageAuthenticated=False, runtimeProven=False, effectiveConfigurationProven=False,
              spanUnit='unicode-codepoint', spanSha256=sha(s[q['start']:q['end']].encode()),
              selectorSha256=sha(s[q['anchorStart']:q['anchorEnd']].encode())))
    assert set(x['id'][3:] for x in rows)==set(OBS) and len(rows)==26
    assert collections.Counter(x['split'] for x in rows)=={'repair':7,'replication':19}
    return rows
def main():
    p=argparse.ArgumentParser()
    p.add_argument('--handoff',type=Path,required=True)
    p.add_argument('--out',type=Path,required=True)
    a=p.parse_args()
    rows=review(a.handoff)
    assert not a.out.exists()
    a.out.write_text(''.join(json.dumps(x,sort_keys=True,separators=(',',':'))+'\n' for x in rows),encoding='utf-8')
    print(json.dumps({'rows':len(rows),'sha256':sha(a.out.read_bytes()),'split':dict(collections.Counter(x['split'] for x in rows))}))
if __name__=='__main__': main()
