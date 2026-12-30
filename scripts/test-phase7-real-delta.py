#!/usr/bin/env python3
"""Compare actual sealed replay receipts, without exposing private coordinates.

The site states come from the unchanged command parity and V3 scorer, as
validated by test-phase7-real-replay.py. Native changes are independently
counted at exact geometry and never mapped to a different provider/tier.
"""
from __future__ import annotations
import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import runpy


def need(ok, why):
    if not ok:
        raise ValueError(why)


def canon(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode()


def load(path):
    def unique(pairs):
        d = {}
        for k, v in pairs:
            need(k not in d, 'duplicate-key')
            d[k] = v
        return d
    return [json.loads(x, object_pairs_hook=unique, parse_constant=lambda _: need(False, 'nonfinite')) for x in path.read_bytes().splitlines() if x]


def index(data, key):
    d = {key(v): v for v in data}
    need(len(d) == len(data), 'duplicate-identity')
    return d


def audit(path, tree):
    rows = load(path)
    need(rows[0]['kind'] == 'capture-summary' and rows[0]['tree'] == tree and all(v['tree'] == tree for v in rows), 'stale-audit-tree')
    return rows


def site_delta(before, after):
    key = lambda v: tuple(v[k] for k in ('kind', 'mode', 'case')) + (v['split'],) if v['kind'] == 'strict-waterfall' else tuple(v[k] for k in ('kind', 'lane', 'command', 'mode', 'case'))
    A = index([v for v in before if v['kind'] in ('strict-waterfall', 'command-waterfall')], key)
    B = index([v for v in after if v['kind'] in ('strict-waterfall', 'command-waterfall')], key)
    need(A.keys() == B.keys() and len(A) == 3780, 'site-population-drift')
    groups = defaultdict(Counter); out = []
    for k, a in A.items():
        b = B[k]; typ = a['kind']; dim = ('v3-strict', a['mode'], a['split']) if typ == 'strict-waterfall' else (a['lane'], a['command'], a['mode'])
        for lang in ('all', a['language']):
            c = groups[dim + (lang,)]; c['eligible'] += 1
            if typ == 'strict-waterfall':
                before, after = a['strictMatch'], b['strictMatch']; c['canonicalBefore'] += int(a['canonicalMatch']); c['canonicalAfter'] += int(b['canonicalMatch'])
            else:
                before, after = a['state'] == 'exact', b['state'] == 'exact'
                c['evaluatedBefore'] += int(a['evaluated']); c['evaluatedAfter'] += int(b['evaluated'])
            c['beforeMatched'] += int(before); c['afterMatched'] += int(after); c['gained'] += int(after and not before); c['lost'] += int(before and not after)
            c['stageChanges'] += int(a['firstLimitingLayer'] != b['firstLimitingLayer'])
        changes = {q: {'before': a[q], 'after': b[q]} for q in a if q != 'tree' and a[q] != b[q]}
        if changes:
            out.append({'kind': 'opaque-site-transition', 'lane': list(dim), 'case': a['case'], 'language': a['language'], 'changes': changes})
    return [{'kind': 'site-delta-aggregate', 'lane': list(k[:-1]), 'language': k[-1], 'counts': dict(v)} for k, v in sorted(groups.items())] + out


def command_delta(base, final, scaled=False):
    a = load(base / 'receipts.jsonl'); b = load(final / 'receipts.jsonl')
    key = lambda x: (x['command'], x['mode'], x['group'])
    A = index(a, key); B = index(b, key)
    need(A.keys() == B.keys() and len(A) == (74 if scaled else 111), 'invocation-population-drift')
    fields = ('exit', 'failure', 'summary', 'files', 'sourceDigestBefore', 'sourceDigestAfter', 'runtime', 'argv', 'stderrBytes', 'stderrSha256')
    summary = defaultdict(Counter)
    for k, x in A.items():
        y = B[k]; c = summary[k[:2]]; c['invocations'] += 1
        diff = [v for v in fields if x[v] != y[v]]; c['equalValidatedProjection'] += int(not diff)
        c['baseExit0'] += int(x['exit'] == 0); c['baseExit2'] += int(x['exit'] == 2); c['finalExit0'] += int(y['exit'] == 0); c['finalExit2'] += int(y['exit'] == 2)
        for f in diff:
            c['changed:' + f] += 1
    return [{'kind': 'command-delta', 'lane': 'scale' if scaled else 'ordinary', 'command': k[0], 'mode': k[1], 'counts': dict(v)} for k, v in sorted(summary.items())]


def raw_native_delta(base, final, files):
    result = []
    for mode in ('isolated', 'project'):
        a = index(load(base / f'raw-base-{mode}.jsonl'), lambda x: x['file'])
        b = index(load(final / f'raw-final-{mode}.jsonl'), lambda x: x['file'])
        need(a.keys() == b.keys() == files.keys(), 'native-file-population')
        counts = defaultdict(Counter)
        for fid, x in a.items():
            y = b[fid]; meta = files[fid]
            need(x['sha256'] == y['sha256'] == meta['sha256'], 'native-source-drift')
            g = lambda f: tuple(f[k] for k in ('start', 'end', 'anchorStart', 'anchorEnd'))
            sig = lambda f: tuple(f[k] for k in ('provider', 'operation', 'family', 'role', 'evidenceTier', 'origin'))
            def bucket(z):
                d = defaultdict(Counter)
                for f in z['facts']:
                    d[g(f)][sig(f)] += 1
                return d
            A, B = bucket(x), bucket(y)
            c = counts[(meta['language'], meta['split'])]; c['files'] += 1;c['beforeFacts'] += len(x['facts']);c['afterFacts'] += len(y['facts'])
            c['beforeGeometry'] += len(A);c['afterGeometry'] += len(B);c['parserStatusChanges'] += int(x['status'] != y['status'])
            for geo in A.keys() | B.keys():
                p, q = A.get(geo, Counter()), B.get(geo, Counter())
                c['retainedExactSemanticFacts'] += sum((p & q).values())
                c['addedGeometryFacts'] += sum(q.values()) if not p else 0;c['removedGeometryFacts'] += sum(p.values()) if not q else 0
                if p and q and p != q:
                    c['existingGeometrySemanticChanges'] += 1
                    c['withdrawnOldSemanticTuplesAtExistingGeometry'] += sum((p - q).values());c['newSemanticTuplesAtExistingGeometry'] += sum((q - p).values())
                    # Family/owner/role/tier corrections are distinguished from new geometry.
                    for pos, label in enumerate(('provider', 'operation', 'family', 'role', 'evidenceTier', 'origin')):
                        c['changedAtExistingGeometry:' + label] += int({v[pos] for v in p} != {v[pos] for v in q})
        result.extend({'kind': 'native-operation-delta', 'mode': mode, 'language': k[0], 'split': k[1], 'counts': dict(v)} for k, v in sorted(counts.items()))
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for arg in ('source', 'reference', 'outer', 'base-audit', 'base-ordinary', 'base-scale', 'base-v3', 'final-audit', 'final-capture', 'output'):
        p.add_argument('--' + arg, type=Path, required=True)
    a = p.parse_args()
    m = runpy.run_path(str(a.source / 'scripts/test-phase7-real-replay.py'))
    replay = m['Replay'](a.source, a.reference, a.outer)
    base_tree = replay.kit['base']['tree']
    before, after = audit(a.base_audit, base_tree), audit(a.final_audit, replay.tree)
    output = site_delta(before, after)
    output += command_delta(a.base_ordinary, a.final_capture / 'ordinary')
    output += command_delta(a.base_scale, a.final_capture / 'scale', True)
    output += raw_native_delta(a.base_v3, a.final_capture / 'v3', replay.files)
    need(replay.digest() == replay.tree, 'source-mutated')
    for x in output:
        x['tree'] = replay.tree; x['baseTree'] = base_tree
    m['write_rows'](replay.external(a.output), output)
    print(json.dumps({'rows': len(output), 'siteTransitions': sum(v['kind'] == 'opaque-site-transition' for v in output), 'tree': replay.tree}, sort_keys=True))


if __name__ == '__main__':
    main()
