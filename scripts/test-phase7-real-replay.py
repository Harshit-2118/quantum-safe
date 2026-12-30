#!/usr/bin/env python3
"""Phase 7 sealed development replay and opaque diagnostics (never target execution).

Use only supplied reference and exact disposable scanner. All capture data are
private, separate from reports; returned JSONL uses ordinal case IDs only.
The original command-parity runner, V3 extraction/projection and scorer are
called unchanged. Strict score counts are the fixed reference comparison, not
actual precision or proof that unmatched rows are false recommendations.
"""
from __future__ import annotations
import argparse
from collections import Counter, defaultdict, deque
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def canon(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(',', ':'), allow_nan=False).encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def unique(pairs):
    out = {}
    for k, v in pairs:
        need(k not in out, 'duplicate-json-key')
        out[k] = v
    return out


def load(data):
    return json.loads(data, object_pairs_hook=unique, parse_constant=lambda _: need(False, 'nonfinite-json'))


def read(path):
    return load(path.read_bytes())


def rows(path):
    return [load(v) for v in path.read_bytes().splitlines() if v]


def write(path, data):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as f:
        f.write(data)


def write_rows(path, values):
    write(path, b''.join(canon(v) + b'\n' for v in values))


def idx(values, key='id'):
    out = {x[key]: x for x in values}
    need(len(out) == len(values), 'duplicate-row-id')
    return out


class Replay:
    def __init__(self, source, reference, outer):
        self.source, self.reference, self.outer = [p.resolve(strict=True) for p in (source, reference, outer)]
        self.kit = runpy.run_path(str(self.outer / 'tools/accuracy.py'))
        self.kit['verify']()
        self.tree = self.digest()
        sys.path.insert(0, str(self.source / 'scripts'))
        self.scale = runpy.run_path(str(self.source / 'scripts/scale-real-replay.py'))
        self.runner, self.matching, self.provenance = [self.scale[k] for k in ('runner', 'matching', 'provenance')]
        self.score = runpy.run_path(str(self.source / 'scripts/benchmark-v3-score.py'))
        self.protected = tuple(runpy.run_path(str(self.source / 'scripts/extraction-replay.py'))['PROTECTED']) + (
            'parity_runner.py', 'parity_matching.py', 'parity_provenance.py', 'parity-crosswalk-v1.json',
            'scale-real-replay.py', 'test-phase1-writer-loader.mjs', 'extraction-replay.py')
        pins = read(self.outer / 'base.json')['files']
        for name in self.protected:
            rel = 'scripts/' + name
            need(sha((self.source / rel).read_bytes()) == pins[rel], 'protected-scanner-script-changed')
        self.manifest = self.provenance.validate_manifest(self.reference)
        self.files, self.labels, self.text = self.matching.load_population(self.reference)
        self.eligible = {k: v for k, v in self.labels.items() if v['inclusion'] == 'eligible'}
        self.site_id = {k: f'S{i:04d}' for i, k in enumerate(sorted(self.eligible), 1)}
        need(len(self.manifest) == 31 and len(self.eligible) == 315, 'baseline-population')
        with tempfile.TemporaryDirectory(prefix='p7-real-runtime-') as t:
            self.node, self.python, self.identity = self.runner.local_tools(self.source, self.source, Path(t))
        self.identity.update(self.runner.kit_identity(self.reference, self.source))

    def digest(self):
        return self.kit['digest'](self.kit['collect'](self.source))

    def external(self, path):
        p = path.resolve()
        need(all(not p.is_relative_to(root) for root in (self.source, self.reference, self.outer)), 'external-output-required')
        return p

    def run_subprocess(self, argv, timeout=900):
        r = subprocess.run(argv, cwd=self.source, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
        return {'exit': r.returncode, 'stdoutSha256': sha(r.stdout), 'stderrSha256': sha(r.stderr)}

    def scale_only(self, dest, workers):
        dest = self.external(dest)
        dest.mkdir(mode=0o700)
        groups = defaultdict(list)
        for item in self.manifest:
            groups[item['repo']].append(item)
        jobs = [(cmd, mode, group) for cmd in self.scale['SCALE_COMMANDS'] for mode in self.runner.MODES
                for group in ([v] for v in self.manifest) if mode == 'isolated'] + [
                    (cmd, 'project', groups[k]) for cmd in self.scale['SCALE_COMMANDS'] for k in sorted(groups)]
        manifest_sha = self.runner.sha(self.runner.canonical(self.manifest))
        def one(job):
            cmd, mode, group = job
            return self.scale['run_scaled'](self.reference, group, cmd, mode, source_root=self.source, node=self.node, python=self.python,
                                             identity=self.identity, tree=self.tree, manifest_sha=manifest_sha, timeout=120)
        with ThreadPoolExecutor(max_workers=workers) as pool:
            receipt = list(pool.map(one, jobs))
        self.scale['validate_scaled'](receipt, self.manifest, tree=self.tree, identity=self.identity)
        write_rows(dest / 'receipts.jsonl', receipt)
        write(dest / 'analysis.json', self.runner.canonical(self.scale['summarize_scale'](self.reference, receipt)))
        need(len(receipt) == 74 and not any(x['failure'] for x in receipt), 'incomplete-scale-replay')

    def capture(self, output, phase, workers):
        d = self.external(output)
        d.mkdir(mode=0o700)
        ordinary = self.run_subprocess([sys.executable, '-I', '-B', str(self.outer / 'tools/cohort.py'),
                                        str(self.source), str(self.reference), str(d / 'ordinary')])
        write(d / 'ordinary-command.json', canon(ordinary))
        need(ordinary['exit'] == 0, 'cohort-command-failed')
        self.scale_only(d / 'scale', workers)
        v3 = self.run_subprocess([sys.executable, '-I', '-B', str(self.source / 'scripts/extraction-replay.py'),
                                  '--handoff', str(self.reference), '--base', str(self.source), '--tree', str(self.source),
                                  '--phase', phase, '--out', str(d / 'v3'), '--python', str(self.python)])
        write(d / 'v3-command.json', canon(v3))
        need(v3['exit'] == 0, 'v3-command-failed')
        need(self.tree == self.digest(), 'scanner-tree-mutated')
        write(d / 'capture.json', canon({'tree': self.tree, 'identity': self.identity, 'phase': phase,
                                          'ordinary': ordinary, 'v3': v3, 'scale': 74}))

    def validate_command_lanes(self, ordinary, scale):
        normal, scaled = rows(ordinary / 'receipts.jsonl'), rows(scale / 'receipts.jsonl')
        self.runner.validate_receipts(self.reference, normal, tree=self.tree)
        self.scale['validate_scaled'](scaled, self.manifest, tree=self.tree, identity=self.identity)
        need(len(normal) == 111 and len(scaled) == 74 and all(not v['failure'] for v in normal + scaled), 'incomplete-capture')
        a = self.matching.build_report(self.reference, normal)
        b = self.scale['summarize_scale'](self.reference, scaled)
        need(canon(a) == canon(read(ordinary / 'analysis.json')), 'ordinary-recomputed-analysis-mismatch')
        need(canon(b) == canon(read(scale / 'analysis.json')), 'scale-recomputed-analysis-mismatch')
        return a, b, normal, scaled

    def independent_source_recount(self, normal, analysis):
        # Independent breadth-first augmenting paths; no original assignment
        # function. Public source inventory alone supplies explicit coordinates;
        # never infer attribution from anonymous ordinary/scale project output.
        policy = self.matching.load_crosswalk()['sourceInventory']
        opv, famv = set(policy['operations']), set(policy['families'])
        op_alias, fam_alias = policy['operationAliases'], policy['familyAliases']
        known_op = {op_alias.get(x, x) for x in opv}
        known_fam = {fam_alias.get(x, x) for x in famv}
        outputs = []
        for mode in ('isolated', 'project'):
            records = [r for r in normal if r['command'] == 'source-inventory' and r['mode'] == mode]
            file = idx([f for r in records for f in r['files']], 'fileId')
            need(set(file) == set(self.files), 'independent-file-population')
            pred = defaultdict(list)
            for fid, f in file.items():
                if f['status'] not in ('complete', 'partial'):
                    continue
                for n in f['predictions']:
                    op = op_alias.get(n['operation'], n['operation']) if n['operation'] in opv else None
                    fam = fam_alias.get(n['family'], n['family']) if n['family'] in famv else None
                    if op == 'comparison' and fam == 'constant-time-compare':
                        op = 'constant-time-compare'
                    if op is None or fam in (None, 'unknown', 'unavailable', 'not-applicable', 'ambiguous', 'dynamic') or n['evidenceTier'] != 'source-only' or n['origin'] not in ('call', 'configuration'):
                        continue
                    pred[fid].append((fid + ':' + n['id'], (n['start'], n['end']), (n['anchorStart'], n['anchorEnd']), op, fam))
            graph, states = {}, {}
            for lid, label in self.eligible.items():
                if label['operation'] not in known_op or label['family'] not in known_fam:
                    states[lid] = 'incomparable'; continue
                f = file[label['file']]
                if f['status'] not in ('complete', 'partial') or f['parserStatus'] in ('unsupported', 'unavailable', 'rejected', 'parser-failed', 'worker-failed'):
                    states[lid] = 'unavailable'; continue
                states[lid] = 'unmatched'
                graph[lid] = {p[0] for p in pred[label['file']] if (label['start'],label['end']) == p[1] or (label['anchorStart'],label['anchorEnd']) == p[2] if (label['operation'],label['family']) == p[3:]}
            owner, assignment = {}, {}
            for start in sorted(graph, reverse=True):
                queue, visited, previous, found = deque([start]), {start}, {}, None
                while queue and found is None:
                    l = queue.popleft()
                    for q in sorted(graph[l], reverse=True):
                        if q in previous:
                            continue
                        previous[q] = l
                        if q not in owner:
                            found = q; break
                        nxt = owner[q]
                        if nxt not in visited:
                            visited.add(nxt); queue.append(nxt)
                if found is None:
                    continue
                q = found
                while q is not None:
                    l = previous[q]
                    old = assignment.get(l)
                    assignment[l] = q; owner[q] = l; q = old
            for l in assignment:
                states[l] = 'exact'
            expected = idx(next(v for v in analysis['runs'] if v['command'] == 'source-inventory' and v['mode'] == mode)['sites'])
            need(states.keys() == expected.keys() and Counter(states.values()) == Counter(v['state'] for v in expected.values()), 'independent-source-cardinality-disagreement')
            differing = [self.site_id[l] for l, state in states.items() if expected[l]['state'] != state]
            outputs.append({'kind': 'independent-command-recount', 'tree': self.tree, 'mode': mode,
                            'counts': dict(Counter(states.values())), 'siteStateDisagreements': len(differing),
                            'opaqueDisagreements': sorted(differing), 'method': 'independent BFS exact operation/family and span-or-anchor; does not score provider/tier equivalence'})
        return outputs

    def command_waterfall(self, data, lane):
        out, metrics = [], []
        for run in data['runs']:
            files, pred = idx(run['files']), idx(run['predictions'])
            need(set(idx(run['sites'])) == set(self.eligible), 'lane-label-population-shift')
            groups = defaultdict(Counter)
            for s in run['sites']:
                f = files[s['file']]
                near = [pred[x['prediction']] for x in s['related']]
                usable = [x for x in near if x['usable']]
                first = 'matched-exact-operation-family' if s['state'] == 'exact' else s['reason']
                if s['state'] == 'unavailable' and (f['seenBytes'] is None and f['status'] == 'unavailable'):
                    first = 'attribution-unavailable' if 'source-attribution-withheld' in f['reasons'] else 'analysis-unavailable'
                if s['state'] == 'exact':
                    x = pred[s['prediction']]
                    if x['provider'] != s['provider']:
                        first = 'provider-identity-differs'
                    elif x['evidenceTier'] != s['referenceTier']:
                        first = 'evidence-tier-differs'
                o = {'kind': 'command-waterfall', 'tree': self.tree, 'lane': lane, 'command': run['command'], 'mode': run['mode'],
                     'case': self.site_id[s['id']], 'language': f['language'], 'split': f['split'],
                     'admittedForStaging': True, 'sourceBytesObserved': f['seenBytes'] is not None and f['seenBytes'] > 0, 'semanticAvailable': f['semanticAvailable'],
                     'representable': s['representable'], 'evaluated': s['evaluated'], 'nativeGeometryRows': len(near),
                     'usableGeometryRows': len(usable), 'providerAgreementAtUsableGeometry': any(x['provider'] == s['provider'] for x in usable),
                     'tierAgreementAtUsableGeometry': any(x['evidenceTier'] == s['referenceTier'] for x in usable),
                     'state': s['state'], 'firstLimitingLayer': first}
                out.append(o)
                for dim, name in [('overall', 'all'), ('language', f['language']), ('split', f['split'])]:
                    g = groups[(dim, name)];g['eligible'] += 1;g['evaluated'] += int(s['evaluated']);g[s['state']] += 1
                    g['first:' + first] += 1
            by = defaultdict(Counter)
            for p in pred.values():
                f = files[p['file']]
                by[f['language']][p['state']] += 1
            metrics.append({'kind': 'command-lane-summary', 'tree': self.tree, 'lane': lane, 'command': run['command'],
                            'mode': run['mode'], 'population': [{'dimension': k[0], 'group': k[1], 'counts': dict(v)} for k, v in sorted(groups.items())],
                            'predictionStates': {k: dict(v) for k, v in sorted(by.items())},
                            'unattributedPredictions': run['nativeScope']['unattributedPredictions']['total'],
                            'referenceAccuracyOnly': True, 'precision': None})
        return out, metrics

    def strict_waterfall(self, d, phase):
        seal = read(d / 'seal.json')
        need(seal['phase'] == phase, 'v3-phase')
        for name, digest in seal['protected'].items():
            need(sha((self.source / 'scripts' / name).read_bytes()) == digest, 'v3-script-pin')
        for name, digest in seal['outputs'].items():
            need(sha((d / name).read_bytes()) == digest, 'v3-receipt-pin')
        need(seal['manifestSha256'] == sha((self.reference / 'expansion.json').read_bytes()) and
             seal['splitSha256'] == sha((self.reference / 'split.json').read_bytes()), 'v3-reference-pin')
        match = self.score['location_match']; keys = self.score['MATCH_FIELDS']; out, metrics = [], []
        for mode in ('isolated', 'project'):
            native = idx(rows(d / f'raw-{phase}-{mode}.jsonl'), 'file')
            need(set(native) == set(self.files), 'v3-native-file-population')
            for file, facts in native.items():
                need(facts['sha256'] == self.files[file]['sha256'], 'stale-native-file-identity')
                idx(facts['facts'])
            for split in ('repair', 'replication'):
                p = d / f'{phase}-{split}-{mode}.json'; doc = read(p)
                file = idx(doc['files']); expected = {k for k, v in self.files.items() if v['split'] == split}
                need(set(file) == expected and all(file[k]['sha256'] == self.files[k]['sha256'] for k in file), 'v3-score-file-population')
                need(doc['recoveryReceiptSha256'] == sha((d / f'recovery-{phase}-{split}-{mode}.json').read_bytes()), 'projection-receipt-pin')
                labels = [v for v in self.labels.values() if v['file'] in file]
                eligible = {v['id']: v for v in labels if v['inclusion'] == 'eligible'}
                predictions = [dict(v, phase=phase) for v in doc['predictions']]
                pi = idx(predictions)
                base_manifest = [{**f, 'base': f['status'], 'final': f['status']} for f in file.values()]
                score = self.score['score'](base_manifest, labels, predictions, phase, self.reference)
                # Independent recount of strict capacity without invoking scorer matching.
                def capacity(endpoint):
                    start, end = ('start', 'end') if endpoint == 'strict' else ('anchorStart', 'anchorEnd')
                    key = lambda x: (x['file'], x[start], *(x[k] for k in keys))
                    cap = Counter((key(x), x[end]) for x in eligible.values())
                    spans = Counter((key(x), x[end]) for x in predictions if x['inclusion'] == 'eligible' and x[start] is not None and x['locationKind'] != 'point')
                    points = Counter(key(x) for x in predictions if x['inclusion'] == 'eligible' and x[start] is not None and x['locationKind'] == 'point')
                    matched = cap & spans
                    remaining = Counter()
                    for (k, _), n in (cap - matched).items():
                        remaining[k] += n
                    return sum(matched.values()) + sum((remaining & points).values())
                for endpoint in ('strict', 'canonical'):
                    need(capacity(endpoint) == score[endpoint]['tp'], 'independent-capacity-disagreement')
                native_link = defaultdict(set)
                for q in predictions:
                    pid = q.get('productId')
                    if pid:
                        n = idx(native[q['file']]['facts'])[pid]
                        need(all(q[k] == n[k] for k in ('start', 'end', 'anchorStart', 'anchorEnd', 'evidenceTier')), 'native-projection-geometry-tier-drift')
                        native_link[q['file']].add(pid)
                for s in doc['suppressed']:
                    n = idx(native[s['file']]['facts'])[s['id']]
                    need(pi[s['duplicateOf']]['evidenceTier'] == 'bound-static' and n['id'] not in native_link[s['file']], 'invalid-companion-suppression')
                    native_link[s['file']].add(n['id'])
                for k in file:
                    need(native_link[k] == set(idx(native[k]['facts'])), 'native-fact-transport-drift')
                pairs = {r['label']: r['prediction'] for r in score['rows']['strict'] if r['label']}
                canonical = {r['label']: r['prediction'] for r in score['rows']['canonical'] if r['label']}
                groups = defaultdict(Counter)
                for lid, label in eligible.items():
                    f = file[label['file']]; nf = native[label['file']]
                    exact_native = [n for n in nf['facts'] if (n['start'], n['end']) == (label['start'], label['end'])]
                    anchor_native = [n for n in nf['facts'] if (n['anchorStart'], n['anchorEnd']) == (label['anchorStart'], label['anchorEnd'])]
                    strict_preds = [q for q in predictions if q['file'] == label['file'] and match(label, q, 'strict') and q['inclusion'] == 'eligible']
                    anchor_preds = [q for q in predictions if q['file'] == label['file'] and match(label, q, 'canonical') and q['inclusion'] == 'eligible']
                    stages = None
                    if pairs[lid]:
                        stages = 'strict-matched'
                    elif f['status'] not in ('parsed', 'partial') or not f['parserParsed']:
                        stages = 'parser-unavailable'
                    elif not strict_preds:
                        stages = ('span-convention' if anchor_preds else 'native-projection-suppression' if exact_native else 'no-exact-native-emission')
                    elif any(all(q[k] == label[k] for k in keys) for q in strict_preds):
                        stages = 'one-to-one-capacity'
                    elif not any(q['operation'] == label['operation'] for q in strict_preds):
                        stages = 'operation-disagreement'
                    elif not any(q['operation'] == label['operation'] and q['family'] == label['family'] for q in strict_preds):
                        stages = 'family-disagreement'
                    elif not any(all(q[k] == label[k] for k in ('operation', 'family', 'provider')) for q in strict_preds):
                        stages = 'provider-disagreement'
                    else:
                        stages = 'evidence-tier-disagreement'
                    out.append({'kind': 'strict-waterfall', 'tree': self.tree, 'mode': mode, 'split': split,
                                'case': self.site_id[lid], 'language': f['language'], 'admittedForStaging': True,
                                'parserParsed': f['parserParsed'], 'nativeStatus': nf['status'],
                                'exactNativeRows': len(exact_native), 'anchorNativeRows': len(anchor_native),
                                'eligibleExactGeometryPredictions': len(strict_preds), 'eligibleAnchorPredictions': len(anchor_preds),
                                'strictMatch': bool(pairs[lid]), 'canonicalMatch': bool(canonical[lid]),
                                'nativeExactMatch': any(all(n[k] == label[k] for k in keys) for n in exact_native),
                                'firstLimitingLayer': stages})
                    for group in ('all', f['language']):
                        c = groups[group];c['eligible'] += 1;c['strictMatched'] += int(bool(pairs[lid]));c['canonicalMatched'] += int(bool(canonical[lid]));c[stages] += 1
                per_lang = {lang: {'matched': vals['tp'], 'nominalUnmatchedPredictions': vals['fp'], 'missedReferences': vals['fn']}
                            for lang, vals in score['slices']['language'].items()}
                recommendations = {}
                populations = {}
                for lang in per_lang:
                    ids = {k for k, v in file.items() if v['language'] == lang}
                    lp = {v['id']: v for v in labels if v['file'] in ids}
                    pp = {v['id']: v for v in predictions if v['file'] in ids}
                    recommendations[lang] = self.score['recommendations']([v for v in score['rows']['semanticLocation'] if v['file'] in ids], lp, pp)
                    populations[lang] = {'labels': dict(Counter(v['inclusion'] for v in lp.values())),
                                         'predictions': dict(Counter(v['inclusion'] for v in pp.values()))}
                metrics.append({'kind': 'v3-strict-summary', 'tree': self.tree, 'mode': mode, 'split': split,
                                'groups': {k: dict(v) for k, v in sorted(groups.items())}, 'strict': per_lang,
                                'overall': {'matched': score['strict']['tp'], 'nominalUnmatchedPredictions': score['strict']['fp'], 'missedReferences': score['strict']['fn']},
                                'canonicalMatched': score['canonical']['tp'], 'precision': None,
                                'labelAndPredictionInclusionByLanguage': populations, 'fixedScorerRecommendationDiagnostic': score['recommendations'],
                                'fixedScorerRecommendationDiagnosticByLanguage': recommendations,
                                'independentCapacityRecount': True, 'nativeProjectionFactConservation': True,
                                'falseRecommendations': 'not independently adjudicated in partial reference'})
        need(len(out) == 630, 'strict-waterfall-cardinality')
        return out, metrics

    def ceiling(self):
        profile = Counter()
        for x in self.eligible.values():
            f = self.files[x['file']]
            if f['language'] != 'javascript':
                continue
            if x['operation'] == 'configuration':
                cls = 'configuration-not-public-operation'
            elif x['provider'] == 'node:internalBinding/crypto':
                cls = 'privileged-binding-outside-proof'
            elif x['provider'].startswith('node:internal/'):
                cls = 'private-caller-or-module-identity-unproven'
            elif x['provider'] == 'jose':
                cls = 'local-relative-callee-package-identity-unproven'
            else:
                cls = 'public-lexical-operation-hypothetical-ceiling'
            profile[(f['split'], cls)] += 1
        need(sum(profile.values()) == 123, 'js-ceiling-population')
        return {'kind': 'lexical-evidence-ceiling', 'tree': self.tree, 'counts': [{'split': split, 'class': cls, 'count': n} for (split, cls), n in sorted(profile.items())],
                'typescriptEligible': 0, 'replicationOperationEligible': 0, 'publicLexicalOperationUpperBound': 4,
                'publicLexicalProjectUpperBound': 1, 'minimumTarget': 5, 'targetProjects': 2,
                'limitation': 'Upper bound before frozen operation and family vocabulary / source-only-to-bound-static restriction. No private runtime authority, caller reassignment, declaration execution, or scorer edits.'}

    def audit(self, ordinary, scale, v3, phase, out):
        a, b, normal, scaled = self.validate_command_lanes(ordinary, scale)
        independent = self.independent_source_recount(normal, a)
        wa, ma = self.command_waterfall(a, 'ordinary'); wb, mb = self.command_waterfall(b, 'scale')
        wv, mv = self.strict_waterfall(v3, phase)
        need(len(wa + wb) == 3150, 'lane-waterfall-cardinality')
        summary = {'kind': 'capture-summary', 'tree': self.tree, 'runtime': self.identity,
                   'ordinaryInvocations': len(normal), 'scaleInvocations': len(scaled),
                   'ordinaryExits': dict(Counter(str(x['exit']) for x in normal)), 'scaleExits': dict(Counter(str(x['exit']) for x in scaled)),
                   'validatedProjection': True, 'strictRows': len(wv), 'commandRows': len(wa + wb), 'precision': None}
        need(self.tree == self.digest(), 'scanner-tree-mutated')
        write_rows(self.external(out), [summary, self.ceiling(), *independent, *ma, *mb, *mv, *wa, *wb, *wv])
        print(json.dumps(summary, sort_keys=True), flush=True)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source', type=Path, required=True)
    p.add_argument('--reference', type=Path, required=True)
    p.add_argument('--outer', type=Path, required=True)
    p.add_argument('--phase', choices=('base', 'final'), required=True)
    p.add_argument('--capture', type=Path)
    p.add_argument('--ordinary', type=Path)
    p.add_argument('--scale', type=Path)
    p.add_argument('--v3', type=Path)
    p.add_argument('--audit', type=Path, required=True)
    p.add_argument('--workers', type=int, choices=(1, 2), default=1)
    args = p.parse_args()
    replay = Replay(args.source, args.reference, args.outer)
    if args.capture:
        need(not any((args.ordinary, args.scale, args.v3)), 'mutually-exclusive-capture-mode')
        replay.capture(args.capture, args.phase, args.workers)
        args.ordinary, args.scale, args.v3 = (args.capture / k for k in ('ordinary', 'scale', 'v3'))
    need(all((args.ordinary, args.scale, args.v3)), 'existing-capture-folders-required')
    replay.audit(args.ordinary, args.scale, args.v3, args.phase, args.audit)


if __name__ == '__main__':
    main()
