"""Compare installed Phase 8 and Phase 9 CLIs on inert fixtures, using trusted scanner copies only."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import statistics
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
kit = runpy.run_path(str(ROOT / 'scripts/test-phase5-scale-performance.py'))
fixtures = runpy.run_path(str(ROOT / 'scripts/test-phase9-performance.py'))


def trial(root, fixture, scratch, expected, refusal):
    args = [kit['NODE'], '--import', 'tsx', 'scripts/cli.ts', str(fixture),
            '--format', 'json', '--scale-project', '--scale-summary', '--python-syntax', sys.executable]
    raw, metrics = kit['execute'](args, root, kit['environment'](root, scratch), 120)
    if refusal:
        if (metrics['exit'] != 2 or metrics['stop'] or not raw or not raw['incomplete']
                or raw['totals']['graphAnalyzed'] or raw['totals']['graphPartial'] != expected
                or raw['totals']['parsed'] != expected):
            raise RuntimeError('expected explicit deep graph refusal')
    elif metrics['exit'] or metrics['stop'] or not raw or raw['incomplete']:
        raise RuntimeError((root.name, metrics['exit'], metrics['stop'], raw and raw['totals']))
    if (not refusal and raw['totals']['graphAnalyzed'] != expected) or not metrics['peakSampledObservableRssKiB']:
        raise RuntimeError('missing graph or memory evidence')
    normalized, _ = kit['normalize'](raw, 'aggregate')
    return (hashlib.sha256(kit['canonical'](normalized)).hexdigest(),
            metrics['elapsedSeconds'], metrics['peakSampledObservableRssKiB'])


def measure(label, roots, repeats):
    files = fixtures['fixture'](label)
    refusal = label in ('deep-graph', 'deep-refusal')  # Both chains exceed the 16-level traversal bound
    pairs = []
    with tempfile.TemporaryDirectory() as tmp:
        scratch = Path(tmp)
        project = scratch / 'inert'
        project.mkdir()
        digest = fixtures['m'].stage(project, files)
        for i in range(-1, repeats):
            pair = [None, None]
            for side in ((1, 0) if i % 2 else (0, 1)):
                pair[side] = trial(roots[side], project, scratch, len(files), refusal)
                if fixtures['m'].fixture_check(project, files) != digest:
                    raise RuntimeError('fixture changed')
            if i >= 0:
                pairs.append(pair)
    if len({row[0] for pair in pairs for row in pair}) != 1:
        raise RuntimeError('unequal repeated aggregate output')
    def median(side, field):
        return statistics.median(pair[side][field] for pair in pairs)
    seconds = [median(i, 1) for i in range(2)]
    rss = [median(i, 2) for i in range(2)]
    print(json.dumps(dict(workload=label, expectedRefusal=refusal, files=len(files), inputDigest=digest, pairs=pairs,
                          medianSeconds=seconds, medianSampledKiB=rss)), flush=True)
    return seconds[1] > 1.1 * seconds[0] or rss[1] > 1.1 * rss[0]


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--baseline', type=Path, required=True)
    p.add_argument('--label', choices=fixtures['LABELS'], action='append')
    a = p.parse_args()
    base = a.baseline.resolve(strict=True)
    if base == ROOT:
        p.error('use distinct trusted scanner roots')
    for package in ('typescript', 'tsx', 'ajv'):
        versions = [json.loads((r/'node_modules'/package/'package.json').read_bytes())['version']
                    for r in (base, ROOT)]
        if len(set(versions)) != 1:
            raise RuntimeError('runtime versions differ')
    failed = False
    for label in a.label or fixtures['LABELS']:
        if measure(label, [base, ROOT], 5):
            failed |= measure(label, [base, ROOT], 7)
    return int(failed)


if __name__ == '__main__':
    sys.exit(main())
