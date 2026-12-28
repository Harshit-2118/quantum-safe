"""Linux control for Phase 5 compiler memory. Measures fresh worker processes only."""
import json
import runpy
import statistics
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
suite = runpy.run_path(str(ROOT / 'scripts/test-phase5-scale-performance.py'))


def measure(root, boot, scratch):
    program = (root / 'src/lib/python-flow.py').read_text(encoding='utf8')
    program += '\nimport json,sys\nprint(json.dumps(ProjectFlow(json.load(sys.stdin)).analyze()))'
    payload = suite['canonical']({'program': program, 'request': suite['REQUEST']})
    result, metrics = suite['execute'](
        [sys.executable, '-I', '-B', '-S', '-c', boot], scratch,
        {'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8'}, 15, stdin=payload)
    peak = metrics['kernelWait4MaxRssKiB']
    if (metrics['exit'] != 0 or metrics['stop'] or metrics['stderrBytes']
            or not peak or peak <= 0 or not result or result['modules'] != 1
            or not result['calls'] or result['limitReached']):
        raise RuntimeError(metrics)
    return peak, metrics['stdoutSha256']


def main(base):
    if sys.platform != 'linux' or base == ROOT:
        raise SystemExit('Linux and a separate pre-refactor tree required')
    old, new = (suite['worker_boot'](root) for root in (base, ROOT))
    if old != suite['BOOT'] or new != suite['SPLIT_BOOT']:
        raise ValueError('unexpected baseline or candidate launcher')
    lanes = [(base, old), (ROOT, old), (ROOT, new)]
    samples = {k: [] for k in ('baseline', 'single', 'split')}
    hashes = set()
    with tempfile.TemporaryDirectory() as scratch:
        for i in range(-1, 12):
            order = list(zip(samples, lanes))
            order = order[i % 3:] + order[:i % 3]
            for name, (root, boot) in order:
                peak, digest = measure(root, boot, scratch)
                hashes.add(digest)
                if i >= 0:
                    samples[name].append(peak)
    if len(hashes) != 1:
        raise ValueError('worker output mismatch')
    medians = {k: statistics.median(v) for k, v in samples.items()}
    print(json.dumps(dict(python=sys.version.split()[0], medianKiB=medians,
                          samplesKiB=samples, output=hashes.pop())))
    return int(medians['split'] > 1.10 * medians['baseline']
               or medians['split'] >= medians['single'])


if __name__ == '__main__':
    sys.exit(main(Path(sys.argv[1]).resolve(strict=True)))
