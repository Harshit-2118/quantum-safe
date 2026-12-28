"""Measure cold scanner-owned worker processes. Never compile target source."""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import runpy
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
suite = runpy.run_path(str(ROOT / 'scripts/test-phase5-scale-performance.py'))


def windows_peak(child):
    class Memory(ctypes.Structure):
        _fields_ = [('size', ctypes.c_uint32), ('faults', ctypes.c_uint32),
                    ('peak', ctypes.c_size_t), ('others', ctypes.c_size_t * 7)]
    stats = Memory()
    stats.size = ctypes.sizeof(stats)
    if not ctypes.windll.psapi.GetProcessMemoryInfo(
            ctypes.c_void_p(int(child._handle)), ctypes.byref(stats), stats.size):
        raise ctypes.WinError()
    return stats.peak // 1024


def worker(root, directory, original=False):
    boot = suite['BOOT'] if original else suite['worker_boot'](root)
    program = (root / 'src/lib/python-flow.py').read_text(encoding='utf8')
    program += '\nimport json,sys\nprint(json.dumps(ProjectFlow(json.load(sys.stdin)).analyze()))'
    data = suite['canonical']({'program': program, 'request': suite['REQUEST']})
    start = time.monotonic()
    with subprocess.Popen([sys.executable, '-I', '-S', '-c', boot], cwd=directory,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as p:
        try:
            out, err = p.communicate(data, timeout=15)
        except subprocess.TimeoutExpired:
            p.kill()
            p.communicate()
            raise
        if p.returncode or err:
            raise RuntimeError('worker failed')
        elapsed = round(1000 * (time.monotonic() - start), 3)
        peak = windows_peak(p) if os.name == 'nt' else None
    result = json.loads(out)
    if result['modules'] != 1 or not result['calls'] or result['limitReached']:
        raise ValueError('missing semantic witness')
    return dict(milliseconds=elapsed, peakKiB=peak, result=hashlib.sha256(out).hexdigest())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--baseline', required=True, type=Path)
    args = parser.parse_args()
    base = args.baseline.resolve(strict=True)
    if base == ROOT:
        parser.error('separate baseline required')
    if os.name != 'nt':
        parser.error('Windows peak working set only. Use the wait4 scale suite on Linux.')
    rows = []
    with tempfile.TemporaryDirectory() as directory:
        for pair in range(-1, 10):
            lanes = [('baseline', base, False), ('single-compile', ROOT, True), ('candidate', ROOT, False)]
            for name, root, original in lanes[::(-1 if pair % 2 else 1)]:
                row = worker(root, directory, original)
                if pair >= 0:
                    rows.append(dict(pair=pair, lane=name, **row))
    if len({r['result'] for r in rows}) != 1 or min(r['peakKiB'] for r in rows) <= 0:
        raise ValueError('unequal outputs or unavailable measurement')
    medians = {k: statistics.median(r['peakKiB'] for r in rows if r['lane'] == k)
               for k in ('baseline', 'single-compile', 'candidate')}
    print(json.dumps(dict(python=sys.version.split()[0], medianPeakKiB=medians, rows=rows)))
    return int(medians['candidate'] > medians['baseline'] * 1.10)


if __name__ == '__main__':
    sys.exit(main())
