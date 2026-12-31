"""Check the published Phase 12 package without executing anything inside it."""
import argparse
import csv
import hashlib
import io
import json
from pathlib import Path
import zipfile
from collections import Counter

ROOT = Path(__file__).resolve().parent
ARCHIVE = 'QuantumSafe-Phase12-RealCompletion-XXL.zip'
PIN = 'e5a1b5a4682e48aad4b169fef5de1e195947c535be4535001cf7357430303fa4'
PARENT = 'bf796645db5f9ec6bf03d2b48fbbf3118e7210ba'


def require(condition, message):
    if not condition:
        raise SystemExit('STOP: ' + message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def verify(path, dest):
    require(path.stat().st_size == 10649402, 'unexpected archive size')
    data = path.read_bytes()
    require(sha(data) == PIN, 'wrong package or corrupt download')
    with zipfile.ZipFile(io.BytesIO(data)) as kit:
        index = {n: h for h, n in (s.split('  ', 1) for s in kit.read('SHA256SUMS').decode().splitlines())}
        require(sorted(kit.namelist()) == sorted([*index, 'SHA256SUMS']), 'unexpected members')
        for name, digest in index.items():
            require(sha(kit.read(name)) == digest, name)
        base = json.loads(kit.read('base.json'))
        require(base['commit'] == PARENT and len(base['files']) == 1504, 'unexpected parent')
        with zipfile.ZipFile(io.BytesIO(kit.read('source.zip'))) as source:
            require(sorted(source.namelist()) == sorted(base['files']), 'unexpected source members')
            for name, digest in base['files'].items():
                require(sha(source.read(name)) == digest, name)
        commands = json.loads(kit.read('commands.json'))
        queue = list(csv.DictReader(io.StringIO(kit.read('incomplete.csv').decode())))
        require(len(set(x['key'] for x in commands)) == len(commands) == 185, 'command inventory')
        require(Counter(x['exit'] for x in commands) == {0:106, 2:79}, 'exit census')
        require(sorted(x['key'] for x in queue) == sorted(x['key'] for x in commands if x['exit']==2), 'queue drift')
        tasks = json.loads(kit.read('tasks.json'))
        require(len(set(x['id'] for x in tasks)) == len(tasks) == 1659, 'task IDs')
        require(tasks == list(csv.DictReader(io.StringIO(kit.read('tasks.csv').decode()))), 'task drift')
        if dest:
            dest.mkdir(exist_ok=False)
            kit.extractall(dest)
    print('Verified Phase 12: 1504 files, 185 commands, 79 incomplete, 1659 tasks.')
    if dest:
        print('Read START.md in', dest)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--zip', type=Path, default=ROOT / ARCHIVE)
    parser.add_argument('--extract', type=Path, help='new directory outside the repository')
    args = parser.parse_args()
    verify(args.zip, args.extract)
