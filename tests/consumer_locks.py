"""Check managed app locks and tracked literal Mesh imports against this checkout.

Run from Mesh with python3 tests/consumer_locks.py /path/to/apps/*/ziran.lock
"""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess


ROOT = Path(__file__).resolve().parents[1]
REMOVAL = '59e3e26fc07460777aecec551e0a8c16a510ec53'
REMOVED = {'backup', 'backup-operation', 'backup-online', 'entity', 'passphrase', 'record', 'seed'}
ENTRY = re.compile(r'''["']ziran/mesh/([^"'\s]+)["']''')


def check(path, current):
    data = path.read_bytes()
    if b'"ziran/mesh"' not in data:
        return False
    lock = json.loads(data)
    package = lock.get('packages', {}).get('ziran/mesh')
    pin = lock.get('dependencies', {}).get('ziran/mesh')
    if not package or pin != package['commit'] or not re.fullmatch('[0-9a-f]{40}', pin):
        raise ValueError(f'{path}: inconsistent Mesh pin')
    subprocess.run(['git', 'merge-base', '--is-ancestor', REMOVAL, pin], cwd=ROOT, check=True)
    manifest = subprocess.check_output(['git', 'show', f'{pin}:zx-package.json'], cwd=ROOT)
    if hashlib.sha256(manifest).hexdigest() != package['manifest_sha256']:
        raise ValueError(f'{path}: Mesh manifest digest differs from {pin}')
    entries = package['entries']
    sources = {name: entry['source'] for name, entry in json.loads(manifest)['entries'].items()}
    locked = {name: entry['source'] for name, entry in entries.items()}
    if locked != sources or REMOVED.intersection(entries):
        raise ValueError(f'{path}: unexpected Mesh entries')
    files = subprocess.check_output(
        ['git', 'ls-files', '-z', '--', '*.ts', '*.tsx', '*.js', '*.jsx', '*.mjs', '*.lua', '*.py', '*.java', '*.c'],
        cwd=path.parent,
    )
    used = set()
    for name in files.decode().split('\0'):
        if name:
            used.update(ENTRY.findall((path.parent / name).read_text()))
    missing = used - (current & entries.keys())
    if missing:
        raise ValueError(f'{path}: unavailable Mesh entries {sorted(missing)}')
    print(path.parent.name, pin[:7], len(used), 'referenced entries')
    return True


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('locks', type=Path, nargs='+')
    current = set(json.loads((ROOT / 'zx-package.json').read_bytes())['entries'])
    if current & REMOVED:
        raise ValueError('Removed Mesh entries reappeared')
    count = sum(check(path, current) for path in parser.parse_args().locks)
    if not count:
        parser.error('no Mesh consumers found')
    print(count, 'Mesh locks checked')
