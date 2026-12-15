#!/usr/bin/env python3
"""Retire the superseded catalogue only after checking all original data rows."""
import argparse
import hashlib
import json
from pathlib import Path
import sqlite3

ROOT = Path(__file__).resolve().parents[1] / 'checkpoints'


def verified_db(number):
    base = ROOT / f'checkpoint-{number}'
    manifest = json.loads((base / 'manifest.json').read_bytes())
    path = base / 'recovery-catalog.sqlite'
    if not manifest['complete'] or path.is_symlink() or base.is_symlink():
        raise RuntimeError('Checkpoint incomplete or redirected')
    with path.open('rb') as source:
        if hashlib.file_digest(source, 'sha256').hexdigest() != manifest['frozen_catalogue_sha256']:
            raise RuntimeError(f'Catalogue changed in {base}')
    return path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--apply', action='store_true')
    args = parser.parse_args()
    new = verified_db(4)
    old = ROOT / 'checkpoint-3/recovery-catalog.sqlite'
    if not old.exists():
        print('Already compacted')
        return
    old = verified_db(3)
    db = sqlite3.connect(old.as_uri() + '?mode=ro&immutable=1', uri=True)
    db.execute('ATTACH ? AS latest', (new.as_uri() + '?mode=ro&immutable=1',))
    if db.execute('PRAGMA latest.integrity_check').fetchall() != [('ok',)]:
        raise RuntimeError('Checkpoint 4 failed integrity check')
    for table, in db.execute("SELECT name FROM main.sqlite_master WHERE type='table'"):
        name = '"' + table.replace('"','""') + '"'
        delta = db.execute(f'SELECT * FROM main.{name} EXCEPT SELECT * FROM latest.{name} LIMIT 2').fetchall()
        if delta and not (table == 'catalogue_metadata' and len(delta) == 1 and delta[0][0] == 'summary'):
            raise RuntimeError(f'Unpreserved rows in {table}')
    db.close()
    print(f'All data preserved in checkpoint 4 except old summary. Redundant bytes: {old.stat().st_size}')
    if args.apply:
        (old.parent / 'COMPACTED.md').write_text(
            'The catalogue was retired after SHA-256 checks of both checkpoints, SQLite integrity checking, '
            'and verifying all data rows are present in checkpoint 4. Only the old summary row differs. '
            'See recovered/catalog-summary.json and ../checkpoint-4/recovery-catalog.sqlite. '
            'The original manifest records the historical files before compaction.\n')
        old.unlink()


if __name__ == '__main__':
    main()
