#!/usr/bin/env python3
"""Search recovered native code by name/address, or print one addressed function."""
import argparse
import re
import sqlite3
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('query')
    parser.add_argument('--binary', choices=['Arc', 'ArcCore'])
    parser.add_argument('--limit', type=int, default=20)
    parser.add_argument('--show', action='store_true', help='Print best available pseudocode for an exact hexadecimal address')
    args = parser.parse_args()
    db = sqlite3.connect(f'file:{ROOT}/recovered/recovery-catalog.sqlite?mode=ro', uri=True)
    db.row_factory = sqlite3.Row
    # Short unslid ArcCore addresses require an explicit prefix; bare short
    # words such as 'dead' must remain searchable names.
    address = int(args.query, 16) if re.fullmatch(r'(?:0[xX][a-fA-F0-9]{1,16}|[a-fA-F0-9]{6,16})', args.query) else None
    if args.show and address is None:
        parser.error('--show requires an exact hexadecimal address')
    where, params = ('f.address=?', [address]) if address is not None else (
        '(f.name LIKE ? OR EXISTS(SELECT 1 FROM labels l WHERE l.binary=f.binary AND l.address=f.address AND l.label LIKE ?))',
        [f'%{args.query}%', f'%{args.query}%'])
    if args.binary:
        where += ' AND f.binary=?'
        params.append(args.binary)
    records = list(db.execute('SELECT f.* FROM functions f WHERE ' + where + ' ORDER BY f.binary,f.address LIMIT ?', params + [args.limit]))
    if not records:
        raise SystemExit('No matches in recovery catalogue.')
    for f in records:
        key = (f['binary'], f['address'])
        labels = [r[0] for r in db.execute('SELECT label FROM labels WHERE binary=? AND address=? ORDER BY kind,label LIMIT 8', key)]
        code = db.execute('SELECT * FROM outputs WHERE binary=? AND address=? AND status="ok" ORDER BY priority DESC LIMIT 1', key).fetchone()
        print(f"/* {f['binary']} 0x{f['address']:x}: {f['name']} */")
        for label in labels:
            print(f'/* {label} */')
        if code:
            path = (ROOT / code['path']).resolve()
            if not path.is_relative_to(ROOT / 'recovered') or not path.is_file():
                raise SystemExit('Catalogue code path is missing or outside recovered artifacts.')
            print(f"/* {path}:{code['line']} */")
            if args.show:
                with path.open('rb') as stream:
                    stream.seek(code['byte_start'])
                    print(stream.read(code['byte_length']).decode('utf-8'))
        else:
            print('/* Metadata available; no successful pseudocode export yet. */')


if __name__ == '__main__':
    main()
