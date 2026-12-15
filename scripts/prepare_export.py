#!/usr/bin/env python3
"""Write a new skip-address list from successful finalized exports only."""
import argparse
from pathlib import Path
from catalog import ROOT, discover_passes, rows

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--binary', choices=['Arc', 'ArcCore'], required=True)
parser.add_argument('--output', type=Path, required=True)
parser.add_argument('--include-failures', action='store_true', help='Skip all previous attempts; retry failures separately')
args = parser.parse_args()
target = args.output.resolve()
if not target.is_relative_to(ROOT / 'evidence'):
    parser.error('Output must be a new file under evidence/')
addresses = set()
for item in discover_passes():
    if item['binary'] != args.binary:
        continue
    for row in rows(item['index']):
        if row['status'] == 'ok' or args.include_failures:
            addresses.add(int(row['address'], 16))
with target.open('x') as stream:
    stream.writelines(f'{address:x}\n' for address in sorted(addresses))
print(f'{args.binary}: {len(addresses)} {"attempted" if args.include_failures else "successful"} addresses excluded; {target}')
