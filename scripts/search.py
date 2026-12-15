#!/usr/bin/env python3
"""Search recovered names, fields, selectors, strings, and symbols. No app access."""
import argparse,sqlite3
from pathlib import Path
p=argparse.ArgumentParser(description=__doc__);p.add_argument('query');p.add_argument('--limit',type=int,default=30);p.add_argument('--binary',choices=['Arc','ArcCore']);args=p.parse_args()
db=Path(__file__).resolve().parents[1]/'recovered/arc-index.sqlite'
c=sqlite3.connect('file:'+str(db)+'?mode=ro',uri=True)
query='select binary,kind,address,text from search where text like ?';params=['%'+args.query+'%']
if args.binary:query+=' and binary=?';params.append(args.binary)
query+=' limit ?';params.append(args.limit)
for binary,kind,address,text in c.execute(query,params):print(f'{binary} {kind} 0x{address} {text[:1000]}')
