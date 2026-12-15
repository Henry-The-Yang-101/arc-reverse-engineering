#!/usr/bin/env python3
"""Compare the installed app and snapshot against the original recorded hashes."""
import json
from snapshot import ROOT,SOURCE,DEST,manifest
before=json.loads((ROOT/'evidence/source-before.json').read_text())
now=manifest(SOURCE);snapshot=manifest(DEST)
result={'source_path':str(SOURCE),'original_entries':len(before),'original_unchanged':now==before,'snapshot_unchanged':snapshot==before,'source_differences':[k for k in sorted(set(before)|set(now)) if before.get(k)!=now.get(k)]}
(ROOT/'evidence/final-integrity.json').write_text(json.dumps(result,indent=2));print(json.dumps(result,indent=2))
if not result['original_unchanged'] or not result['snapshot_unchanged']:raise SystemExit(1)
