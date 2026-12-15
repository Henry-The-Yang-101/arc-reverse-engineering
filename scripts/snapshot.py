#!/usr/bin/env python3
"""Read the installed bundle, make a separate snapshot, verify every file."""
import hashlib,json,os,subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
SOURCE=Path('/Applications/Arc.app')
DEST=ROOT/'snapshots/Arc.app'
def manifest(root):
 out={}
 for p in sorted(root.rglob('*')):
  rel=str(p.relative_to(root))
  if p.is_symlink(): out[rel]={'symlink':os.readlink(p)}
  elif p.is_file():
   h=hashlib.sha256()
   with p.open('rb') as f:
    for chunk in iter(lambda:f.read(1024*1024),b''): h.update(chunk)
   out[rel]={'size':p.stat().st_size,'sha256':h.hexdigest()}
 return out
if __name__=='__main__':
 if DEST.exists(): raise SystemExit('Refusing to overwrite existing snapshot')
 before=manifest(SOURCE)
 (ROOT/'evidence/source-before.json').write_text(json.dumps(before,indent=2))
 subprocess.run(['/usr/bin/ditto',str(SOURCE),str(DEST)],check=True,timeout=180)
 copied=manifest(DEST); after=manifest(SOURCE)
 (ROOT/'evidence/snapshot-manifest.json').write_text(json.dumps(copied,indent=2))
 result={'entries':len(before),'source_unchanged_during_copy':before==after,'copy_matches_source':before==copied}
 (ROOT/'evidence/snapshot-verification.json').write_text(json.dumps(result,indent=2))
 print(json.dumps(result,indent=2))
 if not all([before==after,before==copied]): raise SystemExit('Verification failed')
