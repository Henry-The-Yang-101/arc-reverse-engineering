#!/usr/bin/env python3
"""Create a fresh full bundle copy for future patching; never launch or sign it."""
import subprocess
from snapshot import ROOT,DEST,manifest
out=ROOT/'working/Arc Lab.app'
if out.exists() or out.is_symlink():raise SystemExit('Refusing to overwrite existing lab copy')
subprocess.run(['/usr/bin/ditto',str(DEST),str(out)],check=True,timeout=180)
assert manifest(out)==manifest(DEST),'Copy verification failed'
print(out)
print('Byte-identical copy. Bundle identity/profile paths remain original; this is not a launch-isolation setup.')
