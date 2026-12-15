#!/usr/bin/env python3
import hashlib,json,subprocess,zipfile
from pathlib import Path
root=Path(__file__).resolve().parents[1]
a=json.loads((root/'evidence/ghidra-release.json').read_text())['assets'][0]
p=root/'tools'/a['name']
subprocess.run(['curl','--fail','--location','--retry','2','--connect-timeout','20','--max-time','600','--output',str(p),a['browser_download_url']],check=True,timeout=630)
h=hashlib.file_digest(p.open('rb'),'sha256').hexdigest()
if 'sha256:'+h!=a['digest']: raise SystemExit('SHA256 mismatch')
with zipfile.ZipFile(p) as z: z.extractall(root/'tools')
(root/'evidence/ghidra-install.json').write_text(json.dumps({'url':a['browser_download_url'],'sha256':h,'verified':True},indent=2))
print('Verified and extracted',p.name)
