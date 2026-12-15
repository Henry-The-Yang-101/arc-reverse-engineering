#!/usr/bin/env python3
"""Resolve compiled WebUI resource path/ID table entries to PAK payloads."""
import json,re,shutil,struct,sys
from pathlib import Path
from extract import MachO,ROOT,OUT,save
m=MachO(ROOT/'working/ArcCore.arm64')
index=json.loads((OUT/'pak/index.json').read_text())
resources={r['id']:r for r in index if r['pack'].endswith('/resources.pak')}
strings={int(addr,16):s for section,addr,s in m.strings() if re.fullmatch(r'[\w./@+%-]+\.(?:js|css|html|png|svg|json|wasm|woff2?|ttf|gif|jpg|webp)',s)}
rows=[];dest=OUT/'webui';dest.mkdir(exist_ok=True)
for section in m.sections:
 if section['segment'] not in ['__DATA_CONST','__DATA']:continue
 start=section['offset'];end=min(start+section['size'],len(m.d))
 for o in range(start,end-15,8):
  raw,rid=struct.unpack_from('<QI',m.d,o)
  if raw>>63:continue
  target=raw&0xfffffffff
  if target not in strings or rid not in resources:continue
  name=strings[target];r=resources[rid]
  # Absolute or parent paths are never used as output paths.
  rel=Path(name)
  if rel.is_absolute() or '..' in rel.parts:continue
  data=(ROOT/r['file']).read_bytes();to=dest/rel;to.parent.mkdir(parents=True,exist_ok=True)
  if to.exists() and to.read_bytes()!=data:
   # Some unrelated WebUI hosts use the same path (e.g. strings.js).
   to=dest/'collisions'/str(rid)/rel;to.parent.mkdir(parents=True,exist_ok=True)
  to.write_bytes(data)
  rows.append(dict(path=name,id=rid,table_address=f"{section['address']+o-start:x}",string_address=f'{target:x}',file=str(to.relative_to(ROOT)),bytes=len(data)))
save(dest/'resource-map.json',rows)
print('Recovered',len(rows),'native path/id mappings;',sum(r['path'].startswith('assets/') for r in rows),'assets')
