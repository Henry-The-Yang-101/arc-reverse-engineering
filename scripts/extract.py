#!/usr/bin/env python3
"""Static Mach-O/Swift/Chromium extraction. Reads only workspace copies.
Swift layouts: evidence/swift-Metadata.h and swift-Records.h.
PAK layout: evidence/chromium-data_pack.py (Chromium GRIT).
"""
import collections,csv,gzip,hashlib,json,plistlib,re,shutil,sqlite3,struct,subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'recovered'
def save(path,obj):
 path.parent.mkdir(parents=True,exist_ok=True);path.write_text(json.dumps(obj,indent=2))
def table(path,keys,rows):
 path.parent.mkdir(parents=True,exist_ok=True)
 with path.open('w') as f:
  w=csv.writer(f,delimiter='\t');w.writerow(keys);w.writerows(rows)
class MachO:
 def __init__(self,path):
  self.path=path;self.d=path.read_bytes();self.sections=[];self.segments=[];self.commands=[]
  if self.u32(0)!=0xfeedfacf:raise ValueError('Expected thin 64-bit little-endian Mach-O')
  pos=32
  for _ in range(self.u32(16)):
   cmd,size=struct.unpack_from('<II',self.d,pos);self.commands.append((cmd,pos,size))
   if cmd==0x19:
    name=self.d[pos+8:pos+24].split(b'\0')[0].decode();vm,vs,fo,fs=struct.unpack_from('<QQQQ',self.d,pos+24)
    self.segments.append(dict(name=name,vm=vm,size=vs,offset=fo,filesize=fs))
    for i in range(self.u32(pos+64)):
     s=pos+72+i*80;sn=self.d[s:s+16].split(b'\0')[0].decode();sg=self.d[s+16:s+32].split(b'\0')[0].decode();a,n,o=struct.unpack_from('<QQI',self.d,s+32)
     self.sections.append(dict(segment=sg,name=sn,address=a,size=n,offset=o))
   pos+=size
  self.base=next(s['vm'] for s in self.segments if s['name']=='__TEXT')
 def u32(self,o):return struct.unpack_from('<I',self.d,o)[0]
 def i32(self,o):return struct.unpack_from('<i',self.d,o)[0]
 def off(self,a):
  for s in self.segments:
   if s['vm']<=a<s['vm']+s['filesize']:return a-s['vm']+s['offset']
  raise ValueError(f'Unmapped address {a:x}')
 def rel(self,a,indirect=False):
  x=self.i32(self.off(a));target=a+(x&~1 if indirect else x)
  if indirect and x&1: target=self.pointer(target)
  return target if x else 0
 def pointer(self,a):
  raw=struct.unpack_from('<Q',self.d,self.off(a))[0]
  if not raw:return 0
  try:self.off(raw);return raw
  except ValueError:pass
  # This Arc ARM64 slice uses DYLD_CHAINED_PTR_64_OFFSET (format 6).
  if raw>>63:raise ValueError(f'External chained binding ordinal {raw&0xffffff}')
  return self.base+(raw&0xfffffffff)
 def cstr(self,a):
  o=self.off(a);e=self.d.find(b'\0',o,min(o+16384,len(self.d)))
  if e<0:raise ValueError('Unterminated string')
  return self.d[o:e].decode('utf-8',errors='replace')
 def context(self,a,seen=None):
  seen=set() if seen is None else seen
  if not a or a in seen or len(seen)>12:return ''
  seen.add(a);o=self.off(a);kind=self.u32(o)&31
  if kind not in [0,1,2,3,4,16,17,18]:return f'<context@{a:x}>'
  parent=self.rel(a+4,True);pn=self.context(parent,seen) if parent else ''
  name=self.cstr(self.rel(a+8)) if kind in [0,3,16,17,18] else f'<context{kind}@{a:x}>'
  return '.'.join(x for x in [pn,name] if x)
 def symbolic(self,a):
  if not a:return ''
  o=self.off(a);parts=[];limit=min(o+4096,len(self.d))
  while o<limit:
   b=self.d[o]
   if b==0:break
   if 1<=b<=0x17:
    if b in [1,2]:
     field=a+(o-self.off(a))+1;target=field+self.i32(o+1)
     try:
      if b==2:target=self.pointer(target)
      value=self.context(target)
     except (ValueError,struct.error):value=f'@{target:x}'
     parts.append('{'+value+'}')
    else:parts.append(f'<symbolic{b:02x}:{self.d[o+1:o+5].hex()}>')
    o+=5
   elif 0x18<=b<=0x1f:parts.append(f'<absolute{b:02x}:{self.d[o+1:o+9].hex()}>');o+=9
   else:parts.append(chr(b) if 32<=b<127 else f'\\x{b:02x}');o+=1
  return ''.join(parts)
 def functions(self):
  result=[]
  for cmd,p,_ in self.commands:
   if cmd!=0x26:continue
   o,n=struct.unpack_from('<II',self.d,p+8);end=o+n;a=self.base
   while o<end:
    value=0;shift=0
    while True:
     b=self.d[o];o+=1;value|=(b&127)<<shift;shift+=7
     if not b&128:break
    if value==0:break
    a+=value;result.append(a)
  return result
 def swift(self):
  result=[];errors=[]
  for s in self.sections:
   if s['name']!='__swift5_types':continue
   for a in range(s['address'],s['address']+s['size'],4):
    try:
     desc=self.rel(a);o=self.off(desc);kind=self.u32(o)&31
     if kind not in [16,17,18]:continue
     row=dict(address=f'{desc:x}',kind={16:'class',17:'struct',18:'enum'}[kind],name=self.context(desc),accessor=f'{self.rel(desc+12):x}',fields=[])
     field=self.rel(desc+16)
     if field:
      f=self.off(field);_,_,fk,rs,count=struct.unpack_from('<iiHHI',self.d,f)
      if count>10000 or rs<12:raise ValueError('Invalid field layout')
      for j in range(count):
       fa=field+16+j*rs;flags=self.u32(self.off(fa));name=self.cstr(self.rel(fa+8));typ=self.symbolic(self.rel(fa+4))
       row['fields'].append(dict(name=name,type_encoding=typ,mutable=bool(flags&2),indirect=bool(flags&1)))
     result.append(row)
    except (ValueError,struct.error,RecursionError) as e:errors.append(dict(address=f'{a:x}',error=str(e)))
  return result,errors
 def strings(self):
  for s in self.sections:
   if s['name'] not in ['__cstring','__objc_methname','__objc_classname','__swift5_reflstr']:continue
   data=self.d[s['offset']:s['offset']+s['size']]
   for m in re.finditer(rb'[^\0]+',data):
    text=m.group().decode('utf-8',errors='replace')
    if len(text)>2:yield(s['name'],f"{s['address']+m.start():x}",text)
def extract_native(name,con):
 m=MachO(ROOT/'working'/f'{name}.arm64');out=OUT/name;out.mkdir(exist_ok=True)
 save(out/'sections.json',m.sections);starts=m.functions();(out/'function-starts.txt').write_text(''.join(f'{a:x}\n' for a in starts))
 types,errors=m.swift();save(out/'swift-types.json',types);save(out/'swift-errors.json',errors)
 alltypes=sorted({f['type_encoding'] for t in types for f in t['fields'] if f['type_encoding'] and '{' not in f['type_encoding'] and '<' not in f['type_encoding']})
 dm=subprocess.run(['xcrun','swift-demangle','--compact'],input='\n'.join('$s'+x for x in alltypes)+'\n',text=True,capture_output=True,timeout=60).stdout.splitlines()
 typemap=dict(zip(alltypes,dm))
 for t in types:
  for f in t['fields']:f['type_display']=typemap.get(f['type_encoding'],f['type_encoding'])
 save(out/'swift-types.json',types)
 modules=collections.Counter(t['name'].split('.')[0] for t in types)
 table(out/'modules.tsv',['module','types'],modules.most_common())
 table(out/'types.tsv',['address','kind','name','accessor','fields'],[(t['address'],t['kind'],t['name'],t['accessor'],len(t['fields'])) for t in types])
 for module in modules:
  safe=re.sub(r'[^\w.-]','_',module)
  lines=['// RECOVERED METADATA ONLY. Not original or compilable Swift source.', '// Encoded symbolic type fragments are preserved in braces.','']
  for t in types:
   if t['name'].split('.')[0]!=module:continue
   lines.extend([f"// descriptor 0x{t['address']}; metadata accessor 0x{t['accessor']}",f"// {t['kind']} {t['name']}"])
   for f in t['fields']:lines.append(f"//   {'case' if t['kind']=='enum' else 'var' if f['mutable'] else 'let'} {f['name']}: {f['type_display'] or '(no payload type)'}")
   lines.append('')
  p=out/'type-outlines'/f'{safe}.swift';p.parent.mkdir(exist_ok=True);p.write_text('\n'.join(lines))
 strings=list(m.strings());table(out/'strings.tsv',['section','address','text'],strings)
 con.executemany('insert into strings values(?,?,?,?)',[(name,*r) for r in strings])
 con.executemany('insert into types values(?,?,?,?,?)',[(name,t['address'],t['kind'],t['name'],json.dumps(t['fields'])) for t in types])
 nm=(ROOT/'evidence'/f'{name}.demangled.txt').read_text().splitlines();syms=[]
 for line in nm:
  match=re.match(r'^\s*(?:([0-9a-f]+)\s+)?([A-Za-z?])\s+(.+)$',line)
  if match:syms.append((name,match[1] or '',match[2],match[3]))
 con.executemany('insert into symbols values(?,?,?,?)',syms)
 paths=sorted({r[2] for r in strings if '.swift' in r[2] and len(r[2])<1000});(out/'source-paths.txt').write_text('\n'.join(paths))
 stats=dict(function_starts=len(starts),swift_types=len(types),fields=sum(len(t['fields']) for t in types),modules=len(modules),strings=len(strings),symbol_rows=len(syms),swift_errors=len(errors))
 print(name,stats,flush=True);return stats

def resources():
 bundle=ROOT/'snapshots/Arc.app';dest=OUT/'resources';index=[]
 suffixes={'.js','.html','.css','.json','.sdef','.h','.modulemap','.txt','.xml','.md','.strings','.plist','.xcprivacy'}
 for p in sorted(bundle.rglob('*')):
  if not p.is_file() or p.is_symlink() or p.suffix not in suffixes or '_CodeSignature' in str(p):continue
  rel=p.relative_to(bundle);to=dest/rel;to.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(p,to)
  index.append(dict(path=str(rel),size=p.stat().st_size,sha256=hashlib.sha256(p.read_bytes()).hexdigest()))
 save(dest/'index.json',index);return len(index)
def packs():
 bundle=ROOT/'snapshots/Arc.app';index=[]
 for p in sorted(bundle.rglob('*.pak')):
  # Localized strings are already preserved in the complete snapshot.
  if '.lproj' in str(p):continue
  d=p.read_bytes();v=struct.unpack_from('<I',d)[0]
  if v==4:n,enc=struct.unpack_from('<IB',d,4);na=0;header=9
  elif v==5:enc,n,na=struct.unpack_from('<BxxxHH',d,4);header=12
  else:continue
  entries=[struct.unpack_from('<HI',d,header+i*6) for i in range(n+1)]
  name=str(p.relative_to(bundle)).replace('/','__');dest=OUT/'pak'/name;dest.mkdir(parents=True,exist_ok=True)
  for i,(rid,start) in enumerate(entries[:-1]):
   end=entries[i+1][1]
   if not (header<=start<=end<=len(d)):raise ValueError('Invalid PAK offsets')
   raw=d[start:end];data=raw;compression=None
   if data.startswith(b'\x1f\x8b'):
    try:data=gzip.decompress(data);compression='gzip'
    except OSError:pass
   ext='.bin';text=None
   try:
    text=data.decode('utf-8');pr=sum(c.isprintable() or c in '\r\n\t' for c in text)/max(1,len(text))
    if pr>.98 and '\0' not in text:
     stripped=text.lstrip();ext='.html' if stripped.lower().startswith(('<!doctype','<html')) else '.svg' if '<svg' in stripped[:300] else '.js' if any(k in text[:5000] for k in ['function ','const ','var ','=>','import ','export ']) else '.txt'
   except UnicodeDecodeError:pass
   f=dest/f'{rid}{ext}';f.write_bytes(data)
   index.append(dict(pack=str(p.relative_to(bundle)),id=rid,offset=start,stored_bytes=len(raw),bytes=len(data),compression=compression,file=str(f.relative_to(ROOT)),arc_hint=bool(text and re.search(r'(?i)bcny|thebrowser|arc://|arc[-_](?:boost|sidebar|space)|boosts',text))))
  aliases=[struct.unpack_from('<HH',d,header+(n+1)*6+i*4) for i in range(na)]
  save(dest/'aliases.json',[{'id':a,'target':entries[i][0]} for a,i in aliases])
 save(OUT/'pak/index.json',index);print('PAK',len(index),'entries; text',sum(not r['file'].endswith('.bin') for r in index),'Arc hints',sum(r['arc_hint'] for r in index),flush=True);return len(index)
if __name__=='__main__':
 db=OUT/'arc-index.sqlite'
 if db.exists():db.unlink()
 con=sqlite3.connect(db)
 con.executescript('create table strings(binary,section,address,text);create table types(binary,address,kind,name,fields);create table symbols(binary,address,kind,name);')
 stats={n:extract_native(n,con) for n in ['Arc','ArcCore']}
 con.executescript('create virtual table search using fts5(binary,kind,address,text);insert into search select binary,section,address,text from strings;insert into search select binary,kind,address,name||" "||fields from types;insert into search select binary,kind,address,name from symbols;');con.commit();con.close()
 stats['resource_files']=resources();stats['pak_entries']=packs();save(OUT/'summary.json',stats)
