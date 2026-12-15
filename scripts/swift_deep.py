#!/usr/bin/env python3
"""Decode additional Swift metadata without loading or executing Arc.
Layouts are retained in evidence/swift-Metadata.h, swift-MetadataValues.h,
and dyld-fixup-chains.h. Preserve unresolved encodings instead of guessing.
"""
import collections,functools,json,re,struct,subprocess
from pathlib import Path
from extract import MachO,ROOT,OUT,save,table
DEST=OUT/'swift-deep'
def demangle(items):
 items=list(dict.fromkeys(items))
 p=subprocess.run(['xcrun','swift-demangle','--compact'],input='\n'.join(items)+'\n',text=True,capture_output=True,timeout=90,check=True)
 result=p.stdout.splitlines()
 if len(result)!=len(items):raise ValueError('Demangler line count mismatch')
 return dict(zip(items,result))
class SwiftImage(MachO):
 def __init__(self,path):
  super().__init__(path);self.imports=[]
  for cmd,p,_ in self.commands:
   if cmd!=0x80000034:continue
   off,size=struct.unpack_from('<II',self.d,p+8)
   _,_,imports,symbols,count,fmt,symfmt=struct.unpack_from('<7I',self.d,off)
   if fmt!=1 or symfmt!=0:raise ValueError('Only validated import format 1 supported')
   for i in range(count):
    raw=self.u32(off+imports+i*4);start=off+symbols+(raw>>9);end=self.d.index(0,start)
    self.imports.append(dict(index=i,library_ordinal=raw&255,weak=bool(raw&256),symbol=self.d[start:end].decode()))
  names=demangle(x['symbol'] for x in self.imports)
  for row in self.imports:row['demangled']=names[row['symbol']]
  self.starts=set(self.functions());self.errors=[]
 def ptrref(self,a):
  raw=struct.unpack_from('<Q',self.d,self.off(a))[0]
  if raw>>63:
   row=self.imports[raw&0xffffff];return row['symbol']
  return super().pointer(a)
 def indirectrel(self,a):
  raw=self.i32(self.off(a))
  if raw==0:return 0
  target=a+(raw&~1)
  return self.ptrref(target) if raw&1 else target
 def imported_name(self,s):
  for prefix in ['nominal type descriptor for ','protocol descriptor for ','method descriptor for ']:
   d=next((x['demangled'] for x in self.imports if x['symbol']==s),s)
   if d.startswith(prefix):return d[len(prefix):]
  return d
 @functools.lru_cache(maxsize=None)
 def label(self,a):
  if isinstance(a,str):return self.imported_name(a)
  if not a:return ''
  try:
   kind=self.u32(self.off(a))&31;parent=self.indirectrel(a+4)
   if kind in [0,3,16,17,18]:
    name=self.cstr(self.rel(a+8));pn=self.label(parent) if parent else ''
    return pn+'.'+name if pn else name
   if kind==1:
    enc,ok=self.encoding(self.rel(a+8));return '<extension:'+enc+'>'
   return super().context(a)
  except (ValueError,struct.error,RecursionError):return f'<unresolved@{a:x}>'
 @functools.lru_cache(maxsize=None)
 def nominal_encoding(self,a):
  if isinstance(a,str):
   s=a.removeprefix('_').removeprefix('$s')
   if s.endswith(('Mn','Mp')):return s[:-2]
   raise ValueError('Non-nominal external descriptor '+a)
  kind=self.u32(self.off(a))&31
  if kind==1:
   enc,ok=self.encoding(self.rel(a+8))
   if not ok:raise ValueError('Unresolved extension context')
   return enc
  if kind not in [0,3,16,17,18]:raise ValueError('Anonymous/local context')
  name=self.cstr(self.rel(a+8))
  if not re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]*',name):raise ValueError('Unsupported identifier spelling')
  if kind==0:return {'Swift':'s','__C':'So'}.get(name,str(len(name))+name)
  parent=self.indirectrel(a+4);prefix=self.nominal_encoding(parent)
  return prefix+str(len(name))+name+{3:'P',16:'C',17:'V',18:'O'}[kind]
 def encoding(self,a):
  if not a:return '',True
  start=self.off(a);o=start;parts=[];complete=True
  while o<min(start+8192,len(self.d)):
   b=self.d[o]
   if b==0:break
   if 1<=b<=0x17:
    target=a+(o-start)+1+self.i32(o+1)
    try:
     if b==2:target=self.ptrref(target)
     elif b!=1:raise ValueError('Other symbolic reference kind')
     parts.append(self.nominal_encoding(target))
    except (ValueError,struct.error,RecursionError):
     parts.append('{'+(self.label(target) if b in [1,2] else f'symbolic{b:02x}@{target:x}')+'}');complete=False
    o+=5
   elif 0x18<=b<=0x1f:parts.append('<absolute-symbolic>');complete=False;o+=9
   else:parts.append(chr(b));o+=1
  return ''.join(parts),complete
 def protocol(self,a):
  o=self.off(a);flags=self.u32(o)
  if flags&31!=3:raise ValueError('Not a protocol descriptor')
  nsignature,nrequirements=struct.unpack_from('<II',self.d,o+12)
  if nsignature>4096 or nrequirements>4096:raise ValueError('Bad protocol counts')
  # COM protocols carry extra fields; reject rather than assume standard layout.
  special=(flags>>16>>2)&63
  if special:raise ValueError(f'Special protocol flags {special}')
  assoc=self.rel(a+20);requirements=[];at=a+24+nsignature*12
  kinds=['base_protocol','method','initializer','getter','setter','read_coroutine','modify_coroutine','associated_type_accessor','associated_conformance_accessor']
  for i in range(nrequirements):
   r=at+i*8;f=self.u32(self.off(r));impl=self.rel(r+4);kind=f&15
   requirements.append(dict(index=i,address=f'{r:x}',kind=kinds[kind] if kind<len(kinds) else str(kind),instance=bool(f&16),async_flag=bool(f&32),default_implementation=f'{impl:x}' if impl else None))
  return dict(address=f'{a:x}',name=self.label(a),generic_requirements=nsignature,associated_types=self.cstr(assoc).split(' ') if assoc else [],requirements=requirements)
 def run(self):
  DEST.mkdir(exist_ok=True);save(DEST/'imports.json',self.imports)
  types=json.loads((OUT/'Arc/swift-types.json').read_text());fields=[]
  for t in types:
   a=int(t['address'],16);fd=self.rel(a+16)
   if not fd:continue
   _,_,_,rs,n=struct.unpack_from('<iiHHI',self.d,self.off(fd))
   for i in range(n):
    fr=fd+16+i*rs;ta=self.rel(fr+4);enc,complete=self.encoding(ta)
    fields.append(dict(owner=t['name'],name=self.cstr(self.rel(fr+8)),type_reference_address=f'{ta:x}',original_encoding=t['fields'][i]['type_encoding'],expanded_encoding=enc,expanded_without_unresolved_references=complete))
  decoded=demangle('$s'+r['expanded_encoding'] for r in fields if r['expanded_encoding'] and r['expanded_without_unresolved_references'])
  for f in fields:
   key='$s'+f['expanded_encoding'];d=decoded.get(key)
   f['demangled_type']=d if d and d!=key else None
  save(DEST/'field-types.json',fields)
  table(DEST/'field-types.tsv',['owner','field','type','encoding'],[(x['owner'],x['name'],x['demangled_type'] or '',x['expanded_encoding']) for x in fields])
  protocols=[];reqs={}
  for sec in self.sections:
   if sec['name']!='__swift5_protos':continue
   for entry in range(sec['address'],sec['address']+sec['size'],4):
    try:
     row=self.protocol(self.rel(entry));protocols.append(row)
     for r in row['requirements']:reqs[int(r['address'],16)]=(row,r)
    except (ValueError,struct.error) as e:self.errors.append(dict(stage='protocol',address=f'{entry:x}',error=str(e)))
  protocols_by_addr={int(x['address'],16):x for x in protocols}
  save(DEST/'protocols.json',protocols)
  conformances=[];witnesses=[]
  for sec in self.sections:
   if sec['name']!='__swift5_proto':continue
   for entry in range(sec['address'],sec['address']+sec['size'],4):
    try:
     a=self.rel(entry);flags=self.u32(self.off(a+12));kind=(flags>>3)&7;protocol=self.indirectrel(a)
     typeref=self.rel(a+4)
     if kind==1:typeref=self.ptrref(typeref)
     type_name=self.cstr(typeref) if kind==2 else self.label(typeref) if kind in [0,1] else f'<objc-indirect@{typeref:x}>'
     pn=self.label(protocol);table_addr=self.rel(a+8);conditional=(flags>>8)&255
     row=dict(address=f'{a:x}',type=type_name,protocol=pn,type_ref_kind=kind,witness_table=f'{table_addr:x}',conditional_requirements=conditional,resilient=bool(flags&(1<<16)),generic_witness_table=bool(flags&(1<<17)))
     conformances.append(row);trailer=a+16+(4 if flags&64 else 0)+conditional*12
     if (flags>>24)&255:
      self.errors.append(dict(stage='pack-shape-layout',address=f'{a:x}',error='Conditional pack descriptors retained but witnesses not decoded'));continue
     entries=[]
     if row['resilient']:
      count=self.u32(self.off(trailer))
      if count>4096:raise ValueError('Invalid resilient witness count')
      for j in range(count):
       at=trailer+4+j*8;requirement=self.indirectrel(at);impl=self.rel(at+4);entries.append((requirement,impl,j,'resilient_record'))
     elif isinstance(protocol,int) and protocol in protocols_by_addr and table_addr:
      # Non-resilient witness table: descriptor pointer followed by requirement words.
      for r in protocols_by_addr[protocol]['requirements']:
       at=table_addr+8*(r['index']+1)
       try:impl=self.ptrref(at)
       except (ValueError,struct.error):continue
       entries.append((int(r['address'],16),impl,r['index'],'known_local_protocol_table'))
     for requirement,impl,j,source in entries:
      if isinstance(requirement,str):name=self.imported_name(requirement);rk='external_requirement'
      elif requirement in reqs:
       p,r=reqs[requirement];name=p['name']+'.requirement_'+str(r['index']);rk=r['kind']
      else:name=f'protocol_requirement@{requirement:x}';rk='unresolved_local_requirement'
      witnesses.append(dict(type=type_name,protocol=pn,requirement=name,requirement_kind=rk,implementation=impl if isinstance(impl,str) else f'{impl:x}',is_function_start=isinstance(impl,int) and impl in self.starts,source=source,conformance_address=f'{a:x}'))
    except (ValueError,struct.error,RecursionError) as e:self.errors.append(dict(stage='conformance',address=f'{entry:x}',error=str(e)))
  save(DEST/'conformances.json',conformances);save(DEST/'witnesses.json',witnesses);save(DEST/'errors.json',self.errors)
  table(DEST/'witnesses.tsv',['implementation','type','protocol','requirement','is_function_start','source'],[(w['implementation'],w['type'],w['protocol'],w['requirement'],w['is_function_start'],w['source']) for w in witnesses])
  verified=[w for w in witnesses if w['is_function_start']]
  (DEST/'witness-function-targets.tsv').write_text(''.join(w['implementation']+'\t'+w['type']+' :: '+w['requirement']+'\n' for w in verified))
  summary=dict(imports=len(self.imports),fields=len(fields),demangled_field_types=sum(x['demangled_type'] is not None for x in fields),protocols=len(protocols),protocol_requirements=sum(len(x['requirements']) for x in protocols),conformances=len(conformances),witness_records=len(witnesses),witness_function_records=len(verified),unique_witness_functions=len({w['implementation'] for w in verified}),errors=len(self.errors))
  summary['field_type_caveat']='Demangled field types are candidate expansions of symbolic metadata; complex substitution encodings may need ABI-level verification. Original encodings are retained.'
  save(DEST/'summary.json',summary);print(json.dumps(summary,indent=2),flush=True)
if __name__=='__main__':SwiftImage(ROOT/'working/Arc.arm64').run()
