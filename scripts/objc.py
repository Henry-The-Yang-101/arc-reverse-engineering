#!/usr/bin/env python3
"""Recover Objective-C class, method, property and ivar metadata (ARM64 copy).
Arc uses DYLD_CHAINED_PTR_64_OFFSET; zero-based ArcCore uses format 2. No process attachment or execution.
"""
import json,struct,sys
from pathlib import Path
from extract import MachO,ROOT,OUT,save,table
name=sys.argv[1] if len(sys.argv)>1 else 'Arc'
if name not in ['Arc','ArcCore']:raise SystemExit('Choose Arc or ArcCore workspace copy')
m=MachO(ROOT/'working'/f'{name}.arm64');errors=[];classes=[]
if name=='ArcCore' and m.base!=0:raise SystemExit('Core format 2 decoder requires zero-based image')
def ptr(a):return m.pointer(a)
def stringptr(a):
 p=ptr(a);return m.cstr(p) if p else ''
def methods(a):
 if not a:return []
 o=m.off(a);flags,n=struct.unpack_from('<II',m.d,o);small=bool(flags&0x80000000);direct=bool(flags&0x40000000);size=flags&0xffff;size&=~3
 if n>100000 or size not in [12,24]:raise ValueError(f'Bad method list {flags:x} {n}')
 result=[]
 for i in range(n):
  e=a+8+i*size
  try:
   if small:
    name=m.rel(e);name=name if direct else ptr(name);enc=m.rel(e+4);imp=m.rel(e+8)
   else:name=ptr(e);enc=ptr(e+8);imp=ptr(e+16)
   result.append(dict(selector=m.cstr(name),encoding=m.cstr(enc),address=f'{imp:x}'))
  except (ValueError,struct.error) as ex:errors.append(dict(address=f'{e:x}',error=str(ex)))
 return result
def props(a):
 if not a:return []
 size,n=struct.unpack_from('<II',m.d,m.off(a))
 if size!=16 or n>10000:return []
 return [dict(name=stringptr(a+8+i*size),attributes=stringptr(a+16+i*size)) for i in range(n)]
def ivar_offset(a):
 try:return m.u32(m.off(ptr(a))) if ptr(a) else None
 except ValueError:return None # Dynamic ivar offsets can live in zero-fill __bss.
def ivars(a):
 if not a:return []
 size,n=struct.unpack_from('<II',m.d,m.off(a))
 if size!=32 or n>10000:return []
 result=[]
 for i in range(n):
  e=a+8+i*size
  result.append(dict(name=stringptr(e+8),encoding=stringptr(e+16),offset=ivar_offset(e),size=m.u32(m.off(e+28))))
 return result
for s in m.sections:
 if s['name']!='__objc_classlist':continue
 for entry in range(s['address'],s['address']+s['size'],8):
  try:
   a=ptr(entry);ro=ptr(a+32)&~7
   class_name=stringptr(ro+24);meta=ptr(a);metaro=ptr(meta+32)&~7
   row=dict(name=class_name,address=f'{a:x}',instance_methods=methods(ptr(ro+32)),class_methods=methods(ptr(metaro+32)),properties=props(ptr(ro+64)),ivars=ivars(ptr(ro+48)))
   classes.append(row)
  except (ValueError,struct.error) as e:errors.append(dict(address=f'{entry:x}',error=str(e)))
save(OUT/name/'objc-classes.json',classes);save(OUT/name/'objc-errors.json',errors)
rows=[]
for c in classes:
 for k,prefix in [('instance_methods','-'),('class_methods','+')]:
  for v in c[k]:rows.append((v['address'],prefix,c['name'],v['selector'],v['encoding']))
table(OUT/name/'objc-methods.tsv',['address','kind','class','selector','encoding'],rows)
print(len(classes),'classes',len(rows),'methods',sum(len(c['ivars']) for c in classes),'ivars',len(errors),'errors')
