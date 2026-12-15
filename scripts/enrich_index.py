#!/usr/bin/env python3
import collections,csv,json,re,sqlite3,subprocess
from pathlib import Path
from extract import ROOT,OUT,save
classes=json.loads((OUT/'Arc/objc-classes.json').read_text());names=[c['name'] for c in classes]
demangled=subprocess.run(['xcrun','swift-demangle','--compact'],input='\n'.join(names)+'\n',text=True,capture_output=True,timeout=30).stdout.splitlines()
con=sqlite3.connect(OUT/'arc-index.sqlite');con.execute('delete from search where kind in ("objc_method","objc_class")')
for cls,name in zip(classes,demangled):
 cls['demangled_name']=name
 con.execute('insert into search values(?,?,?,?)',('Arc','objc_class',cls['address'],name+' '+json.dumps(cls['properties'])))
 lines=['// RECOVERED METADATA ONLY, not a compilable Objective-C header.',f'// Runtime name: {cls["name"]}',f'// Display name: {name}',f'// Class address: 0x{cls["address"]}','']
 for group,marker in [('instance_methods','-'),('class_methods','+')]:
  for m in cls[group]:
   label=f'{marker}[{name} {m["selector"]}]'
   con.execute('insert into search values(?,?,?,?)',('Arc','objc_method',m['address'],label+' '+m['encoding']))
   lines.append(f'// 0x{m["address"]} {label} encoding: {m["encoding"]}')
 for field in cls['ivars']:lines.append('// ivar '+json.dumps(field))
 path=OUT/'Arc/objc-outlines'/f'{cls["address"]}.h';path.parent.mkdir(exist_ok=True);path.write_text('\n'.join(lines)+'\n')
con.commit();con.close();save(OUT/'Arc/objc-classes.json',classes)
edges=collections.Counter()
for t in json.loads((OUT/'Arc/swift-types.json').read_text()):
 source=t['name'].split('.')[0]
 for f in t['fields']:
  for target in re.findall(r'\{([A-Za-z_]\w*)\.',f['type_encoding']):
   if target!=source:edges[(source,target)]+=1
save(OUT/'Arc/module-field-references.json',[dict(source=s,target=t,field_references=n) for (s,t),n in edges.most_common()])
print('Indexed',len(classes),'Objective-C classes and',len(edges),'module relationships')
