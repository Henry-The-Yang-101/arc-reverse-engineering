#!/usr/bin/env python3
"""Read/rebuild Chromium PAK v4/v5. Writes only NEW files under working/.
Does not patch installed apps, sign apps, or launch a browser.
"""
import argparse,gzip,hashlib,json,struct
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def read(data):
 version=struct.unpack_from('<I',data)[0]
 if version==4:count,encoding=struct.unpack_from('<IB',data,4);na=0;h=9
 elif version==5:encoding,count,na=struct.unpack_from('<BxxxHH',data,4);h=12
 else:raise ValueError('Unsupported PAK version')
 entries=[struct.unpack_from('<HI',data,h+i*6) for i in range(count+1)]
 payload={}
 for i,(rid,start) in enumerate(entries[:-1]):
  end=entries[i+1][1]
  if not h+(count+1)*6+na*4<=start<=end<=len(data):raise ValueError('Invalid PAK offsets')
  payload[rid]=data[start:end]
 aliases=[]
 for i in range(na):
  rid,idx=struct.unpack_from('<HH',data,h+(count+1)*6+i*4)
  if idx>=count:raise ValueError('Invalid alias')
  aliases.append((rid,entries[idx][0]))
 return version,encoding,payload,aliases
def build(version,encoding,payload,aliases):
 ids=list(payload);count=len(ids);h=9 if version==4 else 12
 header=struct.pack('<IIB',version,count,encoding) if version==4 else struct.pack('<IBxxxHH',version,encoding,count,len(aliases))
 offset=h+6*(count+1)+4*len(aliases);table=[];data=[]
 for rid in ids:
  table.append(struct.pack('<HI',rid,offset));data.append(payload[rid]);offset+=len(payload[rid])
 table.append(struct.pack('<HI',0,offset));mapping={rid:i for i,rid in enumerate(ids)}
 return header+b''.join(table)+b''.join(struct.pack('<HH',rid,mapping[target]) for rid,target in aliases)+b''.join(data)
def safe_output(path):
 out=Path(path).resolve();allowed=(ROOT/'working').resolve()
 if not out.is_relative_to(allowed) or out==allowed:raise ValueError('Output must be inside workspace working/')
 if out.exists():raise ValueError('Refusing to overwrite an existing file')
 return out
if __name__=='__main__':
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('input',type=Path);p.add_argument('resource_id',type=int);p.add_argument('replacement',type=Path);p.add_argument('output',type=safe_output);args=p.parse_args()
 original=args.input.read_bytes();version,encoding,payload,aliases=read(original)
 if args.resource_id not in payload:raise SystemExit('Resource ID missing or alias; use a primary resource ID')
 old=payload[args.resource_id];new=args.replacement.read_bytes()
 if old.startswith(b'\x1f\x8b'):new=gzip.compress(new,mtime=0)
 payload[args.resource_id]=new;result=build(version,encoding,payload,aliases)
 args.output.parent.mkdir(parents=True,exist_ok=True)
 with args.output.open('xb') as f:f.write(result)
 verification=read(result)
 if verification!=(version,encoding,payload,aliases):raise SystemExit('Post-write verification failed')
 print(json.dumps({'output':str(args.output),'resource_id':args.resource_id,'old_stored_bytes':len(old),'new_stored_bytes':len(new),'sha256':hashlib.sha256(result).hexdigest(),'verified_payloads_and_aliases':True},indent=2))
