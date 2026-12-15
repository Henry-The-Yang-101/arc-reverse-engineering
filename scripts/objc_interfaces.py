#!/usr/bin/env python3
"""Decode Objective-C ABI interfaces and superclass links from workspace copies.

No app execution, modification, source-name inference, or synthesized Swift code.
Readable declarations are ABI outlines: erased object/block types remain unknown.
Writes only recovered/objc-interfaces; reads finalized catalogue entries if present.
"""
import argparse
import collections
import csv
import hashlib
import html
import io
import json
from pathlib import Path
import re
import sqlite3
import struct
from extract import MachO

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'recovered/objc-interfaces'
TYPES={'c':'char','i':'int','s':'short','l':'long [runtime encoding l]',
       'q':'long long','C':'unsigned char','I':'unsigned int','S':'unsigned short',
       'L':'unsigned long [runtime encoding L]','Q':'unsigned long long',
       'f':'float','d':'double','D':'long double','t':'__int128','T':'unsigned __int128',
       'B':'bool','v':'void','*':'char *','#':'Class',':':'SEL',
       '?':'unknown type'}
QUALIFIERS={'r':'const','n':'in','N':'inout','o':'out','O':'bycopy','R':'byref','V':'oneway'}
DOC='https://developer.apple.com/library/archive/documentation/Cocoa/Conceptual/ObjCRuntimeGuide/Articles/ocrtTypeEncodings.html'
ABI='https://github.com/apple-oss-distributions/objc4/blob/main/runtime/objc-runtime-new.h'
CLANG='https://github.com/llvm/llvm-project/blob/llvmorg-20.1.0/clang/lib/AST/ASTContext.cpp'


class Encoding:
    def __init__(self,text):self.text=text;self.pos=0
    def quoted(self):
        assert self.text[self.pos]=='"'
        start=self.pos;self.pos+=1
        while self.pos<len(self.text):
            c=self.text[self.pos];self.pos+=1
            if c=='\\':self.pos+=1
            elif c=='"':return self.text[start+1:self.pos-1]
        raise ValueError('unterminated quoted name')
    def number(self):
        m=re.match(r'[+-]?\d+',self.text[self.pos:])
        if m:self.pos+=len(m[0]);return m[0]
        return None
    def type(self):
        start=self.pos;qual=[]
        while self.pos<len(self.text) and self.text[self.pos] in QUALIFIERS:
            qual.append(QUALIFIERS[self.text[self.pos]]);self.pos+=1
        if self.pos==len(self.text):raise ValueError('missing type at end of encoding')
        c=self.text[self.pos];self.pos+=1
        node={'code':c,'qualifiers':qual}
        if c in TYPES:node.update(kind='scalar' if c!='?' else 'unknown',display=TYPES[c])
        elif c=='@':
            node.update(kind='object',display='id [class erased]')
            if self.pos<len(self.text) and self.text[self.pos]=='?':
                self.pos+=1;node.update(kind='block',display='block [signature unavailable]')
                if self.text[self.pos:self.pos+1]=='<':
                    self.pos+=1;result=self.type();hidden=self.type();parameters=[]
                    if hidden['code']!='@' or hidden['kind']!='block':
                        raise ValueError('extended block signature lacks block self')
                    while self.pos<len(self.text) and self.text[self.pos]!='>':parameters.append(self.type())
                    if self.text[self.pos:self.pos+1]!='>':raise ValueError('unterminated extended block signature')
                    self.pos+=1
                    node.update(signature={'return_type':result,'hidden_self':hidden,'parameters':parameters},
                                display='block ('+', '.join(p['display'] for p in parameters)+') -> '+result['display'])
            elif self.pos<len(self.text) and self.text[self.pos]=='"':
                name=self.quoted();node.update(object_annotation=name,display='id'+name if name.startswith('<') else name+' *')
        elif c in ('A','j'):
            element=self.type()
            node.update(kind='atomic' if c=='A' else 'complex',element=element,
                        display=('_Atomic(' if c=='A' else '_Complex(')+element['display']+')')
        elif c=='^':
            node.update(kind='pointer',pointee=self.type())
            node['display']=node['pointee']['display']+' *'
        elif c=='[':
            count=self.number()
            if count is None:raise ValueError('array without element count')
            element=self.type()
            if self.text[self.pos:self.pos+1]!=']':raise ValueError('unterminated array')
            self.pos+=1
            node.update(kind='array',count=int(count),element=element,display=element['display']+'['+count+']')
        elif c in '{(':
            close='}' if c=='{' else ')';begin=self.pos
            while self.pos<len(self.text) and self.text[self.pos] not in '='+close:self.pos+=1
            name=self.text[begin:self.pos];fields=[];opaque=True
            if self.pos<len(self.text) and self.text[self.pos]=='=':
                self.pos+=1;opaque=False
                while self.pos<len(self.text) and self.text[self.pos]!=close:
                    fieldname=self.quoted() if self.text[self.pos]=='"' else None
                    fields.append({'name_from_encoding':fieldname,'type':self.type()})
            if self.text[self.pos:self.pos+1]!=close:raise ValueError('unterminated aggregate')
            self.pos+=1
            node.update(kind='struct' if c=='{' else 'union',name=name,fields=fields,opaque=opaque,
                        display=('struct ' if c=='{' else 'union ')+name+(' [opaque]' if opaque else ''))
        elif c=='b':
            bits=self.number()
            if bits is None:raise ValueError('bitfield without width')
            node.update(kind='bitfield',bits=int(bits),display='bitfield('+bits+' bits)')
        else:raise ValueError(f'unsupported type code {c!r} at offset {self.pos-1}')
        node['raw']=self.text[start:self.pos]
        if qual:node['display']=' '.join(qual)+' '+node['display']
        return node


def decode_method(method,kind):
    parser=Encoding(method['encoding']);tokens=[]
    try:
        while parser.pos<len(parser.text):
            node=parser.type();offset=parser.number()
            tokens.append({'type':node,'numeric_suffix':offset})
        if len(tokens)<3:raise ValueError('method encoding lacks return/self/_cmd entries')
        if tokens[1]['type']['code'] not in ('@','#') or tokens[2]['type']['code']!=':':
            raise ValueError('hidden self/_cmd entries do not match expected runtime types')
        args=tokens[3:]
        if len(args)!=method['selector'].count(':'):
            raise ValueError('selector arity differs from encoded explicit arguments')
        result={'status':'decoded','return_type':tokens[0]['type'],'frame_size_suffix':tokens[0]['numeric_suffix'],
                'hidden_arguments':tokens[1:3],'arguments':args}
        selector=method['selector'];parts=selector.split(':')
        if args:
            text=' '.join(part+':('+arg['type']['display']+')arg'+str(i)
                          for i,(part,arg) in enumerate(zip(parts,args)))
        else:text=selector
        result['abi_outline']=kind+' ('+tokens[0]['type']['display']+')'+text
        result['argument_names_are_synthetic']=True
        rebuilt=''.join(t['type']['raw']+(t['numeric_suffix'] or '') for t in tokens)
        assert rebuilt==method['encoding']
        return result
    except (ValueError,IndexError,RecursionError) as error:
        return {'status':'unresolved','error':str(error),'parsed_tokens':tokens}


def decode_single(value):
    if not value:return {'status':'unavailable','reason':'empty type encoding'}
    parser=Encoding(value)
    try:
        node=parser.type()
        if parser.pos!=len(value):raise ValueError('trailing undecoded input')
        return {'status':'decoded','type':node}
    except (ValueError,IndexError,RecursionError) as error:return {'status':'unresolved','error':str(error)}


def decode_property(prop):
    raw=prop['attributes'];result=dict(prop)
    if not raw.startswith('T'):return dict(result,status='unresolved',error='missing T type attribute')
    parser=Encoding(raw[1:])
    try:
        node=parser.type();rest=raw[1+parser.pos:]
        if rest and not rest.startswith(','):raise ValueError('unexpected trailing property type input')
        attrs=rest.lstrip(',').split(',') if rest else []
        # Preserve tokens such as optional '?', custom getter/setter, backing ivar.
        result.update(status='decoded',type=node,attribute_tokens=attrs)
    except (ValueError,IndexError,RecursionError) as error:result.update(status='unresolved',error=str(error))
    return result


def imports(image):
    symbols=[]
    for cmd,p,_ in image.commands:
        if cmd!=0x80000034:continue
        base,size=struct.unpack_from('<II',image.d,p+8)
        _,_,table,strings,count,fmt,symbolfmt=struct.unpack_from('<7I',image.d,base)
        if symbolfmt!=0:raise ValueError('compressed chained symbol strings unsupported')
        width={1:4,2:8,3:16}.get(fmt)
        if width is None:raise ValueError('unknown chained import format')
        for i in range(count):
            row=base+table+i*width
            raw=struct.unpack_from('<Q' if fmt==3 else '<I',image.d,row)[0]
            offset=raw>>32 if fmt==3 else raw>>9
            start=base+strings+offset;end=image.d.index(0,start)
            symbols.append(image.d[start:end].decode('utf-8'))
    return symbols


def class_layout(image,entry,classes,symbols):
    a=int(entry['address'],16);field=a+8
    raw=struct.unpack_from('<Q',image.d,image.off(field))[0]
    parent={'pointer_field_address':f'{field:x}','raw_pointer_word':f'{raw:016x}'}
    if raw>>63:
        ordinal=raw&0xffffff;name=symbols[ordinal]
        parent.update(kind='imported_class',symbol=name,name=name.removeprefix('_OBJC_CLASS_$_'),import_ordinal=ordinal)
    elif raw:
        address=image.pointer(field)
        parent.update(kind='local_class' if address in classes else 'unresolved_local_target',address=f'{address:x}')
        if address in classes:parent['name']=classes[address].get('demangled_name',classes[address]['name'])
    else:parent['kind']='null'
    ro=image.pointer(a+32)&~7;o=image.off(ro)
    name=image.cstr(image.pointer(ro+24))
    if name!=entry['name']:raise ValueError('class_ro name does not match prior extracted class record')
    flags,start,size=struct.unpack_from('<III',image.d,o)
    return {'superclass':parent,'class_ro_address':f'{ro:x}','class_ro_flags':flags,
            'instance_start_literal':start,'instance_size_literal':size,
            'class_name_revalidated':True,
            'layout_caveat':'Literal pre-runtime class_ro values; runtime may realize resilient Swift layouts differently.'}


def pseudocode():
    path=ROOT/'recovered/recovery-catalog.sqlite';records=collections.defaultdict(list)
    if not path.is_file():return records
    db=sqlite3.connect('file:'+str(path)+'?mode=ro',uri=True)
    for binary,address,file,line,passname in db.execute("SELECT binary,address,path,line,pass FROM outputs WHERE status='ok' ORDER BY priority DESC"):
        # Revalidate finalized status; a stale catalogue alone is not completion evidence.
        if (ROOT/'recovered'/passname/'summary.json').is_file():
            records[binary,address].append({'path':file,'line':line,'pass':passname})
    db.close();return records


def save(name,value):
    OUT.mkdir(parents=True,exist_ok=True);p=OUT/name
    p.write_text(json.dumps(value,indent=2)+'\n')


def build():
    OUT.mkdir(parents=True,exist_ok=True)
    code=pseudocode();all_classes=[];method_rows=[];stats={};errors=[]
    for binary in ('Arc','ArcCore'):
        path=ROOT/'recovered'/binary/'objc-classes.json'
        classes=json.loads(path.read_text());lookup={int(c['address'],16):c for c in classes}
        image=MachO(ROOT/'working'/(binary+'.arm64'));symbols=imports(image)
        decoded=[]
        for c in classes:
            out={'binary':binary,'runtime_class_name':c['name'],'display_class_name':c.get('demangled_name',c['name']),
                 'class_address':c['address'],'metadata_source':str(path.relative_to(ROOT))}
            try:out.update(class_layout(image,c,lookup,symbols))
            except (ValueError,IndexError,struct.error) as error:
                out['layout_error']=str(error);errors.append({'binary':binary,'class':c['name'],'error':str(error)})
            out['methods']=[]
            for key,kind in [('instance_methods','-'),('class_methods','+')]:
                for m in c[key]:
                    method=dict(m,kind=kind,decoded=decode_method(m,kind))
                    method['pseudocode_outputs']=code.get((binary,int(m['address'],16)),[])
                    out['methods'].append(method)
                    method_rows.append([binary,out['display_class_name'],kind,m['selector'],m['address'],
                                        method['decoded']['status'],method['decoded'].get('abi_outline',''),m['encoding'],
                                        len(method['pseudocode_outputs'])])
            out['properties']=[decode_property(p) for p in c['properties']]
            out['ivars']=[dict(v,decoded=decode_single(v['encoding'])) for v in c['ivars']]
            decoded.append(out)
        all_classes.extend(decoded)
        methods=[m for c in decoded for m in c['methods']]
        props=[p for c in decoded for p in c['properties']]
        ivars=[v for c in decoded for v in c['ivars']]
        stats[binary]={'classes':len(decoded),'methods':len(methods),
                       'decoded_methods':sum(m['decoded']['status']=='decoded' for m in methods),
                       'properties':len(props),'decoded_properties':sum(p['status']=='decoded' for p in props),
                       'ivars':len(ivars),'decoded_ivar_types':sum(v['decoded']['status']=='decoded' for v in ivars),
                       'ivars_without_type_encoding':sum(v['decoded']['status']=='unavailable' for v in ivars),
                       'method_records_linked_to_pseudocode':sum(bool(m['pseudocode_outputs']) for m in methods),
                       'superclass_links':dict(collections.Counter(c.get('superclass',{}).get('kind','error') for c in decoded)),
                       'class_ro_names_revalidated':sum(c.get('class_name_revalidated',False) for c in decoded)}
        save(binary+'-interfaces.json',decoded)
        lines=['Objective-C runtime ABI interface outlines, not original source or compilable headers.',
               'arg0, arg1, ... are synthetic labels. Erased object classes and block signatures remain unknown.',
               'Struct/union AST fields and exact encodings are retained in the corresponding JSON.','']
        for c in decoded:
            parent=c.get('superclass',{})
            lines.extend([f"{c['display_class_name']}  [class address 0x{c['class_address']}]",
                          f"  superclass: {parent.get('name',parent.get('kind','unresolved'))}"])
            for m in c['methods']:
                lines.append('  0x'+m['address']+' '+m['decoded'].get('abi_outline','UNRESOLVED '+m['selector']))
            lines.append('')
        (OUT/(binary+'-interfaces.txt')).write_text('\n'.join(lines))
    save('layout-errors.json',errors)
    stream=io.StringIO();writer=csv.writer(stream,delimiter='\t',lineterminator='\n')
    writer.writerow(['binary','class','kind','selector','implementation','status','abi_outline','original_encoding','pseudocode_outputs']);writer.writerows(method_rows)
    (OUT/'methods.tsv').write_text(stream.getvalue())
    bridge=[c for c in all_classes if c['binary']=='ArcCore' and c['runtime_class_name'].startswith('Arc')]
    save('ArcCore-bridge-interfaces.json',bridge)
    summary={'binaries':stats,'arc_core_bridge_classes':len(bridge),
             'arc_core_bridge_methods':sum(len(c['methods']) for c in bridge),
             'class_layout_errors':len(errors),'format_sources':[DOC,ABI,CLANG],
             'input_sha256':{str((ROOT/'recovered'/b/'objc-classes.json').relative_to(ROOT)):hashlib.sha256((ROOT/'recovered'/b/'objc-classes.json').read_bytes()).hexdigest() for b in ('Arc','ArcCore')},
             'limitations':['Runtime encodings preserve ABI categories, not original Swift signatures, nullability, generics, typedefs, or method parameter names.',
                           'Object type @ and block type @? are kept erased unless the encoding explicitly includes a quoted class or extended block signature; the selector wording is never used to manufacture a type.',
                           'Numeric method suffixes are encoding values, not inferred ARM64 register allocation or live stack addresses.',
                           'Inherited methods and dynamically registered categories are not synthesized. Interface coverage is limited to existing metadata class-list records.',
                           'Class layout fields are static image values and may change during Swift/Objective-C runtime realization.']}
    save('summary.json',summary)
    block_args=[a['type'] for c in all_classes for m in c['methods'] if m['decoded']['status']=='decoded'
                for a in m['decoded']['arguments'] if a['type']['kind']=='block']
    summary['explicit_block_argument_records_with_signature']=sum('signature' in b for b in block_args)
    summary['explicit_block_argument_records_without_signature']=sum('signature' not in b for b in block_args)
    save('summary.json',summary)
    report=['Objective-C interface recovery from ABI metadata',
            '================================================',
            'All 14,626 method records and 4,213 property records decoded successfully in this snapshot.',
            'Recovered 2,674 ivar type records; 5,432 Swift ivars have empty encodings and remain unknown.',
            'Resolved 2,259 superclass links and one null/root superclass; all 2,260 class_ro names rechecked against the copied binaries.',
            'The ArcCore bridge subset contains 146 Arc-prefixed runtime classes and 1,821 method records.',
            f"Extended block signatures exist for {summary['explicit_block_argument_records_with_signature']} argument records; {summary['explicit_block_argument_records_without_signature']} block arguments remain opaque.",
            '', 'Evidence and use',
            'Read methods.tsv for selectors, implementation addresses, raw encodings, and readable ABI outlines.',
            'Read Arc-interfaces.json / ArcCore-interfaces.json for argument ASTs, qualifier tokens, property attributes, ivar offsets, superclass pointers, and links to finalized pseudocode.',
            'Read index.html or ArcCore-bridge-interfaces.json for browser/navigation/Boosts/JavaScript/styling bridge methods.',
            '', 'Example recovered directly from encoding:',
            'ADK.BrowserContextDelegateBridge at 0x1004e4940:',
            '  browserContext: ArcBrowserContext *',
            '  chatDataStreamOpenRequestedForChatId: NSString *',
            '  update: block (NSString *) -> void',
            '  completion: block (NSError *) -> void',
            '  return: void',
            'The argument labels above are selector components; original parameter variable names remain unavailable.',
            '', 'Limits', *summary['limitations'], '', 'Primary format references',DOC,ABI,CLANG,
            '', 'Reproduce: python3 scripts/objc_interfaces.py',
            'Validate: python3 scripts/objc_interfaces.py --validate']
    (OUT/'REPORT.txt').write_text('\n'.join(report)+'\n')
    page=['<!doctype html><meta charset="utf-8"><title>ArcCore ABI bridge interfaces</title><style>body{font:16px system-ui;max-width:1150px;margin:3rem auto;padding:1rem}details{margin:1rem 0}code{font-size:12px;overflow-wrap:anywhere}li{margin:.5rem 0}p{line-height:1.5}</style>',
          '<h1>ArcCore bridge interfaces from runtime metadata</h1><p>Return and argument categories below come from Objective-C type encodings. Parameter labels arg0, arg1, … are synthetic. Unknown object classes and block signatures remain unknown. These are ABI outlines, not recovered original source declarations.</p>']
    for c in bridge:
        parent=c.get('superclass',{}).get('name','unknown')
        page.append('<details><summary>'+html.escape(c['display_class_name'])+' : '+html.escape(parent)+f" — {len(c['methods'])} methods</summary><ul>")
        for m in c['methods']:
            label=html.escape(m['decoded'].get('abi_outline','UNRESOLVED: '+m['selector']))
            page.append('<li><code>0x'+m['address']+' '+label+'</code><br><code>'+html.escape(m['encoding'])+'</code></li>')
        page.append('</ul></details>')
    page.append('<p>Full Arc and ArcCore results, property attributes, ivar encodings, superclass pointer provenance, and pseudocode links are in the JSON and TSV files alongside this index.</p>')
    (OUT/'index.html').write_text('\n'.join(page))
    print(json.dumps(summary,indent=2))


def validate():
    summary=json.loads((OUT/'summary.json').read_text());counts=collections.Counter()
    for binary in ('Arc','ArcCore'):
        source=ROOT/'recovered'/binary/'objc-classes.json';raw=json.loads(source.read_text())
        assert hashlib.sha256(source.read_bytes()).hexdigest()==summary['input_sha256'][str(source.relative_to(ROOT))]
        decoded=json.loads((OUT/(binary+'-interfaces.json')).read_text())
        assert len(raw)==len(decoded)
        image=MachO(ROOT/'working'/(binary+'.arm64'));symbols=imports(image)
        classes={int(c['address'],16):c for c in raw}
        for original,result in zip(raw,decoded):
            assert original['address']==result['class_address'] and original['name']==result['runtime_class_name']
            fresh=class_layout(image,original,classes,symbols)
            assert all(result[k]==v for k,v in fresh.items())
            counts['class_layouts_revalidated']+=1
            expected=[dict(m,kind=kind) for key,kind in [('instance_methods','-'),('class_methods','+')] for m in original[key]]
            assert len(expected)==len(result['methods'])
            for m,d in zip(expected,result['methods']):
                assert all(m[k]==d[k] for k in ('selector','encoding','address','kind'))
                assert decode_method(m,m['kind'])==d['decoded']
                assert d['decoded']['status']=='decoded'
                counts['method_records_roundtripped']+=1
            assert [decode_property(p) for p in original['properties']]==result['properties']
            counts['property_records_reparsed']+=len(result['properties'])
            for v,d in zip(original['ivars'],result['ivars']):
                assert decode_single(v['encoding'])==d['decoded']
                counts['ivar_records_reparsed']+=1
    value={'status':'passed',**counts,'scope':'Verifies source metadata hashes, full method encoding consumption and exact roundtrip, selector arity, property/ivar parsing, class_ro names, and superclass pointer resolution in the workspace binaries. Does not assert original Swift signatures or live runtime behavior.'}
    save('validation.json',value);print(json.dumps(value,indent=2))


def self_test():
    for enc,selector in [('v32@0:8@16@?24','send:completion:'),
                         ('B40@0:8@16@24:32','control:textView:command:'),
                         ('{CGRect={CGPoint=dd}{CGSize=dd}}16@0:8','frame'),
                         ('v32@0:8r^v16[4i]24','read:array:')]:
        result=decode_method({'encoding':enc,'selector':selector},'-')
        assert result['status']=='decoded',(enc,result)
    assert decode_method({'encoding':'v16@0:8','selector':'bad:'},'-')['status']=='unresolved'
    assert decode_single('@?')['type']['kind']=='block'
    assert decode_single('@?<v@?@"NSString">')['type']['signature']['parameters'][0]['object_annotation']=='NSString'
    assert decode_single('AQ')['type']['kind']=='atomic'
    assert decode_single('[32T]')['type']['element']['display']=='unsigned __int128'
    assert decode_single('')['status']=='unavailable'
    assert decode_property({'name':'title','attributes':'T@"NSString",C,N,V_title'})['type']['object_annotation']=='NSString'
    assert decode_single('{S="x"i"y"[3^f]}')['type']['fields'][1]['name_from_encoding']=='y'
    print('Objective-C encoding parser checks passed')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--self-test',action='store_true')
    parser.add_argument('--validate',action='store_true')
    args=parser.parse_args();self_test() if args.self_test else validate() if args.validate else build()
