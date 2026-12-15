#!/usr/bin/env python3
"""Recover Swift associated-type reflection records and a feature address map.

Readable expanded types remain candidates; original encodings are preserved.
The record layouts come from evidence/swift-Records.h.
"""
import collections
import json
from extract import ROOT, OUT, save, table
from swift_deep import SwiftImage, demangle


def main():
    image = SwiftImage(ROOT / 'working/Arc.arm64')
    records, descriptors, strings = [], [], []

    def type_at(a):
        target = image.rel(a)
        enc, complete = image.encoding(target)
        result = dict(original=image.symbolic(target), expanded=enc, complete=complete)
        strings.append(result)
        return result

    for section in image.sections:
        if section['name'] != '__swift5_assocty':
            continue
        a, end = section['address'], section['address'] + section['size']
        while a < end:
            n = image.u32(image.off(a + 8))
            stride = image.u32(image.off(a + 12))
            if stride < 8 or n > 4096 or a + 16 + n * stride > end:
                raise ValueError(f'Invalid associated-type descriptor at {a:x}')
            owner, protocol = type_at(a), type_at(a + 4)
            descriptors.append(dict(address=f'{a:x}', count=n, stride=stride))
            for i in range(n):
                entry = a + 16 + i * stride
                records.append(dict(descriptor=f'{a:x}', owner=owner, protocol=protocol,
                                    name=image.cstr(image.rel(entry)), type=type_at(entry + 4)))
            a += 16 + n * stride
        assert a == end
    def mangled(s):
        return s if s.startswith('$s') else '$s' + s
    names = demangle(mangled(s['expanded']) for s in strings if s['complete'])
    for s in strings:
        key = mangled(s['expanded'])
        value = names.get(key)
        s['candidate_name'] = value if value and value != key else None
    save(OUT / 'swift-deep/associated-types.json', records)
    table(OUT / 'swift-deep/associated-types.tsv', ['descriptor', 'owner', 'protocol', 'name', 'candidate_type', 'original_encoding'],
          [(r['descriptor'], r['owner']['candidate_name'] or r['owner']['original'],
            r['protocol']['candidate_name'] or r['protocol']['original'], r['name'],
            r['type']['candidate_name'] or '', r['type']['original']) for r in records])
    summary = dict(descriptors=len(descriptors), associated_types=len(records),
                   candidate_names=sum(r['type']['candidate_name'] is not None for r in records),
                   complete_section_consumed=True,
                   caveat='Expanded demangled types are candidates, subject to Swift substitution-index validation.')
    save(OUT / 'swift-deep/associated-types-summary.json', summary)

    types = {t['name']: t for t in json.loads((OUT / 'Arc/swift-types.json').read_text())}
    witnesses = json.loads((OUT / 'swift-deep/witnesses.json').read_text())
    grouped = collections.defaultdict(list)
    associations = collections.defaultdict(dict)
    for r in records:
        if r['protocol']['candidate_name'] == 'ComposableArchitecture.Reducer':
            associations[r['owner']['candidate_name']][r['name']] = r['type']
    for w in witnesses:
        if w['protocol'] == 'ComposableArchitecture.Reducer' and w['is_function_start']:
            grouped[w['type']].append(w)
    features = []
    for name, methods in sorted(grouped.items()):
        assoc = associations.get(name, {})
        related = {k: v for k, v in types.items() if k.startswith(name + '.') and k.rsplit('.', 1)[-1] in ('State', 'Action', 'ViewAction', 'DelegateAction', 'InternalAction')}
        for key in ('State', 'Action'):
            candidate = assoc.get(key, {}).get('candidate_name')
            if candidate in types:
                related[candidate] = types[candidate]
        features.append(dict(feature=name, witness_methods=methods, associated_types=assoc, related_types=list(related.values())))
    save(OUT / 'feature-map.json', features)
    table(OUT / 'feature-map.tsv', ['feature', 'method_slot_3', 'getter_slot_4', 'candidate_state', 'candidate_action', 'related_types'],
          [(f['feature'], next((w['implementation'] for w in f['witness_methods'] if w['requirement'].endswith('_3')), ''),
            next((w['implementation'] for w in f['witness_methods'] if w['requirement'].endswith('_4')), ''),
            f['associated_types'].get('State', {}).get('candidate_name', ''),
            f['associated_types'].get('Action', {}).get('candidate_name', ''),
            ', '.join(t['name'] for t in f['related_types'])) for f in features])
    print(json.dumps(summary, indent=2))
    print(f'Feature map: {len(features)} reducers; {sum(bool(f["associated_types"]) for f in features)} with associated-type records.')


if __name__ == '__main__':
    main()
