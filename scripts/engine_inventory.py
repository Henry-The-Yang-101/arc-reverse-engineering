#!/usr/bin/env python3
"""Read the preserved ArcCore slice and inventory executable entry evidence.

This does not execute Arc, modify a binary, or mutate a Ghidra project. Compact
unwind ranges may cover multiple functions, so this inventory is a lower bound.
"""
import bisect
import collections
import csv
import hashlib
import json
import re
import struct
import subprocess
from pathlib import Path

from extract import MachO

ROOT = Path(__file__).resolve().parents[1]
IMAGE = ROOT / 'working/ArcCore.arm64'
OUT = ROOT / 'recovered/ArcCore'
EVIDENCE = ROOT / 'evidence'


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + '\n')


def write_tsv(path, headers, rows):
    with path.open('w') as stream:
        writer = csv.writer(stream, delimiter='\t')
        writer.writerow(headers)
        writer.writerows(rows)


def dump_tool(name, arguments):
    result = subprocess.run(['xcrun', *arguments, str(IMAGE)],
                            capture_output=True, text=True, timeout=90)
    if result.returncode:
        raise RuntimeError(f'{name} failed: {result.stderr[:2000]}')
    (EVIDENCE / f'engine-inventory-{name}.txt').write_text(result.stdout)
    return result.stdout


def compact_unwind(image):
    sec = next(s for s in image.sections if s['name'] == '__unwind_info')
    data = image.d[sec['offset']:sec['offset'] + sec['size']]

    def unpack(fmt, offset):
        size = struct.calcsize(fmt)
        if offset < 0 or offset + size > len(data):
            raise ValueError(f'Compact unwind read outside section: {offset:x}')
        return struct.unpack_from(fmt, data, offset)

    version, co, cn, po, pn, io, count = unpack('<7I', 0)
    if version != 1 or count < 2:
        raise ValueError('Unsupported compact unwind header')
    common = unpack(f'<{cn}I', co)
    personalities = unpack(f'<{pn}I', po)
    indices = [unpack('<3I', io + n * 12) for n in range(count)]
    if indices[-1][1] != 0:
        raise ValueError('Expected final index sentinel')
    if any(a[0] >= b[0] for a, b in zip(indices, indices[1:])):
        raise ValueError('Unordered first-level compact unwind ranges')
    entries, lsdas, pages = [], {}, collections.Counter()
    for index, ((page_start, offset, lsda_start), next_index) in enumerate(zip(indices, indices[1:])):
        page_end, _, lsda_end = next_index
        if not offset:
            raise ValueError('Unexpected nonfinal page sentinel')
        if (lsda_end - lsda_start) % 8:
            raise ValueError('Invalid LSDA index length')
        for p in range(lsda_start, lsda_end, 8):
            func, lsda = unpack('<II', p)
            lsdas[image.base + func] = image.base + lsda
        kind, eo, ec = unpack('<IHH', offset)
        pages[kind] += 1
        if kind == 2:
            rows = [unpack('<II', offset + eo + n * 8) for n in range(ec)]
        elif kind == 3:
            enc_offset, enc_count = unpack('<HH', offset + 8)
            encodings = common + unpack(f'<{enc_count}I', offset + enc_offset)
            rows = []
            for n in range(ec):
                word, = unpack('<I', offset + eo + n * 4)
                encoding_index = word >> 24
                if encoding_index >= len(encodings):
                    raise ValueError('Invalid compact unwind encoding index')
                rows.append((page_start + (word & 0xffffff), encodings[encoding_index]))
        else:
            raise ValueError(f'Unsupported compact unwind page kind {kind}')
        if not rows or rows[0][0] != page_start:
            raise ValueError('First page entry disagrees with first-level index')
        if any(not page_start <= a < page_end for a, _ in rows):
            raise ValueError('Second-level entry outside its indexed range')
        for address, encoding in rows:
            entries.append({'start': image.base + address, 'encoding': encoding,
                            'page': index, 'page_kind': kind})
    if any(a['start'] >= b['start'] for a, b in zip(entries, entries[1:])):
        raise ValueError('Duplicate or unordered compact unwind entries')
    for i, entry in enumerate(entries):
        entry['range_end'] = entries[i+1]['start'] if i+1 < len(entries) else image.base + indices[-1][0]
        entry['lsda'] = lsdas.get(entry['start'], 0)
    return entries, {'version': version, 'index_count_including_sentinel': count,
                     'page_kinds': dict(pages), 'common_encodings': cn,
                     'personalities': list(personalities), 'lsda_entries': len(lsdas),
                     'sentinel': f'{image.base + indices[-1][0]:x}'}


def symbol_entries(image):
    rows = []
    for command, p, _ in image.commands:
        if command != 2:
            continue
        symbol_offset, count, string_offset, string_size = struct.unpack_from('<4I', image.d, p+8)
        strings = image.d[string_offset:string_offset+string_size]
        for n in range(count):
            no, typ, section, desc, address = struct.unpack_from('<IBBHQ', image.d, symbol_offset+n*16)
            if typ & 0xe0 or typ & 0x0e != 0x0e or not section:
                continue
            sec = image.sections[section-1]
            if sec['name'] != '__text':
                continue
            end = strings.find(b'\0', no)
            if end < 0:
                raise ValueError('Unterminated symbol name')
            rows.append((address, strings[no:end].decode('utf8', errors='replace')))
    return rows


def stub_entries(image):
    symbol_command = next(p for command, p, _ in image.commands if command == 2)
    dynamic_command = next(p for command, p, _ in image.commands if command == 0xb)
    symbol_offset, symbol_count, string_offset, string_size = struct.unpack_from('<4I', image.d, symbol_command+8)
    indirect_offset, indirect_count = struct.unpack_from('<II', image.d, dynamic_command+56)
    strings = image.d[string_offset:string_offset+string_size]
    rows = []
    for command, p, _ in image.commands:
        if command != 0x19:
            continue
        for index in range(image.u32(p+64)):
            offset = p + 72 + index*80
            name = image.d[offset:offset+16].split(b'\0')[0]
            if name != b'__stubs':
                continue
            address, size = struct.unpack_from('<QQ', image.d, offset+32)
            first_indirect, stride = struct.unpack_from('<II', image.d, offset+68)
            if not stride or size % stride:
                raise ValueError('Invalid stub stride')
            for n in range(size//stride):
                if first_indirect+n >= indirect_count:
                    raise ValueError('Stub indirect index out of range')
                symbol_index = image.u32(indirect_offset+(first_indirect+n)*4)
                if symbol_index & 0xc0000000:
                    symbol_name = f'<indirect special {symbol_index:08x}>'
                else:
                    if symbol_index >= symbol_count:
                        raise ValueError('Stub symbol index out of range')
                    name_offset = image.u32(symbol_offset+symbol_index*16)
                    end = strings.find(b'\0', name_offset)
                    if end < 0:
                        raise ValueError('Unterminated stub symbol name')
                    symbol_name = strings[name_offset:end].decode('utf8', errors='replace')
                rows.append([f'{address+n*stride:x}', f'{address+(n+1)*stride:x}', stride, symbol_name])
    return rows


def data_in_code(image):
    """LC_DATA_IN_CODE entries use file offsets relative to the Mach-O header."""
    commands = [p for command, p, _ in image.commands if command == 0x29]
    rows = []
    for p in commands:
        offset, size = struct.unpack_from('<II', image.d, p+8)
        if size % 8 or offset+size > len(image.d):
            raise ValueError('Invalid LC_DATA_IN_CODE command range')
        for o in range(offset, offset+size, 8):
            file_offset, length, kind = struct.unpack_from('<IHH', image.d, o)
            segments = [s for s in image.segments if s['offset'] <= file_offset and
                        file_offset+length <= s['offset']+s['filesize']]
            if not length or len(segments) != 1:
                raise ValueError('Invalid data-in-code range')
            segment = segments[0]
            start = segment['vm'] + file_offset-segment['offset']
            rows.append({'file_offset': file_offset, 'start': start, 'end': start+length, 'kind': kind})
    rows.sort(key=lambda r: r['start'])
    if any(a['end'] > b['start'] for a, b in zip(rows, rows[1:])):
        raise ValueError('Overlapping data-in-code ranges')
    return bool(commands), rows


def main():
    image = MachO(IMAGE)
    text = next(s for s in image.sections if s['name'] == '__text')
    lo, hi = text['address'], text['address'] + text['size']
    entries, compact_summary = compact_unwind(image)
    errors = []
    evidence = collections.defaultdict(lambda: {'sources': set(), 'names': set(), 'exact_ends': set()})

    def add(address, source, name='', end=None):
        if not (lo <= address < hi and address % 4 == 0):
            errors.append({'address': f'{address:x}', 'source': source, 'error': 'outside aligned __text'})
            return
        item = evidence[address]
        item['sources'].add(source)
        if name:
            item['names'].add(name)
        if end is not None:
            if not (address < end <= hi and end % 4 == 0):
                errors.append({'address': f'{address:x}', 'end': f'{end:x}', 'source': source, 'error': 'invalid range'})
            else:
                item['exact_ends'].add(end)

    for entry in entries:
        address, encoding = entry['start'], entry['encoding']
        if encoding and not encoding & 0x80000000:
            add(address, 'compact_unwind_start')
    symbols = symbol_entries(image)
    for address, name in symbols:
        add(address, 'text_symbol', name)
    objc_count = 0
    for cls in json.loads((OUT / 'objc-classes.json').read_text()):
        for key, prefix in [('instance_methods', '-'), ('class_methods', '+')]:
            for method in cls[key]:
                objc_count += 1
                add(int(method['address'], 16), 'objc_method', f"{prefix}[{cls['name']} {method['selector']}]")
    init_count = 0
    for sec in image.sections:
        if sec['name'] == '__init_offsets':
            for p in range(sec['offset'], sec['offset']+sec['size'], 4):
                init_count += 1
                add(image.base + image.u32(p), 'initializer_offset')

    # LLVM's production DWARF parser decodes CIE augmentation and PC-relative
    # FDE pointer encodings; retain its full output for independent inspection.
    dwarf_dump = dump_tool('eh-frame', ['llvm-dwarfdump', '--eh-frame'])
    fdes = []
    for match in re.finditer(r'^([0-9a-fA-F]+)\s+[0-9a-fA-F]+\s+[0-9a-fA-F]+ FDE cie=([0-9a-fA-F]+) pc=([0-9a-fA-F]+)\.\.\.([0-9a-fA-F]+)', dwarf_dump, re.M):
        offset, cie, address, end = (int(value, 16) for value in match.groups())
        fdes.append({'section_offset': offset, 'cie_offset': cie, 'start': address, 'end': end})
        add(address, 'dwarf_fde', end=end)
    if len(fdes) != len(re.findall(r'\bFDE cie=', dwarf_dump)):
        raise ValueError('DWARF dump included FDEs the parser did not recognize')

    # Independently compare every compact entry with LLVM's object parser.
    unwind_dump = dump_tool('compact-unwind', ['llvm-objdump', '--macho', '--unwind-info'])
    llvm_entries = [(image.base + int(a, 16), int(e, 16)) for a, e in re.findall(
        r'function offset=0x([0-9a-fA-F]+), encoding(?:\[\d+\])?=0x([0-9a-fA-F]+)', unwind_dump)]
    own_entries = [(r['start'], r['encoding']) for r in entries]
    if llvm_entries != own_entries:
        raise ValueError(f'Compact parser and LLVM disagree: own={len(own_entries)}, LLVM={len(llvm_entries)}')

    # AArch64 BL is a useful discovery seed, but a linear byte scan can mistake
    # embedded data for code. Keep these candidates separate from metadata.
    data_command_present, data_ranges = data_in_code(image)
    data_starts = [r['start'] for r in data_ranges]
    branch_targets = collections.Counter()
    branch_in_data = collections.Counter()
    branch_outside_data = collections.Counter()
    branch_examples = {}
    branch_clean_examples = {}
    for offset, (word,) in enumerate(struct.iter_unpack('<I', image.d[text['offset']:text['offset']+text['size']])):
        if word & 0xfc000000 != 0x94000000:
            continue
        immediate = word & 0x03ffffff
        if immediate & 0x02000000:
            immediate -= 0x04000000
        caller = lo + offset * 4
        target = caller + immediate * 4
        if lo <= target < hi:
            branch_targets[target] += 1
            branch_examples.setdefault(target, caller)
            data_index = bisect.bisect_right(data_starts, caller)-1
            if data_index >= 0 and caller < data_ranges[data_index]['end']:
                branch_in_data[target] += 1
            else:
                branch_outside_data[target] += 1
                branch_clean_examples.setdefault(target, caller)

    # Every end below is an analysis bound, except a specifically marked FDE
    # range end. Adjacent compact entries do not encode source function sizes.
    starts = sorted(evidence)
    boundaries = sorted({*starts, *(r['start'] for r in entries), hi})
    compact_by_start = {r['start']: r for r in entries}
    rows = []
    for address in starts:
        info = evidence[address]
        next_boundary = boundaries[bisect.bisect_right(boundaries, address)]
        ends = sorted(info['exact_ends'])
        end = min([next_boundary, *ends])
        entry = compact_by_start.get(address, {})
        rows.append([f'{address:x}', f'{end:x}',
                     'dwarf_fde_end' if ends and end in ends else 'next_metadata_boundary_not_function_size',
                     '|'.join(sorted(info['sources'])), ' | '.join(sorted(info['names'])),
                     '|'.join(f'{e:x}' for e in ends),
                     f"{entry['encoding']:08x}" if entry else '',
                     f"{entry['range_end']:x}" if entry else '', branch_targets[address]])
    write_tsv(OUT/'function-inventory.tsv',
              ['start', 'analysis_end_exclusive', 'bound_kind', 'provenance', 'names',
               'dwarf_fde_ends', 'compact_encoding', 'compact_range_end', 'direct_bl_reference_count'], rows)
    # Compatible with the current ArcCoreTargeted script's first three columns.
    # That script expects NO header; the richer inventory above has a header.
    with (OUT/'function-inventory-targets.tsv').open('w') as stream:
        writer = csv.writer(stream, delimiter='\t')
        writer.writerows((r[0], r[1], r[4] or ('core_' + r[0])) for r in rows)
    (OUT/'function-inventory-starts.txt').write_text(''.join(f'{a:x}\n' for a in starts))
    write_tsv(OUT/'function-inventory-bl-candidates.tsv',
              ['start', 'reference_count', 'example_call_instruction', 'metadata_corroborated',
               'references_in_declared_data', 'references_outside_declared_data', 'lc_data_in_code_present'],
              [(f'{a:x}', n, f'{branch_examples[a]:x}', a in evidence, branch_in_data[a],
                branch_outside_data[a], data_command_present) for a, n in sorted(branch_targets.items())])
    write_tsv(OUT/'function-inventory-bl-validation-candidates.tsv',
              ['start', 'references_outside_declared_data', 'example_call_instruction', 'callsite_classification'],
              [(f'{a:x}', n, f'{branch_clean_examples[a]:x}',
                'outside_declared_data' if data_command_present else 'unknown_no_data_in_code_command')
               for a, n in sorted(branch_outside_data.items()) if a not in evidence])
    write_json(EVIDENCE/'engine-inventory-data-in-code.json',
               {'load_command_present': data_command_present, 'ranges': data_ranges,
                'direct_bl_callsites_in_declared_data': sum(branch_in_data.values()),
                'direct_bl_callsites_outside_declared_data': sum(branch_outside_data.values()),
                'limitation': 'Outside declared data does not prove an instruction is code; absent metadata leaves callsites unclassified.'})
    write_tsv(OUT/'function-inventory-compact-ranges.tsv',
              ['start', 'range_end', 'encoding', 'lsda', 'not_function_start_flag', 'zero_encoding'],
              [(f"{r['start']:x}", f"{r['range_end']:x}", f"{r['encoding']:08x}",
                f"{r['lsda']:x}" if r['lsda'] else '', bool(r['encoding'] & 0x80000000), not r['encoding']) for r in entries])
    write_json(OUT/'function-inventory-fdes.json', fdes)
    stubs = stub_entries(image)
    write_tsv(OUT/'function-inventory-stubs.tsv',
              ['start', 'end_exclusive', 'size', 'indirect_symbol_name'], stubs)

    compact_starts = {r['start'] for r in entries}
    noncompact = [a for a in starts if a not in compact_starts]
    interior_bl = [a for a in branch_targets if a not in evidence]
    source_counts = collections.Counter(s for row in evidence.values() for s in row['sources'])
    zero_ranges = [r for r in entries if r['encoding'] == 0]
    fde_offsets = {r['section_offset']: r for r in fdes}
    dwarf_mode = [r for r in entries if r['encoding'] & 0x0f000000 == 0x03000000]
    dwarf_links_valid = sum((r['encoding'] & 0xffffff) in fde_offsets for r in dwarf_mode)
    summary = {
        'binary': str(IMAGE.relative_to(ROOT)), 'sha256': hashlib.sha256(image.d).hexdigest(),
        'text_start': f'{lo:x}', 'text_end': f'{hi:x}', 'text_bytes': hi-lo,
        'lc_function_starts_present': any(c == 0x26 for c, _, _ in image.commands),
        'metadata_entry_addresses': len(starts), 'distinct_addresses_by_source': dict(source_counts),
        'compact_unwind': {**compact_summary, 'entries': len(entries), 'zero_encoding_entries': len(zero_ranges),
                           'zero_encoding_range_bytes': sum(r['range_end']-r['start'] for r in zero_ranges),
                           'not_function_start_entries': sum(bool(r['encoding'] & 0x80000000) for r in entries),
                           'dwarf_mode_entries': len(dwarf_mode), 'dwarf_mode_links_found': dwarf_links_valid},
        'dwarf_fde_records': len(fdes), 'text_symbol_records': len(symbols), 'objc_method_records': objc_count,
        'initializer_records': init_count, 'metadata_starts_absent_from_compact_entries': len(noncompact),
        'separate_import_stub_slots': len(stubs),
        'linear_bl_scan_unique_targets': len(branch_targets),
        'linear_bl_targets_without_metadata': len(interior_bl),
        'lc_data_in_code_present': data_command_present,
        'data_in_code_ranges': len(data_ranges),
        'linear_bl_callsites_in_declared_data': sum(branch_in_data.values()),
        'linear_bl_callsites_outside_declared_data': sum(branch_outside_data.values()),
        'linear_bl_validation_candidates': sum(a not in evidence for a in branch_outside_data),
        'compact_entries_matched_independent_llvm_parser': len(llvm_entries),
        'invalid_metadata_records': len(errors),
        'metadata_entries_with_multiple_sources': sum(len(r['sources']) > 1 for r in evidence.values()),
        'metadata_analysis_spans_over_8192_bytes': sum(int(r[1], 16)-int(r[0], 16) > 8192 for r in rows),
        'max_metadata_analysis_span_bytes': max(int(r[1], 16)-int(r[0], 16) for r in rows),
        'text_after_compact_sentinel_bytes': hi-int(compact_summary['sentinel'], 16),
        'limitations': [
            'This is not a complete function denominator. The binary has no LC_FUNCTION_STARTS.',
            'Compact unwind can merge adjacent functions with identical encodings; range ends are not function sizes.',
            'Zero compact encodings and NOT_FUNCTION_START entries are not counted alone as function starts.',
            'DWARF FDEs provide explicit executable ranges, but may describe fragments rather than source functions.',
            'Metadata-only analysis bounds can contain additional undiscovered entry points.',
            'BL targets are separate linear-scan candidates, not verified functions; embedded data can resemble BL instructions.',
            'Symbols, ObjC methods, initializers, and unwind records omit other internal functions; names and source are not reconstructed.',
        ],
    }
    validation = {'compact_parser_matches_llvm': True, 'compact_entries_compared': len(entries),
                  'metadata_entries_in_text_and_aligned': not errors,
                  'dwarf_mode_links_to_fde_found': dwarf_links_valid, 'dwarf_mode_links_expected': len(dwarf_mode),
                  'errors': errors}
    write_json(OUT/'function-inventory-summary.json', summary)
    write_json(EVIDENCE/'engine-inventory-validation.json', validation)
    print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    main()
