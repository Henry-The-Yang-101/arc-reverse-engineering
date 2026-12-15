#!/usr/bin/env python3
"""Index source-location literals in finalized Ghidra pseudocode exports.

This is navigation evidence, not a reconstruction of original source files.
Only finished exports are scanned. Code comments are excluded, and nearby
numeric arguments remain candidate source lines rather than asserted DWARF.
All writes are confined to recovered/source-anchors.
"""
import argparse
import collections
import csv
import functools
import hashlib
import html
import io
import json
import os
from pathlib import Path
import re
import tempfile

ROOT = Path(__file__).resolve().parents[1]
RECOVERED = ROOT / "recovered"
OUT = RECOVERED / "source-anchors"
LEX = re.compile(r'/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'', re.S)
SOURCE = re.compile(r'^(?P<path>[^\n\r"<>|]+\.(?:swift|m|mm|c|cc|cpp|cxx|h|hpp|rs))(?::(?P<line>\d+))?$')
NUMBER = r'(?:0x[0-9a-fA-F]+|[0-9]+)(?:[uUlL]*)'
STATIC_PREFIX = re.compile(r'\s*,\s*(' + NUMBER + r')\s*,\s*([012])\b\s*,\s*', re.S)
NEXT_NUMBER = re.compile('(' + NUMBER + r')\b')
FUNCTION_LITERAL = re.compile(r'^[A-Za-z_$][A-Za-z_0-9$:.+<> ]*(?:\([^\n\r{};]*\))?$')
CHUNK_MARKER = re.compile(rb'^/\* ARC RECOVERY: ([0-9a-fA-F]+) \|', re.M)


def integer(s):
    return int(re.sub(r'[uUlL]+$', '', s), 16 if s.lower().startswith('0x') else 10)


def c_string(raw):
    """Decode ordinary C escapes without eval; retain unknown escapes literally."""
    values = {'n': '\n', 'r': '\r', 't': '\t', 'b': '\b', 'f': '\f',
              'v': '\v', 'a': '\a', '\\': '\\', '"': '"', "'": "'", '?': '?'}
    def unescape(match):
        value = match[1]
        if value in values:
            return values[value]
        if value.startswith('x'):
            return chr(int(value[1:], 16))
        if value[0] in '01234567':
            return chr(int(value, 8))
        if value.startswith(('u', 'U')) and len(value) in (5, 9):
            return chr(int(value[1:], 16))
        if value == '\n':
            return ''
        return '\\' + value
    return re.sub(r'\\(x[0-9a-fA-F]+|[0-7]{1,3}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|.)',
                  unescape, raw[1:-1], flags=re.S)


def literals(code):
    for match in LEX.finditer(code):
        if match[0].startswith('"'):
            yield match.start(), match.end(), match[0], c_string(match[0])


def static_suffix(code, end, value):
    """Recognize a StaticString-like length/flags sequence, preserving uncertainty."""
    match = STATIC_PREFIX.match(code, end)
    if not match or integer(match[1]) != len(value.encode('utf-8')):
        return None
    result = {'argument_sequence': code[end:match.end()].strip(), 'flags': int(match[2])}
    number = NEXT_NUMBER.match(code, match.end())
    if number and 0 < integer(number[1]) < 1000000:
        result.update(candidate_source_line=integer(number[1]), raw_line_argument=number[1])
    else:
        literal = LEX.match(code, match.end())
        if literal and literal[0].startswith('"'):
            value2 = c_string(literal[0])
            if not SOURCE.fullmatch(value2) and FUNCTION_LITERAL.fullmatch(value2):
                tail = STATIC_PREFIX.match(code, literal.end())
                if tail and integer(tail[1]) == len(value2.encode('utf-8')):
                    result.update(candidate_function_name=value2, raw_function_literal=literal[0])
                    number = NEXT_NUMBER.match(code, tail.end())
                    if number and 0 < integer(number[1]) < 1000000:
                        result.update(candidate_source_line=integer(number[1]), raw_line_argument=number[1])
    return result


def anchors(code, file_line=1):
    for start, end, raw, value in literals(code):
        path = SOURCE.fullmatch(value)
        if not path:
            continue
        # Avoid matching prose which merely ends in a file-like suffix.
        if any(c in value for c in '{};=') or (len(value.split()) > 1 and '/' not in value):
            continue
        line_start = code.rfind('\n', 0, start) + 1
        line_end = code.find('\n', end)
        if line_end < 0:
            line_end = len(code)
        result = {'source_path_literal': path['path'], 'raw_literal': raw,
                  'pseudocode_line': file_line + code.count('\n', 0, start),
                  'pseudocode_column': start - line_start + 1,
                  'evidence_excerpt': code[line_start:min(len(code), max(line_end, end + 160))].strip()}
        if path['line']:
            result['literal_source_line'] = int(path['line'])
        suffix = static_suffix(code, end, value)
        if suffix:
            result['adjacent_arguments'] = suffix
        yield result


def rows(path):
    with path.open(newline='') as f:
        yield from csv.DictReader(f, delimiter='\t')


def discover():
    fixed = ['decompiled-focused', 'decompiled', 'feature-witness-code',
             'feature-witness-completed', 'ArcCore/bridge-code-final']
    candidates = {RECOVERED / name for name in fixed}
    for parent in (RECOVERED, RECOVERED / 'ArcCore'):
        candidates.update(folder for folder in parent.glob('native-*') if folder.is_dir())
    completed, skipped = [], []
    for folder in sorted(candidates):
        index = folder / 'decompiled-index.tsv'
        if not index.is_file():
            index = folder / 'index.tsv'
        summary = folder / 'summary.json'
        if not summary.is_file() or not index.is_file():
            if folder.is_dir():
                skipped.append(str(folder.relative_to(ROOT)))
            continue
        json.loads(summary.read_text())
        binary = 'ArcCore' if folder.parent.name == 'ArcCore' else 'Arc'
        completed.append((binary, folder, index))
    return completed, skipped


def blocks(folder, indexed):
    by_file = collections.defaultdict(list)
    for row in indexed:
        if row['status'] == 'ok' and row.get('file'):
            file = (folder / row['file']).resolve()
            if not file.is_relative_to(folder.resolve()):
                raise ValueError(f'Export file escapes its directory: {file}')
            by_file[file].append(row)
    for file, records in sorted(by_file.items()):
        data = file.read_bytes()
        if file.name.startswith('pseudocode-'):
            markers = list(CHUNK_MARKER.finditer(data))
            positions = {}
            previous, line = 0, 1
            for i, match in enumerate(markers):
                line += data.count(b'\n', previous, match.start())
                end = markers[i + 1].start() if i + 1 < len(markers) else len(data)
                positions[int(match[1], 16)] = (match.start(), end, line)
                previous = match.start()
            for row in records:
                begin, end, line = positions[int(row['address'], 16)]
                yield row, file, line, data[begin:end].decode('utf-8')
        else:
            if len({int(r['address'], 16) for r in records}) != 1:
                raise ValueError(f'Individual output with multiple index entries: {file}')
            row = dict(records[0])
            row['name'] = ' | '.join(sorted({r['name'] for r in records}))
            yield row, file, 1, data.decode('utf-8')


def metadata():
    bindings = collections.defaultdict(list)
    modules = set()
    for binary in ('Arc', 'ArcCore'):
        types = RECOVERED / binary / 'swift-types.json'
        if not types.is_file():
            continue
        for entry in json.loads(types.read_text()):
            name = entry['name']
            modules.add(name.split('.')[0])
            if entry.get('accessor'):
                bindings[binary, int(entry['accessor'], 16)].append({
                    'kind': 'swift_type_metadata_accessor', 'type': name,
                    'descriptor_address': entry['address'], 'source': str(types.relative_to(ROOT))})
    witnesses = RECOVERED / 'swift-deep/witnesses.tsv'
    if witnesses.is_file():
        for row in rows(witnesses):
            if row['is_function_start'] == 'True':
                bindings['Arc', int(row['implementation'], 16)].append({
                    'kind': 'swift_protocol_witness', 'type': row['type'],
                    'protocol': row['protocol'], 'requirement': row['requirement'],
                    'source': str(witnesses.relative_to(ROOT))})
    return bindings, modules


def module_hint(path, modules):
    if not path.startswith('/') and path.split('/')[0] in modules:
        return path.split('/')[0], 'literal Swift file-ID prefix equals a known metadata module'
    parts = path.split('/')
    if 'Sources' in parts:
        i = len(parts) - 1 - parts[::-1].index('Sources')
        if i + 1 < len(parts) and parts[i + 1] in modules:
            return parts[i + 1], 'directory after Sources equals a known metadata module'
    if '/arc/Browser/' in path:
        return 'Arc', 'build path under arc/Browser; inferred app module'
    return '_unassigned', 'no supported path-to-module grouping'


def atomic(path, text):
    fd, tmp = tempfile.mkstemp(prefix='.' + path.name + '.', dir=OUT)
    try:
        with os.fdopen(fd, 'w') as f:
            f.write(text)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def tsv(header, records):
    stream = io.StringIO()
    writer = csv.writer(stream, delimiter='\t', lineterminator='\n')
    writer.writerow(header)
    writer.writerows(records)
    return stream.getvalue()


def build():
    OUT.mkdir(parents=True, exist_ok=True)
    passes, skipped = discover()
    bindings, modules = metadata()
    result = {}
    inputs = []
    scanned_functions = set()
    scanned_outputs = 0
    for binary, folder, index in passes:
        indexed = list(rows(index))
        inputs.append({'pass': str(folder.relative_to(ROOT)), 'binary': binary,
                       'index_sha256': hashlib.sha256(index.read_bytes()).hexdigest(),
                       'indexed_outputs': len(indexed)})
        for row, file, first_line, code in blocks(folder, indexed):
            address = int(row['address'], 16)
            scanned_functions.add((binary, address))
            scanned_outputs += 1
            for found in anchors(code, first_line):
                path = found['source_path_literal']
                key = binary, address, path
                if key not in result:
                    module, why = module_hint(path, modules)
                    result[key] = {'binary': binary, 'address': f'{address:x}',
                                   'source_path_literal': path, 'function_names_in_exports': [],
                                   'inferred_path_module': module, 'module_grouping_basis': why,
                                   'metadata_bindings': bindings[binary, address], 'observations': []}
                target = result[key]
                if row['name'] not in target['function_names_in_exports']:
                    target['function_names_in_exports'].append(row['name'])
                found.pop('source_path_literal')
                found.update(pseudocode_file=str(file.relative_to(ROOT)),
                             export_pass=str(folder.relative_to(ROOT)))
                target['observations'].append(found)
    ordered = sorted(result.values(), key=lambda x: (x['inferred_path_module'],
                     x['source_path_literal'], x['binary'], int(x['address'], 16)))
    per_module = collections.defaultdict(list)
    for entry in ordered:
        per_module[entry['inferred_path_module']].append(entry)
    summary = {'schema_version': 1, 'completed_export_passes': len(passes),
               'scanned_successful_outputs': scanned_outputs,
               'scanned_distinct_functions': len(scanned_functions),
               'functions_with_source_path_literals': len({(e['binary'], e['address']) for e in ordered}),
               'distinct_source_path_literals': len({e['source_path_literal'] for e in ordered}),
               'address_path_associations': len(ordered),
               'literal_observations': sum(len(e['observations']) for e in ordered),
               'associations_with_metadata_bindings': sum(bool(e['metadata_bindings']) for e in ordered),
               'associations_with_candidate_line_arguments': sum(any('candidate_source_line' in o.get('adjacent_arguments', {}) for o in e['observations']) for e in ordered),
               'associations_with_candidate_function_name_literals': sum(any('candidate_function_name' in o.get('adjacent_arguments', {}) for o in e['observations']) for e in ordered),
               'inferred_module_groups': len(per_module), 'skipped_unfinished_exports': skipped,
               'inputs': inputs,
               'limitations': [
                   'A source path literal in a function can originate from an inlined dependency, default argument, assertion, or diagnostic. It does not prove ownership of the containing function.',
                   'Adjacent numeric arguments are candidate source lines only. No DWARF line table or ABI signature has been used to prove them.',
                   'Candidate function names are exact adjacent string literals with validated string lengths; their role as #function remains inferred.',
                   'Path-based module groups are inferred and are separate from address-linked Swift type/protocol metadata.',
                   'Ghidra pseudocode may misrepresent literals, control flow, or argument ordering. Comments and failed exports are excluded.',
                   'A literal can be a suffix or interior substring of a longer binary string; its full original path is not inferred.',
                   'Only finished pseudocode exports are scanned. Original Swift source, exact signatures, and a buildable project are not reconstructed.']}
    atomic(OUT / 'address-source-paths.json', json.dumps(ordered, indent=2) + '\n')
    records = []
    for entry in ordered:
        observations = entry['observations']
        lines = sorted({o['adjacent_arguments']['candidate_source_line'] for o in observations
                        if 'candidate_source_line' in o.get('adjacent_arguments', {})})
        names = sorted({o['adjacent_arguments']['candidate_function_name'] for o in observations
                        if 'candidate_function_name' in o.get('adjacent_arguments', {})})
        first = observations[0]
        records.append([entry['binary'], entry['address'], entry['source_path_literal'],
                        entry['inferred_path_module'], ','.join(map(str, lines)), ' | '.join(names),
                        first['pseudocode_file'], first['pseudocode_line'], len(observations),
                        ' | '.join(sorted({b['type'] for b in entry['metadata_bindings']}))])
    atomic(OUT / 'address-source-paths.tsv', tsv(['binary', 'address', 'source_path_literal',
           'inferred_path_module', 'candidate_source_lines', 'candidate_function_name_literals',
           'example_pseudocode_file', 'example_pseudocode_line', 'observations', 'metadata_types'], records))
    atomic(OUT / 'modules.tsv', tsv(['inferred_module', 'paths', 'functions', 'address_path_associations'],
           [[module, len({e['source_path_literal'] for e in entries}),
             len({(e['binary'], e['address']) for e in entries}), len(entries)]
            for module, entries in sorted(per_module.items())]))
    page = ['<!doctype html><meta charset="utf-8"><title>Arc source-literal navigation</title>',
            '<style>body{font:16px system-ui;max-width:1150px;margin:3rem auto;padding:0 1rem}table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid #ccc;padding:.5rem;text-align:left;vertical-align:top}code{font-size:12px;overflow-wrap:anywhere}details{margin:1rem 0}p{line-height:1.5}</style>',
            '<h1>Arc source-literal navigation</h1>',
            '<p>Source-file strings preserved in finalized Ghidra pseudocode, joined by exact function address to Swift metadata. These links are navigation clues, not recovered original source files.</p>',
            '<p>' + html.escape(f"{summary['functions_with_source_path_literals']:,} functions; {summary['distinct_source_path_literals']:,} distinct path literals; {summary['address_path_associations']:,} address/path associations.") + '</p>',
            '<p>Numbers after “candidate line” are adjacent numeric arguments, not verified original source locations. Module headings are inferred from paths. A function can contain inlined code from a different module.</p>']
    for module, entries in sorted(per_module.items()):
        page.append('<details><summary>' + html.escape(module) + f' — {len(entries):,} address/path associations</summary><table><tr><th>Literal path</th><th>Function / evidence</th><th>Candidate source line</th></tr>')
        for entry in entries:
            first = entry['observations'][0]
            relative = os.path.relpath(ROOT / first['pseudocode_file'], OUT)
            lines = sorted({o['adjacent_arguments']['candidate_source_line'] for o in entry['observations']
                            if 'candidate_source_line' in o.get('adjacent_arguments', {})})
            page.append('<tr><td><code>' + html.escape(entry['source_path_literal']) + '</code></td><td><a href="' + html.escape(relative, quote=True) + '"><code>' + entry['binary'] + ':' + entry['address'] + '</code></a><br>pseudocode line ' + str(first['pseudocode_line']) + '</td><td>' + ', '.join(map(str, lines)) + '</td></tr>')
        page.append('</table></details>')
    atomic(OUT / 'index.html', '\n'.join(page) + '\n')
    atomic(OUT / 'summary.json', json.dumps(summary, indent=2) + '\n')
    print(json.dumps({k: v for k, v in summary.items() if k not in ('inputs', 'limitations')}, indent=2))


def validate():
    summary = json.loads((OUT / 'summary.json').read_text())
    entries = json.loads((OUT / 'address-source-paths.json').read_text())
    keys = {(e['binary'], e['address'], e['source_path_literal']) for e in entries}
    assert len(keys) == len(entries) == summary['address_path_associations']
    for item in summary['inputs']:
        folder = ROOT / item['pass']
        index = folder / 'decompiled-index.tsv'
        if not index.is_file():
            index = folder / 'index.tsv'
        assert (folder / 'summary.json').is_file(), folder
        assert hashlib.sha256(index.read_bytes()).hexdigest() == item['index_sha256'], index

    @functools.lru_cache(maxsize=4)
    def contents(path):
        text = (ROOT / path).read_text()
        starts = [0] + [m.end() for m in re.finditer('\n', text)]
        return text, starts

    observations = 0
    grouped = collections.defaultdict(list)
    for entry in entries:
        for observation in entry['observations']:
            grouped[observation['pseudocode_file']].append(observation)
    for path, records in grouped.items():
        text, starts = contents(path)
        for o in records:
            offset = starts[o['pseudocode_line'] - 1] + o['pseudocode_column'] - 1
            assert text.startswith(o['raw_literal'], offset), o
            observations += 1
    assert observations == summary['literal_observations']
    value = {'status': 'passed', 'checked_completed_export_indices': len(summary['inputs']),
             'checked_unique_address_path_associations': len(entries),
             'checked_exact_literal_locations': observations,
             'checks': ['input index SHA256 matches', 'completed export summary exists',
                        'binary/address/path keys are unique',
                        'raw literal matches exact exported file line and column'],
             'scope': 'Validates extraction provenance; does not validate inferred source-line or function-name roles.'}
    atomic(OUT / 'validation.json', json.dumps(value, indent=2) + '\n')
    print(json.dumps(value, indent=2))


def self_test():
    code = '''/* "Fake/Comment.swift",18,2,999 */
    // "Fake/Line.swift",15,2,88
    f("Arc/One.swift",13,2,0x2a);
    g("/src/Two.swift",14,2,"run(_:)",7,2,123);
    h("Arc/BadLength.swift",1,2,999);
    q("Arc/Exact.swift:55");
    r("See docs. This is not a source.swift");
    '''
    found = list(anchors(code, 10))
    assert len(found) == 4, found
    assert found[0]['adjacent_arguments']['candidate_source_line'] == 42
    assert found[1]['adjacent_arguments']['candidate_function_name'] == 'run(_:)'
    assert found[1]['adjacent_arguments']['candidate_source_line'] == 123
    assert 'adjacent_arguments' not in found[2]
    assert found[3]['literal_source_line'] == 55
    assert found[0]['pseudocode_line'] == 12
    assert c_string(r'"a\\b\"c\n"') == 'a\\b"c\n'
    print('source anchor parser checks passed')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--self-test', action='store_true')
    parser.add_argument('--validate', action='store_true')
    args = parser.parse_args()
    self_test() if args.self_test else validate() if args.validate else build()
