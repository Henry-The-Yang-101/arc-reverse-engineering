#!/usr/bin/env python3
"""Bounded text-diagnostic audit of finalized, preferred Ghidra C outputs.

One successful output per binary/address is selected with the exact ordering
used by code.py. Diagnostic counts are lexical observations, never correctness
scores. String and character literals are excluded from matching. Reports keep
addresses, artifact provenance, hashes and category names, not source excerpts.
"""
import argparse
import collections
import csv
import hashlib
import itertools
import json
import os
import re
import sqlite3
import tempfile
import time
from datetime import datetime, timezone

from catalog import ROOT, OUT, atomic_json, atomic_text

TOKENS = re.compile(rb'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|/\*.*?\*/|//[^\r\n]*', re.S)
WARNING = re.compile(rb'\bWARNING\s*:', re.I)
COMMENT_RULES = {
    'bad_or_unimplemented_instruction_warning': rb'bad instruction|unimplemented|unrecognized instruction|unsupported instruction|invalid instruction',
    'unresolved_or_indirect_control_flow_warning': rb'jumptable|jump[ _-]*table|indirect (?:jump|branch)|unresolved.{0,40}(?:jump|branch|control.?flow)|could not recover.{0,40}control.?flow',
    'variable_or_symbol_overlap_warning': rb'overlap|reconcile.{0,40}variable',
    'type_inference_warning': rb'type propagation|type recovery|type inference|data.?type|inaccurate.{0,30}(?:load|size)',
    'stack_or_spacebase_warning': rb'stack|spacebase',
    'unreachable_code_warning': rb'unreachable',
    'noreturn_warning': rb'does not return|non.?returning|noreturn',
}
COMMENT_PATTERNS = {name: re.compile(pattern, re.I | re.S) for name, pattern in COMMENT_RULES.items()}
CODE_PATTERNS = {
    'halt_baddata_placeholder_call': re.compile(rb'\bhalt_baddata\s*\('),
    'unimplemented_placeholder_call': re.compile(rb'\b(?:_*unimplemented|halt_unimplemented)\s*\(', re.I),
}
CATEGORIES = ['warning_comment', *COMMENT_PATTERNS, *CODE_PATTERNS, 'other_warning_comment']
DESCRIPTIONS = {
    'warning_comment': 'At least one WARNING marker in a C comment.',
    'bad_or_unimplemented_instruction_warning': 'Warning text mentions bad, unsupported or unimplemented instruction handling.',
    'unresolved_or_indirect_control_flow_warning': 'Warning text mentions jump-table recovery or unresolved/indirect control flow.',
    'variable_or_symbol_overlap_warning': 'Warning text mentions overlapping variables/symbols or reconciling variable overlaps.',
    'type_inference_warning': 'Warning text mentions type propagation/recovery/inference or inaccurate access sizes.',
    'stack_or_spacebase_warning': 'Warning text mentions stack or spacebase handling; this includes optimization diagnostics.',
    'unreachable_code_warning': 'Warning text mentions unreachable code; removal may be ordinary optimization.',
    'noreturn_warning': 'Warning text mentions a no-return property/assumption.',
    'halt_baddata_placeholder_call': 'Code text contains a halt_baddata(...) call outside comments/string literals.',
    'unimplemented_placeholder_call': 'Code text contains an unimplemented/implicit-variant placeholder call outside comments/string literals.',
    'other_warning_comment': 'At least one WARNING comment has no match in the specific warning categories above.',
}


def diagnostics(data):
    """Return category set and marker count, without retaining original strings."""
    categories, warning_count, code_parts, previous = set(), 0, [], 0
    for token in TOKENS.finditer(data):
        code_parts.append(data[previous:token.start()])
        code_parts.append(b' ')
        previous = token.end()
        value = token.group()
        if not value.startswith((b'/*', b'//')):
            continue
        markers = len(WARNING.findall(value))
        if not markers:
            continue
        categories.add('warning_comment')
        warning_count += markers
        matched = {name for name, pattern in COMMENT_PATTERNS.items() if pattern.search(value)}
        categories.update(matched)
        if not matched:
            categories.add('other_warning_comment')
    code_parts.append(data[previous:])
    code = b''.join(code_parts)
    categories.update(name for name, pattern in CODE_PATTERNS.items() if pattern.search(code))
    return categories, warning_count


def file_stamp(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def audit(max_seconds=120, max_bytes=2 * 1024**3, max_functions=1000000,
          max_function_bytes=32 * 1024**2, examples_limit=5, output_prefix="pseudocode-quality"):
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,99}', output_prefix):
        raise ValueError('Output prefix must be a simple artifact basename')
    if min(max_seconds, max_bytes, max_functions, max_function_bytes) <= 0:
        raise ValueError('All scan bounds must be positive')
    if not 0 <= examples_limit <= 20:
        raise ValueError('Example count must be between 0 and 20')
    started = time.monotonic()
    db = sqlite3.connect(f'file:{OUT}/recovery-catalog.sqlite?mode=ro', uri=True)
    db.row_factory = sqlite3.Row
    passes = []
    for row in db.execute('SELECT pass,binary,index_path,index_sha256,summary_path,summary_json FROM passes ORDER BY pass'):
        index = ROOT / row['index_path']
        summary = ROOT / row['summary_path']
        if hashlib.sha256(index.read_bytes()).hexdigest() != row['index_sha256']:
            raise ValueError(f"Finalized pass index changed: {row['pass']}")
        if json.loads(summary.read_text()) != json.loads(row['summary_json']):
            raise ValueError(f"Finalized summary changed: {row['pass']}")
        passes.append({key: row[key] for key in ('pass', 'binary', 'index_path', 'index_sha256', 'summary_path')})
    selected_totals = dict(db.execute('SELECT binary,COUNT(DISTINCT address) FROM outputs WHERE status="ok" GROUP BY binary'))
    # This correlated query intentionally matches code.py's exact preference rule.
    query = '''SELECT o.* FROM functions f JOIN outputs o ON o.rowid=(
        SELECT rowid FROM outputs WHERE binary=f.binary AND address=f.address
        AND status="ok" ORDER BY priority DESC LIMIT 1)
        ORDER BY o.path,o.byte_start,o.binary,o.address'''
    counts = {binary: dict(selected_successful_functions=total, scanned_functions=0,
                          bytes_scanned=0, functions_with_any_diagnostic=0,
                          warning_comment_markers=0, categories={name: 0 for name in CATEGORIES})
              for binary, total in selected_totals.items()}
    examples = {binary: {name: [] for name in CATEGORIES} for binary in selected_totals}
    skipped, scanned_bytes, examined, stop_reason = [], 0, 0, None
    fd, temporary = tempfile.mkstemp(prefix='.pseudocode-quality-functions.', suffix='.tsv', dir=ROOT / 'evidence')
    table_path = ROOT / 'evidence' / (output_prefix + '-functions.tsv')
    try:
        with os.fdopen(fd, 'w', newline='') as table:
            writer = csv.writer(table, delimiter='\t')
            writer.writerow(['binary', 'address', 'pass', 'path', 'line', 'byte_start',
                             'byte_length', 'sha256', 'warning_markers', 'categories'])
            for relative, grouped in itertools.groupby(db.execute(query), key=lambda row: row['path']):
                path = (ROOT / relative).resolve()
                if not path.is_relative_to(OUT) or not path.is_file():
                    raise ValueError(f'Invalid finalized artifact path: {relative}')
                with path.open('rb') as stream:
                    stamp = file_stamp(os.fstat(stream.fileno()))
                    for row in grouped:
                        if time.monotonic() - started >= max_seconds:
                            stop_reason = 'wall-time bound'; break
                        if examined >= max_functions:
                            stop_reason = 'function-count bound'; break
                        examined += 1
                        binary, address = row['binary'], row['address']
                        size, start = row['byte_length'], row['byte_start']
                        if size > max_function_bytes:
                            skipped.append(dict(binary=binary, address=f'{address:x}', reason='per-function byte bound', byte_length=size))
                            continue
                        if scanned_bytes + size > max_bytes:
                            stop_reason = 'total-byte bound'; break
                        if size <= 0 or start < 0 or start + size > stamp[2]:
                            raise ValueError(f'Invalid catalogue code range: {binary} {address:x}')
                        stream.seek(start)
                        data = stream.read(size)
                        if len(data) != size:
                            raise IOError(f'Truncated code artifact: {relative}')
                        if path.name.startswith('pseudocode-'):
                            marker = re.match(rb'/\* ARC RECOVERY: ([0-9a-f]+) \|', data[:80])
                            if not marker or int(marker[1], 16) != address:
                                raise ValueError(f'Code marker disagrees with catalogue: {binary} {address:x}')
                        found, markers = diagnostics(data)
                        digest = hashlib.sha256(data).hexdigest()
                        scanned_bytes += size
                        item = counts[binary]
                        item['scanned_functions'] += 1
                        item['bytes_scanned'] += size
                        item['warning_comment_markers'] += markers
                        item['functions_with_any_diagnostic'] += bool(found)
                        for category in found:
                            item['categories'][category] += 1
                            if len(examples[binary][category]) < examples_limit:
                                examples[binary][category].append(dict(address=f'{address:x}', pass_name=row['pass'],
                                    path=relative, line=row['line'], byte_start=start, byte_length=size, sha256=digest))
                        if found:
                            writer.writerow([binary, f'{address:x}', row['pass'], relative, row['line'],
                                             start, size, digest, markers, ','.join(sorted(found))])
                    if file_stamp(os.fstat(stream.fileno())) != stamp:
                        raise ValueError(f'Finalized artifact changed during scan: {relative}')
                if stop_reason:
                    break
            table.flush()
            os.fsync(table.fileno())
        os.replace(temporary, table_path)
    finally:
        db.close()
        if os.path.exists(temporary):
            os.unlink(temporary)
    for binary, item in counts.items():
        item['not_scanned_functions'] = item['selected_successful_functions'] - item['scanned_functions']
        item['all_selected_outputs_scanned'] = not item['not_scanned_functions']
    report = dict(schema_version=1, generated_utc=datetime.now(timezone.utc).isoformat(),
                  scope='One highest-priority finalized successful C output per binary/address in the captured catalogue.',
                  interpretation='Text-derived decompiler diagnostics, not correctness scores. Categories overlap. No warning does not imply correctness; warnings can describe valid optimization or intentional traps.',
                  selection_rule='Exact code.py query: status=ok, ORDER BY priority DESC LIMIT 1 for each binary/address.',
                  finalized_catalogue_passes=passes, binaries=counts, examples=examples,
                  category_descriptions=DESCRIPTIONS,
                  pattern_rules={name: pattern.decode() for name, pattern in COMMENT_RULES.items()},
                  excluded_lexical_regions='String and character literals are excluded. Warning categories search WARNING comments; placeholder categories search remaining code.',
                  limits=dict(wall_seconds=max_seconds, total_bytes=max_bytes, functions=max_functions,
                              per_function_bytes=max_function_bytes, examples_per_binary_category=examples_limit),
                  elapsed_seconds=round(time.monotonic()-started, 3), stop_reason=stop_reason,
                  skipped_functions=skipped,
                  complete_for_catalogue=all(item['all_selected_outputs_scanned'] for item in counts.values()),
                  diagnostic_index=dict(path=str(table_path.relative_to(ROOT)), sha256=hashlib.sha256(table_path.read_bytes()).hexdigest()),
                  caveats=['This audit does not execute or compile decompiled code.',
                           'A successful export can still contain inaccurate types, missing logic, or placeholders.',
                           'The recognized text patterns are not an exhaustive list of decompiler defects.',
                           'No source snippets, original string literals, or decompiler comment bodies are retained in this report.',
                           'Newly finalized exports outside this catalogue snapshot require a fresh audit.'])
    json_path = ROOT / 'evidence' / (output_prefix + '.json')
    atomic_json(json_path, report)
    lines = ['# Pseudocode diagnostic audit', '',
             'These are text-derived diagnostic counts, not correctness scores. Each function contributes at most once per category. Categories overlap, and an absence of warnings does not establish correctness.', '',
             '| Binary | Selected unique outputs | Audited | Functions with any recognized diagnostic | Not audited |',
             '|---|---:|---:|---:|---:|']
    for binary, item in counts.items():
        lines.append(f"| {binary} | {item['selected_successful_functions']:,} | {item['scanned_functions']:,} | {item['functions_with_any_diagnostic']:,} | {item['not_scanned_functions']:,} |")
    lines.extend(['', '| Category | Arc | ArcCore |', '|---|---:|---:|'])
    for category in CATEGORIES:
        lines.append(f"| {category} | {counts.get('Arc', {}).get('categories', {}).get(category, 0):,} | {counts.get('ArcCore', {}).get('categories', {}).get(category, 0):,} |")
    lines.extend(['', 'The audit uses the same highest-priority output selection as `scripts/code.py`, verifies finalized index/summary provenance, and excludes C string/character literals from matching. Examples contain only addresses, file locations, and SHA256 hashes. No original source excerpts or private string literals are included.', '',
                  f"The scan {'covered all selected outputs' if report['complete_for_catalogue'] else 'was incomplete'} in its captured catalogue. Stop reason: {stop_reason or 'none'}. Elapsed: {report['elapsed_seconds']} seconds.", '',
                  f"[Machine-readable audit]({json_path}) · [Flagged address index]({table_path})", '',
                  'A high function-export percentage measures output availability. These diagnostics identify areas for investigation; they do not turn pseudocode into original or buildable source.', '',
                  'Generated ' + report['generated_utc'] + '.'])
    atomic_text(ROOT / 'reports' / (output_prefix + '.md'), '\n'.join(lines) + '\n')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--max-seconds', type=float, default=120)
    parser.add_argument('--max-mib', type=int, default=2048)
    parser.add_argument('--max-functions', type=int, default=1000000)
    parser.add_argument('--max-function-mib', type=int, default=32)
    parser.add_argument('--examples', type=int, default=5)
    parser.add_argument('--prefix', default='pseudocode-quality', help='Artifact basename; use a distinct value to retain a separate audit checkpoint')
    args = parser.parse_args()
    report = audit(args.max_seconds, args.max_mib * 1024**2, args.max_functions,
                   args.max_function_mib * 1024**2, args.examples, args.prefix)
    print(json.dumps(dict(complete_for_catalogue=report['complete_for_catalogue'],
                          binaries=report['binaries'], elapsed_seconds=report['elapsed_seconds'],
                          stop_reason=report['stop_reason']), indent=2))


if __name__ == '__main__':
    main()
