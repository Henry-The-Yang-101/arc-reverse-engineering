#!/usr/bin/env python3
"""Validate finalized export artifacts, not completeness of original-source recovery.

Zero remaining linker entries is audited separately by coverage.py. Passing
these checks certifies catalogue/address consistency, not decompiler semantics.
"""
import hashlib
import itertools
import json
import re
import sqlite3
import subprocess
import sys

from catalog import ROOT, OUT, atomic_json, discover_passes, metadata_accessor_labels, rows
from coverage import audit


def main():
    db = sqlite3.connect(f'file:{OUT}/recovery-catalog.sqlite?mode=ro', uri=True)
    assert db.execute('PRAGMA integrity_check').fetchone()[0] == 'ok'
    finalized = {p['name']: p for p in discover_passes()}
    catalogued = {row[0] for row in db.execute('SELECT pass FROM passes')}
    assert set(finalized) == catalogued, 'Catalogue is stale relative to finalized passes; rebuild it.'
    for pass_name, index_path, digest, summary_json, record_count, ok_count, unique in db.execute(
            'SELECT pass,index_path,index_sha256,summary_json,records,successful_records,unique_addresses FROM passes'):
        path = ROOT / index_path
        assert hashlib.sha256(path.read_bytes()).hexdigest() == digest, f'Index changed: {pass_name}'
        assert json.loads(summary_json) == finalized[pass_name]['summary'], f'Summary changed: {pass_name}'
        source = list(rows(path))
        assert len(source) == record_count
        assert sum(row['status'] == 'ok' for row in source) == ok_count
        assert len({int(row['address'], 16) for row in source}) == unique
        catalog_records = db.execute('SELECT COUNT(*) FROM outputs WHERE pass=?', (pass_name,)).fetchone()[0]
        assert catalog_records == unique
    for path, digest, entries in db.execute('SELECT path,sha256,entries FROM inventories'):
        file = ROOT / path
        assert hashlib.sha256(file.read_bytes()).hexdigest() == digest, f'Inventory changed: {path}'
        assert sum(1 for _ in rows(file)) == entries
    # Read one chunk at a time so total corpus size does not dictate peak memory.
    query = 'SELECT binary,address,path,line,byte_start,byte_length FROM outputs WHERE status="ok" ORDER BY path,byte_start'
    checked, bulk_files, successful_records, individual_files = 0, 0, 0, 0
    for rel, entries in itertools.groupby(db.execute(query), key=lambda row: row[2]):
        path = (ROOT / rel).resolve()
        assert path.is_relative_to(OUT) and path.is_file(), rel
        data = path.read_bytes()
        previous, expected_line = 0, 1
        is_chunk = path.name.startswith('pseudocode-')
        bulk_files += is_chunk
        individual_files += not is_chunk
        for binary, address, _, line, start, size in entries:
            successful_records += 1
            assert 0 <= start < start + size <= len(data), (rel, address, start, size)
            if is_chunk:
                marker = re.match(rb'/\* ARC RECOVERY: ([0-9a-f]+) \|', data[start:start + 80])
                assert marker and int(marker[1], 16) == address, (rel, address, start)
                expected_line += data.count(b'\n', previous, start)
                assert expected_line == line, (rel, address, line, expected_line)
                previous = start
                checked += 1
            else:
                assert start == 0 and len(data) == size and line == 1
    accessor_aliases, accessor_stats = metadata_accessor_labels()
    expected_accessor_labels = {(address, label) for address, labels in accessor_aliases.items() for label in labels}
    catalogue_accessor_labels = set(db.execute('SELECT address,label FROM labels WHERE binary="Arc" AND kind="swift_metadata_accessor"'))
    assert expected_accessor_labels == catalogue_accessor_labels
    expected_tsv = ''.join(f'{address:x}\t' + ' | '.join(sorted(labels)) + '\n'
                           for address, labels in sorted(accessor_aliases.items()))
    assert (ROOT / 'evidence/type-accessor-labels.tsv').read_text() == expected_tsv
    coverage, _ = audit(db)
    starts = {int(s, 16) for s in (OUT / 'Arc/function-starts.txt').read_text().splitlines()}
    witnesses = json.loads((OUT / 'swift-deep/witnesses.json').read_text())
    verified = {int(w['implementation'], 16) for w in witnesses if w['is_function_start']}
    assert verified <= starts
    declared = json.loads((OUT / 'swift-deep/summary.json').read_text())
    assert len(verified) == declared['unique_witness_functions'], 'Witness index/summary mismatch'
    exported = {row[0] for row in db.execute('SELECT DISTINCT address FROM outputs WHERE binary="Arc" AND status="ok"')}
    core_records, instructions, core_passes = 0, 0, []
    # Validate bounded assembly only where the finalized pass supplies it.
    for p in finalized.values():
        if p['binary'] != 'ArcCore':
            continue
        checked_pass = False
        for row in rows(p['index']):
            if not row.get('disassembly_end_exclusive'):
                continue
            address, end = int(row['address'], 16), int(row['disassembly_end_exclusive'], 16)
            assembly = p['folder'] / (row['address'] + '.asm')
            if row['status'] != 'ok' and not assembly.is_file():
                continue
            lines = assembly.read_text().splitlines()
            assert lines, str(assembly)
            for line in lines:
                assert address <= int(line.split('\t')[0], 16) < end
            instructions += len(lines)
            core_records += 1
            checked_pass = True
        if checked_pass:
            core_passes.append(p['name'])
    # Retain a specific known regression without presenting it as corpus proof.
    core_regression = OUT / 'ArcCore/bridge-code-final/04194e90.c'
    regression = 'not available'
    if core_regression.is_file():
        js = core_regression.read_text()
        assert '0x419518c' not in js and '0x4195284' not in js
        assert '___stack_chk_fail();' in js
        regression = 'passed for ArcWebContents executeJavascript known sample only'
    # Select lookups from actual successful records, including each binary.
    samples = []
    for binary in ('Arc', 'ArcCore'):
        first = db.execute('SELECT address FROM outputs WHERE binary=? AND status="ok" ORDER BY address LIMIT 1', (binary,)).fetchone()
        best = db.execute('SELECT address FROM outputs WHERE binary=? AND status="ok" ORDER BY priority DESC,address LIMIT 1', (binary,)).fetchone()
        samples.extend((binary, row[0]) for row in (first, best) if row)
    samples = sorted(set(samples))
    query_samples = [(binary, address, f'0x{address:x}') for binary, address in samples]
    # Preserve the established unprefixed main-address lookup as well.
    query_samples.extend((binary, address, f'{address:x}') for binary, address in samples if binary == 'Arc')
    for binary, address, query_text in query_samples:
        result = subprocess.run([sys.executable, str(ROOT / 'scripts/code.py'), query_text, '--binary', binary, '--show'], capture_output=True, text=True, timeout=10, check=True)
        assert 'pseudocode' in result.stdout.lower()
        assert f'0x{address:x}' in result.stdout
    report = dict(sqlite_integrity='ok', finalized_passes_checked=sorted(catalogued),
                  successful_output_records=successful_records,
                  bulk_function_byte_ranges_and_lines_checked=checked,
                  unique_bulk_files=bulk_files, individual_code_files=individual_files,
                  swift_metadata_accessors_validated=accessor_stats,
                  witness_addresses_validated=len(verified), witness_pseudocode_coverage=len(verified & exported),
                  witness_without_pseudocode=[f'{a:x}' for a in sorted(verified - exported)],
                  core_bounded_assembly_passes=core_passes,
                  core_method_records_checked=core_records, core_instruction_rows_checked=instructions,
                  core_noreturn_regression=regression, code_lookup_checks=len(query_samples),
                  code_lookup_queries=[dict(binary=binary, query=query) for binary, _, query in query_samples],
                  core_metadata_entry_coverage=coverage['ArcCore'].get('metadata_entry_coverage'),
                  main_linker_pseudocode_coverage_percent=coverage['Arc']['pseudocode_entry_coverage_percent'],
                  main_linker_entries_remaining=coverage['Arc']['remaining_linker_entries'],
                  all_main_linker_entries_have_pseudocode=coverage['Arc']['all_linker_entries_have_pseudocode'],
                  original_source_recovery_complete=False,
                  interpretation='Artifact/address consistency checks only. Successful exports may contain decompiler warnings or incorrect types/control flow; this validation does not prove original source or buildability.')
    atomic_json(ROOT / 'evidence/coverage-validation.json', report)
    db.close()
    print(json.dumps({key: value for key, value in report.items() if key != 'witness_without_pseudocode'}, indent=2))


if __name__ == '__main__':
    main()
