#!/usr/bin/env python3
"""Audit exact-entry pseudocode coverage; never equate it with source recovery.

The main denominator is reparsed from the copied Mach-O LC_FUNCTION_STARTS.
ArcCore has no such denominator in this build, so its total coverage stays
unknown. The latest finalized Ghidra inventory is evidence of definitions at
that inventory snapshot, not proof of current in-memory project state.
"""
import argparse
import csv
import hashlib
import json
import sqlite3
import struct

from catalog import ROOT, OUT, atomic_json


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def function_starts(binary):
    path = ROOT / 'working' / f'{binary}.arm64'
    data = path.read_bytes()
    if len(data) < 32 or struct.unpack_from('<I', data)[0] != 0xfeedfacf:
        raise ValueError(f'Expected thin little-endian Mach-O: {path}')
    ncmds, command_bytes = struct.unpack_from('<II', data, 16)
    position, text_base, executable, commands = 32, None, [], []
    for _ in range(ncmds):
        if position + 8 > len(data):
            raise ValueError('Truncated load command')
        command, size = struct.unpack_from('<II', data, position)
        if size < 8 or position + size > min(len(data), 32 + command_bytes):
            raise ValueError('Invalid load command extent')
        if command == 0x19:
            if size < 72:
                raise ValueError('Truncated LC_SEGMENT_64')
            name = data[position + 8:position + 24].split(b'\0')[0]
            vmaddr, vmsize = struct.unpack_from('<QQ', data, position + 24)
            initprot = struct.unpack_from('<I', data, position + 60)[0]
            if name == b'__TEXT':
                text_base = vmaddr
            if initprot & 4:
                executable.append((vmaddr, vmaddr + vmsize))
        elif command == 0x26:
            if size < 16:
                raise ValueError('Truncated LC_FUNCTION_STARTS')
            offset, length = struct.unpack_from('<II', data, position + 8)
            commands.append(dict(load_command_offset=position, data_offset=offset, data_size=length))
        position += size
    if text_base is None:
        raise ValueError('Missing __TEXT segment')
    if len(commands) > 1:
        raise ValueError('Ambiguous multiple LC_FUNCTION_STARTS commands')
    starts = []
    for command in commands:
        at = command['data_offset']
        end = at + command['data_size']
        if end > len(data):
            raise ValueError('LC_FUNCTION_STARTS outside binary')
        address, terminated = text_base, False
        while at < end:
            value, shift = 0, 0
            while True:
                if at >= end or shift >= 64:
                    raise ValueError('Invalid/truncated function-start ULEB128')
                byte = data[at]
                at += 1
                value |= (byte & 127) << shift
                shift += 7
                if not byte & 128:
                    break
            if not value:
                terminated = True
                break
            address += value
            if address % 4 or not any(lo <= address < hi for lo, hi in executable):
                raise ValueError(f'Unaligned or non-executable function start: {address:x}')
            starts.append(address)
        if command['data_size'] and not terminated:
            raise ValueError('Unterminated LC_FUNCTION_STARTS')
    if len(starts) != len(set(starts)):
        raise ValueError('Duplicate LC_FUNCTION_STARTS entries')
    extracted = OUT / binary / 'function-starts.txt'
    cached = [int(line, 16) for line in extracted.read_text().splitlines() if line.strip()]
    if starts != cached:
        raise ValueError(f'{extracted}: existing entry list differs from binary')
    provenance = dict(binary=str(path.relative_to(ROOT)), binary_sha256=hashlib.sha256(data).hexdigest(),
                      binary_bytes=len(data), architecture='arm64', text_base=hex(text_base),
                      source='LC_FUNCTION_STARTS in preserved thin workspace binary',
                      load_commands=commands, extracted_list=str(extracted.relative_to(ROOT)),
                      extracted_list_sha256=sha256(extracted), extracted_list_matches_binary=True)
    return set(starts), provenance


def audit(db):
    result = dict(schema_version=1,
                  interpretation='Coverage of known function entry addresses with successful Ghidra pseudocode exports. This does not measure original-source recovery, compilation, semantic fidelity, or feature completeness.',
                  scope='Preserved ARM64 Arc and ArcCore copies; x86_64 slices, other executables, and source/build reconstruction are outside this denominator.',
                  finalized_passes=[row[0] for row in db.execute('SELECT pass FROM passes ORDER BY pass')])
    missing = {}
    for binary in ('Arc', 'ArcCore'):
        starts, provenance = function_starts(binary)
        successful = {row[0] for row in db.execute('SELECT DISTINCT address FROM outputs WHERE binary=? AND status="ok"', (binary,))}
        attempted = {row[0] for row in db.execute('SELECT DISTINCT address FROM outputs WHERE binary=?', (binary,))}
        failed = attempted - successful
        inventory = db.execute('SELECT path,sha256,mtime_ns,entries FROM inventories WHERE binary=? ORDER BY mtime_ns DESC,path DESC LIMIT 1', (binary,)).fetchone()
        snapshot_defined = {row[0] for row in db.execute('SELECT address FROM inventory_functions WHERE binary=? AND path=?', (binary, inventory[0]))} if inventory else set()
        # A completed export attempt also establishes a Ghidra function existed.
        evidenced_defined = snapshot_defined | attempted
        lack = starts - successful
        never_defined = lack - evidenced_defined
        defined_unexported = lack & (evidenced_defined - failed)
        failed_known = lack & failed
        assert never_defined.isdisjoint(defined_unexported)
        assert never_defined | defined_unexported | failed_known == lack
        item = dict(denominator=len(starts) if starts else None,
                    denominator_status='known linker-listed function entries' if starts else 'unknown: no nonempty LC_FUNCTION_STARTS',
                    provenance=provenance,
                    unique_successful_pseudocode_addresses=len(successful),
                    successful_linker_entries=len(starts & successful) if starts else None,
                    successful_addresses_outside_linker_list=len(successful - starts) if starts else None,
                    pseudocode_entry_coverage_percent=round(100 * len(starts & successful) / len(starts), 6) if starts else None,
                    all_linker_entries_have_pseudocode=not lack if starts else None,
                    original_source_reconstruction_complete=False,
                    remaining_linker_entries=len(lack) if starts else None,
                    failed_export_addresses_without_later_success=len(failed),
                    remaining_partitions=dict(failed_exports=len(failed_known),
                                              defined_without_successful_export=len(defined_unexported),
                                              absent_from_definition_evidence=len(never_defined)) if starts else None,
                    definition_evidence=dict(latest_finalized_inventory=dict(path=inventory[0], sha256=inventory[1], mtime_ns=inventory[2], entries=inventory[3], linker_entries_present=len(starts & snapshot_defined) if starts else None) if inventory else None,
                                             also_includes='Function addresses in all finalized export attempts.',
                                             caveat='Absence means absent from available saved inventories and export records; it does not inspect an open Ghidra project.'),
                    output_status_records={row[0]: row[1] for row in db.execute('SELECT status,COUNT(*) FROM outputs WHERE binary=? GROUP BY status', (binary,))})
        if binary == 'ArcCore':
            metadata_path = OUT / binary / 'function-inventory-targets.tsv'
            metadata_summary_path = OUT / binary / 'function-inventory-summary.json'
            if metadata_path.is_file() and metadata_summary_path.is_file():
                metadata_summary = json.loads(metadata_summary_path.read_text())
                if metadata_summary['sha256'] != provenance['binary_sha256']:
                    raise ValueError('ArcCore metadata inventory belongs to a different binary')
                metadata_starts = set()
                lo, hi = int(metadata_summary['text_start'], 16), int(metadata_summary['text_end'], 16)
                with metadata_path.open(newline='') as file:
                    for row in csv.reader(file, delimiter='\t'):
                        address, end = int(row[0], 16), int(row[1], 16)
                        if not lo <= address < end <= hi or address % 4:
                            raise ValueError(f'Invalid metadata analysis span: {row}')
                        if address in metadata_starts:
                            raise ValueError(f'Duplicate metadata entry: {address:x}')
                        metadata_starts.add(address)
                if len(metadata_starts) != metadata_summary['metadata_entry_addresses']:
                    raise ValueError('ArcCore metadata target list and summary disagree')
                item['metadata_entry_coverage'] = dict(
                    denominator=len(metadata_starts),
                    source='Distinct entry addresses identified from symbols, compact unwind, DWARF FDEs, ObjC methods and initializers.',
                    targets_path=str(metadata_path.relative_to(ROOT)), targets_sha256=sha256(metadata_path),
                    inventory_summary_path=str(metadata_summary_path.relative_to(ROOT)),
                    inventory_summary_sha256=sha256(metadata_summary_path),
                    binary_sha256=provenance['binary_sha256'],
                    successful_entries=len(metadata_starts & successful),
                    remaining_entries=len(metadata_starts - successful),
                    pseudocode_entry_coverage_percent=round(100 * len(metadata_starts & successful) / len(metadata_starts), 6) if metadata_starts else None,
                    failed_exports=len((metadata_starts - successful) & failed),
                    entries_in_latest_definition_inventory=len(metadata_starts & snapshot_defined),
                    all_metadata_entries_have_pseudocode=metadata_starts <= successful,
                    whole_engine_coverage_inferred=False,
                    lower_bound_caveat='This is an incomplete metadata-backed entry set, not a complete function denominator. Other internal entries are omitted, unwind ranges may combine functions, and FDEs may represent fragments. Its coverage percentage cannot be reported as whole-engine recovery.',
                    inventory_limitations=metadata_summary.get('limitations', []))
                missing.setdefault(binary, {})['metadata_entries_without_pseudocode'] = [f'{a:x}' for a in sorted(metadata_starts - successful)]
        result[binary] = item
        missing.setdefault(binary, {}).update(dict(failed_exports=[f'{a:x}' for a in sorted(failed_known)],
                               defined_without_successful_export=[f'{a:x}' for a in sorted(defined_unexported)],
                               absent_from_definition_evidence=[f'{a:x}' for a in sorted(never_defined)],
                               successful_addresses_outside_linker_list=[f'{a:x}' for a in sorted(successful - starts)] if starts else None))
    return result, missing


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--require-main-entries-complete', action='store_true',
                        help='Exit nonzero unless every main linker-listed entry has pseudocode; does not certify source recovery.')
    args = parser.parse_args()
    with sqlite3.connect(f'file:{OUT}/recovery-catalog.sqlite?mode=ro', uri=True) as db:
        report, missing = audit(db)
    atomic_json(OUT / 'coverage-summary.json', report)
    atomic_json(OUT / 'coverage-missing.json', missing)
    atomic_json(ROOT / 'evidence/coverage-audit.json', report)
    print(json.dumps({name: {key: value for key, value in report[name].items() if key not in ('provenance', 'definition_evidence')} for name in ('Arc', 'ArcCore')}, indent=2))
    if args.require_main_entries_complete and not report['Arc']['all_linker_entries_have_pseudocode']:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
