#!/usr/bin/env python3
"""Bounded, static LLVM/CFG validation of ArcCore discovery candidates.

No Ghidra project is opened. Calls, frame patterns, and a closed local graph
support entry discovery but do not prove original source-function boundaries.
"""
from pathlib import Path
import argparse
import bisect
import collections
import concurrent.futures
import csv
import hashlib
import json
import re
import struct
import subprocess
import time

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT/'recovered/ArcCore'
IMAGE = ROOT/'working/ArcCore.arm64'
LO, HI = 0x4000, 0xc0a6f74
REUSE_EVIDENCE = False
IMAGE_BYTES = None


def tsv(path, headers, rows):
    with path.open('w') as stream:
        writer = csv.writer(stream, delimiter='\t')
        if headers:
            writer.writerow(headers)
        writer.writerows(rows)


def dump(start, end, dest):
    if REUSE_EVIDENCE and dest.exists():
        output = dest.read_text()
    else:
        result = subprocess.run(['xcrun', 'llvm-objdump', '--disassemble',
            f'--start-address={hex(start)}', f'--stop-address={hex(end)}', str(IMAGE)],
            capture_output=True, text=True, timeout=15, check=True)
        output = result.stdout
        dest.write_text(output)
    instructions = {}
    for match in re.finditer(r'^\s*([0-9a-f]+):\s+([0-9a-f]{8})\s+(.+)$', output, re.M):
        address, word, text = match.groups()
        text = text.strip()
        mnemonic = text.split()[0]
        address, word = int(address, 16), int(word, 16)
        if not start <= address < end or struct.unpack_from('<I', IMAGE_BYTES, address)[0] != word:
            raise ValueError('Disassembly evidence disagrees with requested range or copied image')
        instructions[address] = {'word': word, 'text': text, 'mnemonic': mnemonic}
    return instructions


def branch_target(instruction):
    values = re.findall(r'0x([0-9a-f]+)', instruction['text'].split('<')[0])
    return int(values[-1], 16) if values else None


def walk(entry, instructions, entry_boundaries=None):
    pending = [entry]
    visited, returns, outside, indirect, invalid, calls = set(), set(), set(), set(), set(), set()
    while pending:
        address = pending.pop()
        if address in visited:
            continue
        if entry_boundaries is not None and address != entry and address in entry_boundaries:
            outside.add(address)
            continue
        if address not in instructions:
            outside.add(address)
            continue
        visited.add(address)
        row = instructions[address]
        op = row['mnemonic']
        if op.startswith('.') or op in ['<unknown>', 'udf', 'brk', 'hlt']:
            invalid.add(address)
        elif op in ['ret', 'retaa', 'retab']:
            returns.add(address)
        elif op in ['br', 'braa', 'brab', 'braaz', 'brabz', 'eret', 'eretaa', 'eretab']:
            indirect.add(address)
        elif op == 'b':
            target = branch_target(row)
            if target is None:
                invalid.add(address)
            else:
                pending.append(target)
        elif op.startswith('b.') or op in ['cbz', 'cbnz', 'tbz', 'tbnz']:
            target = branch_target(row)
            if target is None:
                invalid.add(address)
            else:
                pending += [target, address+4]
        else:
            if op == 'bl' or op.startswith('blr'):
                calls.add(address)
            pending.append(address+4)
    return {'reachable': sorted(visited), 'returns': sorted(returns),
            'outside_window': sorted(outside), 'indirect_exits': sorted(indirect),
            'invalid_or_trap': sorted(invalid), 'calls': sorted(calls),
            'closed_return_graph': bool(returns) and not (outside or indirect or invalid)}


def cluster_evidence(evidence_dir):
    initialization = dump(0x8cef374, 0x8cef430, evidence_dir/'dispatch-initializer.asm')
    cluster = dump(0x3da5c70, 0x3da7768, evidence_dir/'usdot-cluster.asm')
    values, rows = {}, []
    for address, instruction in sorted(initialization.items()):
        text = instruction['text'].split('<')[0].split(';')[0].strip()
        match = re.fullmatch(r'adrp\s+x(\d+),\s+0x([0-9a-f]+)', text)
        if match:
            values[int(match[1])] = {'value': int(match[2], 16), 'adrp': address}
            continue
        match = re.fullmatch(r'add\s+x(\d+),\s+x(\d+),\s+#0x([0-9a-f]+)', text)
        if match:
            source = values.get(int(match[2]))
            if source:
                values[int(match[1])] = {**source, 'value': source['value']+int(match[3], 16), 'add': address}
            continue
        match = re.fullmatch(r'(stp|str)\s+x(\d+),(?:\s+x(\d+),)?\s+\[x0(?:,\s+#0x([0-9a-f]+))?\]', text)
        if match:
            slot = int(match[4] or '0', 16)
            for i, reg in enumerate([int(v) for v in [match[2], match[3]] if v is not None]):
                value = values.get(reg)
                if value and 0x3da5c78 <= value['value'] <= 0x3da68e0:
                    rows.append({'entry': value['value'], 'object_slot': slot+8*i,
                                 'adrp': value['adrp'], 'add': value.get('add'), 'store': address})
    usdot = {a for a, ins in cluster.items() if ins['word'] & 0xbfc0f400 == 0x0f80f000}
    for row in rows:
        entry = row['entry']
        proof = walk(entry, cluster)
        third = cluster.get(entry+8)
        row['wrapper_is_two_movs_then_branch'] = (cluster[entry]['mnemonic'] == 'mov' and
            cluster[entry+4]['mnemonic'] == 'mov' and third is not None and third['mnemonic'] == 'b')
        row['shared_branch_destination'] = branch_target(third) if third and third['mnemonic'] == 'b' else entry+8
        row['wrapper_analysis_end'] = entry+12 if row['wrapper_is_two_movs_then_branch'] else entry+8
        row['shared_code_transfer'] = 'branch' if row['wrapper_is_two_movs_then_branch'] else 'fallthrough_after_two_movs'
        if not row['wrapper_is_two_movs_then_branch']:
            assert cluster[entry]['mnemonic'] == 'mov' and cluster[entry+4]['mnemonic'] == 'mov'
        row['reachable_usdot_sites'] = sorted(set(proof['reachable']) & usdot)
        row['graph'] = proof
    (evidence_dir/'dispatch-entry-proof.json').write_text(json.dumps(rows, indent=2)+'\n')
    helpers, pending_calls = {}, set()
    for row in rows:
        pending_calls.update(row['graph']['calls'])
    helper_callers = collections.defaultdict(set)
    while pending_calls:
        callsite = pending_calls.pop()
        callee = branch_target(cluster[callsite])
        if callee not in cluster:
            continue
        helper_callers[callee].add(callsite)
        if callee not in helpers:
            graph = walk(callee, cluster)
            helpers[callee] = {'entry': callee, 'graph': graph,
                'reachable_usdot_sites': sorted(set(graph['reachable']) & usdot)}
            pending_calls.update(graph['calls'])
    for entry, row in helpers.items():
        row['callers_reachable_from_dispatch'] = sorted(helper_callers[entry])
    (evidence_dir/'dispatch-helper-proof.json').write_text(json.dumps(list(helpers.values()), indent=2)+'\n')
    return rows, list(helpers.values()), usdot


def main():
    global REUSE_EVIDENCE, IMAGE_BYTES
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--limit', type=int, default=2048)
    parser.add_argument('--window-bytes', type=int, default=1024)
    parser.add_argument('--deadline-seconds', type=int, default=240)
    parser.add_argument('--reuse-evidence', action='store_true', help='Reuse saved LLVM output, checking every instruction word against the copied image')
    args = parser.parse_args()
    if not 1 <= args.limit <= 20000 or not 128 <= args.window_bytes <= 16384:
        raise ValueError('Out-of-bounds batch size')
    evidence_dir = OUT/'candidates-evidence'
    evidence_dir.mkdir(exist_ok=True)
    llvm_dir = evidence_dir/'llvm'
    llvm_dir.mkdir(exist_ok=True)
    binary = IMAGE.read_bytes()
    inventory_digest = json.loads((OUT/'function-inventory-summary.json').read_text())['sha256']
    if hashlib.sha256(binary).hexdigest() != inventory_digest:
        raise ValueError('Copied image differs from the metadata inventory')
    IMAGE_BYTES = binary
    REUSE_EVIDENCE = args.reuse_evidence
    metadata = list(csv.DictReader((OUT/'function-inventory.tsv').open(), delimiter='\t'))
    meta_starts = [int(r['start'], 16) for r in metadata]
    candidates = list(csv.DictReader((OUT/'function-inventory-bl-validation-candidates.tsv').open(), delimiter='\t'))
    entry_boundaries = set(meta_starts) | {int(r['start'], 16) for r in candidates}
    fdes = json.loads((OUT/'function-inventory-fdes.json').read_text())
    eligible, screened = [], []
    for row in candidates:
        address = int(row['start'], 16)
        words = struct.unpack_from('<8I', binary, address)
        frame = any(w & 0xffc07fff in [0xa9807bfd, 0xa9007bfd] for w in words)
        stack = words[0] & 0xffc003ff == 0xd10003ff or words[0] & 0xffc00000 == 0xa9800000
        short_ret = 0xd65f03c0 in words
        refs = int(row['references_outside_declared_data'])
        source = 'frame_and_multiple_calls' if frame and stack and refs >= 2 else 'short_return_and_multiple_calls' if short_ret and refs >= 2 else 'unvalidated_call_target'
        screened.append([row['start'], refs, source, row['example_call_instruction']])
        if source != 'unvalidated_call_target':
            eligible.append({**row, 'address': address, 'seed_evidence': source, 'references': refs})
    eligible.sort(key=lambda r: (-r['references'], r['address']))
    selected = eligible[:args.limit]
    tsv(OUT/'candidates-screened.tsv', ['address', 'linear_call_references', 'byte_pattern_screen_only', 'example_callsite'], screened)
    cluster_rows, cluster_helpers, usdot_sites = cluster_evidence(evidence_dir)
    start_time = time.monotonic()

    def validate(row):
        address = row['address']
        ins = dump(address, min(address+args.window_bytes, HI), llvm_dir/f'{address:x}.asm')
        proof = walk(address, ins, entry_boundaries)
        callsite = int(row['example_call_instruction'], 16)
        call = dump(callsite, callsite+4, llvm_dir/f'{address:x}-caller.asm').get(callsite)
        caller_valid = call is not None and call['mnemonic'] == 'bl' and branch_target(call) == address
        index = bisect.bisect_right(meta_starts, callsite)-1
        meta = metadata[index] if index >= 0 and callsite < int(metadata[index]['analysis_end_exclusive'], 16) else None
        status = 'supported_entry_closed_local_graph' if caller_valid and proof['closed_return_graph'] else 'supported_entry_partial_graph' if caller_valid and proof['reachable'] and not proof['invalid_or_trap'] else 'needs_review'
        interior_fde = next((r for r in fdes if r['start'] < address < r['end']), None)
        if interior_fde:
            status = 'needs_review_inside_explicit_fde'
        return {'address': address, 'status': status, 'seed_evidence': row['seed_evidence'],
                'linear_call_references': row['references'], 'llvm_verified_example_callsite': callsite if caller_valid else None,
                'caller_inside_metadata_analysis_bound': meta['start'] if meta else None,
                'inside_explicit_fde': interior_fde,
                'analysis_end_exclusive': max(proof['reachable'])+4 if proof['reachable'] else address+4,
                'graph': proof}

    results, failures = [], []
    # At most two LLVM processes run concurrently; each has its own timeout.
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        iterator = iter(selected)
        pending = {pool.submit(validate, row): row for row in [next(iterator, None), next(iterator, None)] if row}
        while pending:
            done, _ = concurrent.futures.wait(pending, return_when=concurrent.futures.FIRST_COMPLETED)
            for future in done:
                row = pending.pop(future)
                try:
                    results.append(future.result())
                except Exception as error:
                    failures.append({'address': row['start'], 'error': str(error)})
                if time.monotonic()-start_time < args.deadline_seconds:
                    next_row = next(iterator, None)
                    if next_row:
                        pending[pool.submit(validate, next_row)] = next_row
            if (len(results)+len(failures)) % 256 == 0:
                print('Validated', len(results), 'failed', len(failures), flush=True)
    results.sort(key=lambda r: r['address'])
    (OUT/'candidates-validation.json').write_text(json.dumps(results, indent=2)+'\n')
    (OUT/'candidates-errors.json').write_text(json.dumps(failures, indent=2)+'\n')
    tsv(OUT/'candidates-validated.tsv', ['address', 'status', 'entry_evidence', 'call_references', 'verified_callsite', 'analysis_end_exclusive', 'reachable_instructions', 'returns', 'outside_window', 'indirect_exits'],
        [(f"{r['address']:x}", r['status'], r['seed_evidence'], r['linear_call_references'],
          f"{r['llvm_verified_example_callsite']:x}" if r['llvm_verified_example_callsite'] else '',
          f"{r['analysis_end_exclusive']:x}", len(r['graph']['reachable']), len(r['graph']['returns']),
          len(r['graph']['outside_window']), len(r['graph']['indirect_exits'])) for r in results])
    accepted = [r for r in results if r['status'] == 'supported_entry_closed_local_graph']
    tsv(OUT/'candidates-next-targets.tsv', None,
        [(f"{r['address']:x}", f"{r['analysis_end_exclusive']:x}", f"candidate_{r['address']:x}") for r in accepted])
    tsv(OUT/'candidates-usdot-dispatch.tsv', ['entry', 'x0_object_slot', 'adrp', 'add', 'store', 'shared_branch_destination', 'reachable_usdot_sites', 'out_of_window_edges'],
        [(f"{r['entry']:x}", f"{r['object_slot']:x}", f"{r['adrp']:x}", f"{r['add']:x}", f"{r['store']:x}",
          f"{r['shared_branch_destination']:x}", len(r['reachable_usdot_sites']), len(r['graph']['outside_window'])) for r in cluster_rows])
    tsv(OUT/'candidates-dispatch-wrapper-targets.tsv', None,
        [(f"{r['entry']:x}", f"{r['wrapper_analysis_end']:x}", f"dispatch_slot_{r['object_slot']:x}_{r['shared_code_transfer']}_shared_{r['shared_branch_destination']:x}") for r in sorted(cluster_rows, key=lambda r:r['entry'])])
    shared = sorted({r['shared_branch_destination'] for r in cluster_rows})
    tsv(OUT/'candidates-dispatch-shared-targets.tsv', None,
        [(f'{entry:x}', f'{0x3da6880 if entry == 0x3da5ce0 else 0x3da7768:x}', 'shared_assembly_body_not_unique_source_function') for entry in shared])
    tsv(OUT/'candidates-dispatch-helper-targets.tsv', None,
        [(f"{r['entry']:x}", f"{max(r['graph']['reachable'])+4:x}", f"helper_called_from_dispatch_{r['entry']:x}") for r in sorted(cluster_helpers, key=lambda r:r['entry']) if r['graph']['closed_return_graph']])
    combined = {}
    for row in accepted:
        combined[row['address']] = {'start': row['address'], 'end': row['analysis_end_exclusive'],
            'label': f"llvm_supported_call_entry_{row['address']:x}",
            'evidence': row['seed_evidence'], 'confidence': row['status'],
            'proof': 'candidates-validation.json'}
    for row in cluster_rows:
        combined[row['entry']] = {'start': row['entry'], 'end': row['wrapper_analysis_end'],
            'label': f"dispatch_slot_{row['object_slot']:x}_shared_{row['shared_branch_destination']:x}",
            'evidence': 'address_materialized_and_stored_in_dispatch_table',
            'confidence': 'supported_wrapper_entry_shared_code_outside_bound',
            'proof': 'candidates-evidence/dispatch-entry-proof.json'}
    for row in cluster_helpers:
        if row['graph']['closed_return_graph']:
            combined[row['entry']] = {'start': row['entry'], 'end': max(row['graph']['reachable'])+4,
                'label': f"helper_called_from_dispatch_{row['entry']:x}",
                'evidence': 'direct_calls_reachable_from_dispatch_entries',
                'confidence': 'supported_helper_entry_closed_local_graph',
                'proof': 'candidates-evidence/dispatch-helper-proof.json'}
    combined = sorted(combined.values(), key=lambda r:r['start'])
    if any(a['end'] > b['start'] for a,b in zip(combined, combined[1:])):
        raise ValueError('Combined definition bounds overlap; preserve separate queues')
    tsv(OUT/'candidates-combined-next-targets.tsv', None,
        [(f"{r['start']:x}", f"{r['end']:x}", r['label']) for r in combined])
    tsv(OUT/'candidates-combined-provenance.tsv', ['start', 'analysis_end_exclusive', 'label', 'entry_evidence', 'confidence', 'proof_file'],
        [(f"{r['start']:x}", f"{r['end']:x}", r['label'], r['evidence'], r['confidence'], r['proof']) for r in combined])
    summary = {'binary_sha256': hashlib.sha256(binary).hexdigest(), 'linear_candidates': len(candidates),
        'screened_candidate_categories': dict(collections.Counter(r[2] for r in screened)),
        'selected_for_this_batch': len(selected), 'llvm_validated': len(results), 'tool_failures': len(failures),
        'unprocessed_this_batch': len(selected)-len(results)-len(failures),
        'status_counts': dict(collections.Counter(r['status'] for r in results)), 'next_definition_candidates': len(accepted),
        'window_bytes': args.window_bytes, 'deadline_seconds': args.deadline_seconds,
        'dispatch_table_entrypoints': len(cluster_rows), 'cluster_usdot_sites': len(usdot_sites),
        'usdot_sites_reachable_from_dispatch_entries': len({a for r in cluster_rows for a in r['reachable_usdot_sites']}),
        'dispatch_helpers': len(cluster_helpers),
        'dispatch_helpers_with_closed_graphs': sum(r['graph']['closed_return_graph'] for r in cluster_helpers),
        'usdot_sites_reachable_including_helpers': len({a for r in cluster_rows+cluster_helpers for a in r['reachable_usdot_sites']}),
        'combined_nonoverlapping_definition_targets': len(combined),
        'shared_body_ranges_excluded_from_combined_queue': len(shared),
        'limitations': ['Confidence classes describe supported executable entries, not confirmed original source functions.',
            'No LC_DATA_IN_CODE exists; LLVM can decode embedded data, so decoding alone is insufficient.',
            'Incoming BL examples are independently decoded but caller reachability is not proven.',
            'Only direct local control flow is followed; calls are assumed to return and indirect exits remain unresolved.',
            'Generic candidate graphs stop before other known metadata entries or linear BL targets; FDE-interior starts need review.',
            'Closed local graphs are a conservative next queue, not complete runtime behavior or exact source function extent.',
            'Dispatch entrypoints share code; their bodies cannot all be assigned disjoint native source functions.']}
    (OUT/'candidates-summary.json').write_text(json.dumps(summary, indent=2)+'\n')
    print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    main()
