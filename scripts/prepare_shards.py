#!/usr/bin/env python3
"""Prepare disjoint export queues from known entries and finalized pass indexes.

This does not open Ghidra, copy a project, or launch an exporter. Only completed
passes discovered by catalog.discover_passes() contribute exclusions. Run after
active exporters stop: unfinished passes are deliberately absent from this
snapshot, and a later finalized pass can make these queues stale.
"""
import argparse
import csv
import hashlib
import io
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from catalog import ROOT, discover_passes


ADDRESS = re.compile(r'(?:0[xX])?[0-9a-fA-F]{1,16}')
PREFIX = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,99}')
DEFAULT_TARGETS = {
    'Arc': ROOT / 'recovered/Arc/function-starts.txt',
    'ArcCore': ROOT / 'recovered/ArcCore/function-inventory-targets.tsv',
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def address(value, context):
    if not ADDRESS.fullmatch(value):
        raise ValueError(f'Invalid hexadecimal address in {context}: {value!r}')
    return int(value, 16)


def target_entries(path):
    data = path.read_bytes()
    entries = set()
    for line_no, line in enumerate(data.decode('utf-8').splitlines(), 1):
        if not line.strip():
            continue
        entry = address(line.split('\t', 1)[0].strip(), f'{path}:{line_no}')
        if entry in entries:
            raise ValueError(f'Duplicate target entry 0x{entry:x} in {path}:{line_no}')
        entries.add(entry)
    if not entries:
        raise ValueError('Target entry list is empty; refusing a misleading empty export plan')
    return entries, data


def finalized_inputs(binary):
    passes = [p for p in discover_passes() if p['binary'] == binary]
    attempted, successful, records = set(), set(), []
    fingerprints = {}
    for p in passes:
        data = p['index'].read_bytes()
        summary_data = p['summary_path'].read_bytes()
        if json.loads(summary_data) != p['summary']:
            raise ValueError(f"Summary changed while reading {p['name']}")
        pass_attempted, pass_successful = set(), set()
        row_count, ok_count = 0, 0
        reader = csv.DictReader(io.StringIO(data.decode('utf-8')), delimiter='\t')
        if not reader.fieldnames or not {'address', 'status'} <= set(reader.fieldnames):
            raise ValueError(f"Incomplete output index: {p['index']}")
        for row in reader:
            entry = address(row['address'], str(p['index']))
            if not row['status']:
                raise ValueError(f"Empty export status in {p['index']}")
            pass_attempted.add(entry)
            row_count += 1
            if row['status'] == 'ok':
                pass_successful.add(entry)
                ok_count += 1
        if 'attempted' in p['summary'] and p['summary']['attempted'] != row_count:
            raise ValueError(f"Index and finalized summary attempt counts disagree: {p['name']}")
        if 'decompiled' in p['summary'] and p['summary']['decompiled'] != ok_count:
            raise ValueError(f"Index and finalized summary success counts disagree: {p['name']}")
        attempted |= pass_attempted
        successful |= pass_successful
        fingerprints[p['index']] = digest(data)
        fingerprints[p['summary_path']] = digest(summary_data)
        records.append(dict(name=p['name'], index=str(p['index'].relative_to(ROOT)),
                            index_sha256=digest(data), summary=str(p['summary_path'].relative_to(ROOT)),
                            summary_sha256=digest(summary_data), index_records=row_count,
                            unique_attempted_addresses=len(pass_attempted),
                            unique_successful_addresses=len(pass_successful)))
    return attempted, successful, records, fingerprints


def confirm_inputs(binary, targets_path, target_hash, passes, fingerprints):
    if digest(targets_path.read_bytes()) != target_hash:
        raise ValueError('Target list changed during shard preparation')
    discovered = {p['name'] for p in discover_passes() if p['binary'] == binary}
    if discovered != {p['name'] for p in passes}:
        raise ValueError('Finalized pass set changed during preparation; rerun after exporters stop')
    for path, expected in fingerprints.items():
        if digest(path.read_bytes()) != expected:
            raise ValueError(f'Finalized input changed during preparation: {path}')


def prepare(binary, targets_path, count, prefix, exclude_attempted=False):
    if not 1 <= count <= 256:
        raise ValueError('Shard count must be between 1 and 256')
    if not PREFIX.fullmatch(prefix):
        raise ValueError('Prefix must be a simple new basename, using letters, digits, dots, underscores or hyphens')
    targets_path = targets_path.resolve()
    if not targets_path.is_relative_to(ROOT) or not targets_path.is_file():
        raise ValueError('Target list must be a file inside the recovery workspace')
    evidence = ROOT / 'evidence'
    existing = sorted(evidence.glob(prefix + '-*'))
    if existing:
        raise FileExistsError(f'Refusing existing prefix artifacts: {existing[0]}')
    targets, target_data = target_entries(targets_path)
    attempted, successful, passes, fingerprints = finalized_inputs(binary)
    excluded = attempted if exclude_attempted else successful
    remaining = sorted(targets - excluded)
    shards = [remaining[index::count] for index in range(count)]
    shard_sets = [set(shard) for shard in shards]
    union = set().union(*shard_sets)
    if sum(map(len, shard_sets)) != len(union):
        raise AssertionError('Shards overlap')
    if union != targets - excluded:
        raise AssertionError('Shard union differs from the exact target complement')
    if union & excluded or union | (targets & excluded) != targets:
        raise AssertionError('Exclusion/complement identity failed')
    if max(map(len, shards)) - min(map(len, shards)) > 1:
        raise AssertionError('Round-robin shards are not balanced by entry count')
    target_hash = digest(target_data)
    confirm_inputs(binary, targets_path, target_hash, passes, fingerprints)
    manifest_path = evidence / f'{prefix}-manifest.json'
    created = []
    shard_records = []
    try:
        for index, shard in enumerate(shards, 1):
            path = evidence / f'{prefix}-shard-{index:03d}.txt'
            content = ''.join(f'{entry:x}\n' for entry in shard).encode('ascii')
            # Exclusive creation also closes the race after the prefix check.
            with path.open('xb') as file:
                created.append(path)
                file.write(content)
            actual = path.read_bytes()
            if actual != content:
                raise IOError(f'Shard failed read-back verification: {path}')
            shard_records.append(dict(index=index, path=str(path.relative_to(ROOT)),
                                      count=len(shard), sha256=digest(actual)))
        confirm_inputs(binary, targets_path, target_hash, passes, fingerprints)
        manifest = dict(
            schema_version=1, created_utc=datetime.now(timezone.utc).isoformat(),
            binary=binary, prefix=prefix, shard_count=count,
            target_source=dict(path=str(targets_path.relative_to(ROOT)), sha256=target_hash,
                               unique_entry_count=len(targets)),
            exclusion_policy='all previously attempted addresses' if exclude_attempted else 'successful pseudocode addresses',
            finalized_passes=passes,
            counts=dict(previously_attempted_addresses=len(attempted),
                        previously_successful_addresses=len(successful),
                        attempted_target_addresses=len(targets & attempted),
                        successful_target_addresses=len(targets & successful),
                        failed_target_addresses_without_success=len((targets & attempted) - successful),
                        excluded_target_addresses=len(targets & excluded),
                        remaining_target_addresses=len(remaining)),
            remaining_sorted_sha256=digest(''.join(f'{entry:x}\n' for entry in remaining).encode('ascii')),
            shards=shard_records,
            checks=dict(pairwise_disjoint=True, union_equals_target_complement=True,
                        excluded_addresses_absent=True, count_balanced_round_robin=True,
                        shard_bytes_verified=True, finalized_input_fingerprints_unchanged=True),
            limitations=[
                'Only finalized pass indexes contribute exclusions. In-progress exports are not read.',
                'These queues are a snapshot; do not launch them alongside overlapping live queues.',
                'The supplied target list defines this plan, not complete original-source recovery.',
                'ArcCore metadata-backed entries are an incomplete subset of whole-engine functions.'
            ])
        # The manifest is the final publication marker; no existing file is replaced.
        with manifest_path.open('x') as file:
            created.append(manifest_path)
            json.dump(manifest, file, indent=2)
            file.write('\n')
        return manifest, manifest_path
    except BaseException:
        # Delete only artifacts this invocation created; never touch a preexisting file.
        for path in reversed(created):
            path.unlink(missing_ok=True)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', choices=sorted(DEFAULT_TARGETS), required=True)
    parser.add_argument('--targets', type=Path, help='Workspace headerless address list or TSV; defaults to main linker starts / Core metadata targets')
    parser.add_argument('--shards', type=int, required=True)
    parser.add_argument('--prefix', required=True, help='New simple prefix for evidence/<prefix>-shard-NNN.txt and manifest')
    parser.add_argument('--exclude-attempted', action='store_true', help='Exclude failed attempts as well as successes; default retains failed addresses for retry')
    args = parser.parse_args()
    try:
        manifest, path = prepare(args.binary, args.targets or DEFAULT_TARGETS[args.binary],
                                 args.shards, args.prefix, args.exclude_attempted)
    except (OSError, ValueError) as error:
        parser.exit(2, f'{error}\n')
    print(json.dumps(dict(manifest=str(path.relative_to(ROOT)), binary=args.binary,
                          counts=manifest['counts'], shard_counts=[s['count'] for s in manifest['shards']]), indent=2))


if __name__ == '__main__':
    main()
