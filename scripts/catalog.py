#!/usr/bin/env python3
"""Atomically build a local catalogue of finalized pseudocode export artifacts.

A completed pass has summary.json and an output index. An in-progress native
export is deliberately invisible until its summary has been written. These are
Ghidra pseudocode outputs, not recovered original-source translation units.
"""
import csv
import hashlib
import json
import os
import re
import sqlite3
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'recovered'
FIXED_PASSES = {
    'decompiled-focused': ('Arc', 2),
    'decompiled': ('Arc', 3),
    'feature-witness-code': ('Arc', 4),
    'feature-witness-completed': ('Arc', 5),
    'ArcCore/bridge-code-final': ('ArcCore', 5),
}


def rows(path):
    with path.open(newline='') as f:
        yield from csv.DictReader(f, delimiter='\t')


def atomic_json(path, value):
    fd, name = tempfile.mkstemp(prefix='.' + path.name + '.', dir=path.parent)
    try:
        with os.fdopen(fd, 'w') as f:
            json.dump(value, f, indent=2)
            f.write('\n')
            f.flush()
            os.fsync(f.fileno())
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)



def metadata_accessor_labels():
    """Read descriptor accessor pointers and retain exact linker-entry aliases."""
    from extract import MachO
    binary_path = ROOT / 'working/Arc.arm64'
    image = MachO(binary_path)
    starts = set(image.functions())
    type_path = OUT / 'Arc/swift-types.json'
    types = json.loads(type_path.read_text())
    aliases = {}
    null_records, rejected, valid_records = 0, [], 0
    for row in types:
        descriptor = int(row['address'], 16)
        accessor = int(row['accessor'], 16)
        if image.rel(descriptor + 12) != accessor:
            raise ValueError(f'Metadata accessor differs from binary descriptor {descriptor:x}')
        if not accessor:
            null_records += 1
            continue
        if accessor not in starts:
            rejected.append(dict(type=row['name'], address=f'{accessor:x}'))
            continue
        label = row['name'] + ' :: Swift metadata accessor'
        if any(character in label for character in '\t\r\n'):
            raise ValueError('Metadata name cannot be represented in label TSV')
        aliases.setdefault(accessor, set()).add(label)
        valid_records += 1
    stats = dict(source=str(type_path.relative_to(ROOT)),
                 source_sha256=hashlib.sha256(type_path.read_bytes()).hexdigest(),
                 binary_sha256=hashlib.sha256(image.d).hexdigest(),
                 descriptor_records_checked=len(types), accepted_descriptor_records=valid_records,
                 unique_labels=sum(len(labels) for labels in aliases.values()),
                 unique_addresses=len(aliases),
                 shared_addresses=sum(len(labels) > 1 for labels in aliases.values()),
                 null_accessor_records=null_records, non_linker_accessor_records=len(rejected),
                 rejected_non_linker_accessors=rejected,
                 validation='Every stored accessor equals the descriptor-relative pointer in the copied binary; accepted addresses are nonzero exact LC_FUNCTION_STARTS entries. No signatures inferred.')
    return aliases, stats


def atomic_text(path, content):
    fd, name = tempfile.mkstemp(prefix='.' + path.name + '.', dir=path.parent)
    try:
        with os.fdopen(fd, 'w') as file:
            file.write(content)
            file.flush()
            os.fsync(file.fileno())
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def discover_passes():
    """Ignore incomplete passes and superseded experimental Core bridge dirs."""
    candidates = dict(FIXED_PASSES)
    for binary, parent in [('Arc', OUT), ('ArcCore', OUT / 'ArcCore')]:
        for folder in parent.glob('native-*'):
            if folder.is_dir():
                priority = 4 if folder.name.startswith('native-witness-') else 1
                candidates[str(folder.relative_to(OUT))] = (binary, priority)
    passes = []
    for name, (binary, priority) in sorted(candidates.items()):
        folder = OUT / name
        summary_path = folder / 'summary.json'
        index = folder / 'decompiled-index.tsv'
        if not index.exists():
            index = folder / 'index.tsv'
        if not summary_path.is_file() or not index.is_file():
            continue
        # A malformed summary is an error, not evidence of a finalized pass.
        summary = json.loads(summary_path.read_text())
        passes.append(dict(name=name, binary=binary, priority=priority,
                           folder=folder, summary=summary,
                           summary_path=summary_path, index=index))
    # Explicit repair exports supersede earlier owner/function-boundary models.
    # Ordinary bulk export keeps established feature-focused priority.
    repaired = sorted((p for p in passes if p['folder'].name.startswith('native-')
                       and 'repair' in p['folder'].name),
                      key=lambda p: (p['summary_path'].stat().st_mtime_ns, p['name']))
    for rank, p in enumerate(repaired):
        p['priority'] = 100 + rank
    return passes


def chunk_offsets(folder):
    offsets = {}
    for file in sorted(folder.glob('pseudocode-*.c')):
        data = file.read_bytes()
        markers = list(re.finditer(rb'^/\* ARC RECOVERY: ([0-9a-f]+) \|', data, re.M))
        previous, line = 0, 1
        for i, match in enumerate(markers):
            address = int(match[1], 16)
            if address in offsets:
                raise ValueError(f'Duplicate chunk address {address:x} in {folder}')
            end = markers[i + 1].start() if i + 1 < len(markers) else len(data)
            line += data.count(b'\n', previous, match.start())
            offsets[address] = (file, match.start(), end - match.start(), line)
            previous = match.start()
    return offsets


def build():
    passes = discover_passes()
    if not passes:
        raise ValueError('No finalized native pseudocode exports found')
    fd, name = tempfile.mkstemp(prefix='.recovery-catalog.', suffix='.sqlite', dir=OUT)
    os.close(fd)
    db = sqlite3.connect(name)
    try:
        db.executescript('''
            CREATE TABLE functions(binary TEXT,address INTEGER,name TEXT,size INTEGER,
                PRIMARY KEY(binary,address));
            CREATE TABLE labels(binary TEXT,address INTEGER,label TEXT,kind TEXT,
                UNIQUE(binary,address,label,kind));
            CREATE TABLE outputs(binary TEXT,address INTEGER,pass TEXT,path TEXT,line INTEGER,
                byte_start INTEGER,byte_length INTEGER,priority INTEGER,status TEXT,
                PRIMARY KEY(binary,address,pass));
            CREATE TABLE fields(owner TEXT,field TEXT,candidate_type TEXT,original_encoding TEXT);
            CREATE TABLE passes(pass TEXT PRIMARY KEY,binary TEXT,priority INTEGER,index_path TEXT,
                index_sha256 TEXT,summary_path TEXT,summary_json TEXT,records INTEGER,
                successful_records INTEGER,unique_addresses INTEGER);
            CREATE TABLE inventories(binary TEXT,path TEXT,sha256 TEXT,mtime_ns INTEGER,
                entries INTEGER,PRIMARY KEY(binary,path));
            CREATE TABLE inventory_functions(binary TEXT,path TEXT,address INTEGER,
                PRIMARY KEY(binary,path,address));
            CREATE TABLE catalogue_metadata(key TEXT PRIMARY KEY,value TEXT);
            CREATE INDEX labels_address ON labels(binary,address);
            CREATE INDEX outputs_address ON outputs(binary,address,priority DESC);
        ''')
        inventories = []
        for p in passes:
            inventory = p['folder'] / 'functions.tsv'
            if inventory.is_file():
                inventories.append((p['binary'], inventory))
        for binary, parent, pattern in [('Arc', OUT, 'definitions-main-*'),
                                        ('ArcCore', OUT / 'ArcCore', 'definitions-*')]:
            for folder in parent.glob(pattern):
                inventory = folder / 'functions.tsv'
                if (folder / 'summary.json').is_file() and inventory.is_file():
                    json.loads((folder / 'summary.json').read_text())
                    inventories.append((binary, inventory))
        # Newer inventories supply updated names; all inputs retain provenance.
        for binary, inventory in sorted(inventories, key=lambda item: item[1].stat().st_mtime_ns):
            count = 0
            relative = str(inventory.relative_to(ROOT))
            for row in rows(inventory):
                address = int(row['address'], 16)
                db.execute('INSERT OR REPLACE INTO functions VALUES(?,?,?,?)',
                           (binary, address, row['name'], int(row.get('size') or 0)))
                db.execute('INSERT OR IGNORE INTO inventory_functions VALUES(?,?,?)',
                           (binary, relative, address))
                count += 1
            db.execute('INSERT INTO inventories VALUES(?,?,?,?,?)',
                       (binary, relative, hashlib.sha256(inventory.read_bytes()).hexdigest(),
                        inventory.stat().st_mtime_ns, count))
        for binary in ('Arc', 'ArcCore'):
            for row in rows(OUT / binary / 'objc-methods.tsv'):
                db.execute('INSERT OR IGNORE INTO labels VALUES(?,?,?,?)',
                           (binary, int(row['address'], 16),
                            f"{row['kind']}[{row['class']} {row['selector']}]", 'objc_method'))
        for row in rows(OUT / 'swift-deep/witnesses.tsv'):
            if row['is_function_start'] == 'True':
                db.execute('INSERT OR IGNORE INTO labels VALUES(?,?,?,?)',
                           ('Arc', int(row['implementation'], 16),
                            f"{row['type']} :: {row['protocol']} :: {row['requirement']}", 'swift_witness'))
        accessors, accessor_stats = metadata_accessor_labels()
        for address, labels in accessors.items():
            for label in labels:
                db.execute('INSERT OR IGNORE INTO labels VALUES(?,?,?,?)',
                           ('Arc', address, label, 'swift_metadata_accessor'))
        for p in passes:
            folder, index, binary, pass_name = p['folder'], p['index'], p['binary'], p['name']
            offsets = chunk_offsets(folder)
            record_count, successful_count, addresses = 0, 0, set()
            for row in rows(index):
                record_count += 1
                successful_count += row['status'] == 'ok'
                address = int(row['address'], 16)
                addresses.add(address)
                path = folder / row['file'] if row.get('file') else None
                if path:
                    path = path.resolve()
                    if not path.is_relative_to(folder.resolve()):
                        raise ValueError(f'Export path escapes its directory: {path}')
                if row['status'] == 'ok' and (not path or not path.is_file()):
                    raise ValueError(f'Successful export has no code file: {pass_name} {address:x}')
                if path and path.name.startswith('pseudocode-'):
                    if address not in offsets or offsets[address][0].resolve() != path:
                        raise ValueError(f'Chunk index has no matching marker: {pass_name} {address:x}')
                    _, start, length, line = offsets[address]
                else:
                    start, length, line = 0, path.stat().st_size if path and path.is_file() else 0, 1
                db.execute('INSERT OR REPLACE INTO outputs VALUES(?,?,?,?,?,?,?,?,?)',
                           (binary, address, pass_name, str(path.relative_to(ROOT)) if path else '',
                            line, start, length, p['priority'], row['status']))
                db.execute('INSERT OR IGNORE INTO functions VALUES(?,?,?,?)',
                           (binary, address, row['name'], int(row.get('size') or 0)))
                if row.get('reason') and not row['reason'].startswith(('called_by_', 'xref_to_')):
                    db.execute('INSERT OR IGNORE INTO labels VALUES(?,?,?,?)',
                               (binary, address, row['reason'], 'selection'))
            summary = p['summary']
            if 'attempted' in summary and summary['attempted'] != record_count:
                raise ValueError(f'{pass_name}: summary attempted != index rows')
            if 'decompiled' in summary and summary['decompiled'] != successful_count:
                raise ValueError(f'{pass_name}: summary decompiled != successful index rows')
            db.execute('INSERT INTO passes VALUES(?,?,?,?,?,?,?,?,?,?)',
                       (pass_name, binary, p['priority'], str(index.relative_to(ROOT)),
                        hashlib.sha256(index.read_bytes()).hexdigest(),
                        str(p['summary_path'].relative_to(ROOT)), json.dumps(summary, sort_keys=True),
                        record_count, successful_count, len(addresses)))
        for field in json.loads((OUT / 'swift-deep/field-types.json').read_text()):
            db.execute('INSERT INTO fields VALUES(?,?,?,?)',
                       (field['owner'], field['name'], field['demangled_type'], field['original_encoding']))
        counts = {}
        for binary in ('Arc', 'ArcCore'):
            counts[binary] = dict(
                unique_pseudocode_functions=db.execute('SELECT COUNT(DISTINCT address) FROM outputs WHERE binary=? AND status="ok"', (binary,)).fetchone()[0],
                labeled_addresses=db.execute('SELECT COUNT(DISTINCT address) FROM labels WHERE binary=?', (binary,)).fetchone()[0])
        baseline = {int(row['address'], 16) for row in rows(OUT / 'decompiled/decompiled-index.tsv') if row['status'] == 'ok'}
        counts['Arc']['new_since_first_pass'] = counts['Arc']['unique_pseudocode_functions'] - len(baseline)
        counts['finalized_passes'] = [p['name'] for p in passes]
        counts['swift_metadata_accessor_labels'] = accessor_stats
        counts['interpretation'] = 'Successful Ghidra pseudocode exports by unique address, not original-source recovery or semantic correctness.'
        db.execute('INSERT INTO catalogue_metadata VALUES(?,?)', ('summary', json.dumps(counts, sort_keys=True)))
        db.commit()
        if db.execute('PRAGMA integrity_check').fetchone()[0] != 'ok':
            raise ValueError('New catalogue failed SQLite integrity check')
        db.close()
        with open(name, 'rb') as file:
            os.fsync(file.fileno())
        # Readers already holding the previous file keep a consistent snapshot.
        os.replace(name, OUT / 'recovery-catalog.sqlite')
        atomic_json(OUT / 'catalog-summary.json', counts)
        atomic_text(ROOT / 'evidence/type-accessor-labels.tsv', ''.join(
            f'{address:x}\t' + ' | '.join(sorted(labels)) + '\n'
            for address, labels in sorted(accessors.items())))
        print(json.dumps(counts, indent=2))
        return counts
    finally:
        db.close()
        if os.path.exists(name):
            os.unlink(name)


if __name__ == '__main__':
    build()
