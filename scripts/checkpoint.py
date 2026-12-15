#!/usr/bin/env python3
"""Freeze audited recovery metadata and fingerprint saved analysis artifacts.

No analysis is launched. Closed Ghidra checkpoint projects must already exist.
Native outputs stay in place and are hashed; this is not a full workspace archive.
"""
import argparse
import hashlib
import json
import os
import shutil
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from catalog import ROOT, OUT, discover_passes
from clone_ghidra_project import libsystem, CLONE_NOFOLLOW, CLONE_NOFOLLOW_ANY, CLONE_ACL


def digest(path):
    value = hashlib.sha256()
    with path.open('rb') as file:
        for block in iter(lambda: file.read(1024 * 1024), b''):
            value.update(block)
    return value.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--name', required=True)
    parser.add_argument('--main-project', required=True)
    parser.add_argument('--core-project', required=True)
    parser.add_argument('--integrity', default='evidence/integrity-2026-10-22.json')
    parser.add_argument('--report', default='reports/recovery-pass-3.md')
    parser.add_argument('--status', choices=('paused', 'in-progress', 'known-entries-complete'), default='paused')
    parser.add_argument('--extra-evidence', nargs='*', default=[])
    args = parser.parse_args()
    for name in (args.name, args.main_project, args.core_project):
        if not name or any(c not in 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-' for c in name):
            parser.error('Names must contain only letters, digits, underscores and hyphens')
    locks = list((ROOT / 'ghidra-projects').glob('*.lock*'))
    if locks:
        raise RuntimeError(f'Analysis projects must all be closed: {locks}')
    passes = discover_passes()
    coverage = json.loads((OUT / 'coverage-summary.json').read_text())
    if {p['name'] for p in passes} != set(coverage['finalized_passes']):
        raise RuntimeError('Coverage is stale relative to finalized exports')
    for relative in (args.integrity, args.report, *args.extra_evidence):
        if Path(relative).is_absolute() or '..' in Path(relative).parts:
            parser.error('Evidence/report paths must stay inside the workspace')
    integrity = json.loads((ROOT / args.integrity).read_text())
    if not integrity['snapshot_matches_original_baseline']:
        raise RuntimeError('Integrity checkpoint failed')
    if 'installed_unchanged_since_session_baseline' in integrity:
        if not integrity['installed_unchanged_since_session_baseline']:
            raise RuntimeError('Installed-app integrity check failed')
    elif not integrity.get('thin_binary_hashes_match') or integrity.get('installed_app_accessed_or_modified_by_decompilation') is not False:
        raise RuntimeError('Workspace-only integrity evidence is incomplete')
    if args.status == 'known-entries-complete' and (
            coverage['Arc']['remaining_linker_entries'] or
            coverage['ArcCore']['metadata_entry_coverage']['remaining_entries']):
        raise RuntimeError('Known-entry completion requires zero remaining entries')
    destination = ROOT / 'checkpoints' / args.name
    destination.mkdir(parents=True, exist_ok=False)
    copied = []
    selected = [
        'recovered/catalog-summary.json', 'recovered/coverage-summary.json',
        'recovered/coverage-missing.json', 'evidence/coverage-audit.json',
        'evidence/coverage-validation.json', 'evidence/pseudocode-quality.json',
        'evidence/pseudocode-quality-functions.tsv', args.integrity,
        'evidence/source-before.json', 'evidence/source-session-2026-10-22.json',
        'evidence/snapshot-manifest.json', 'evidence/type-accessor-labels.tsv',
        'evidence/checkpoint-3-usdot-state.json', 'evidence/checkpoint-3-tbl2-state.json',
        'recovered/objc-interfaces/summary.json', 'recovered/objc-interfaces/validation.json',
        'recovered/source-anchors/summary.json', 'recovered/source-anchors/validation.json',
        'recovered/source-components/summary.json', 'recovered/source-components/validation.json',
        'recovered/source-components/archives.json', 'recovered/source-components/upstream-file-hashes.json',
        'recovered/ArcCore/function-inventory-summary.json',
        'recovered/ArcCore/candidates-summary.json',
        args.report, 'reports/recovery-progress.md',
        'reports/pseudocode-quality.md', 'reports/decompiler-failure-diagnostics.txt',
        'reports/swift-packed-stack-extension-investigation.md', 'README.md',
    ]
    selected = list(dict.fromkeys(selected + args.extra_evidence))
    required = set(selected[:9]) | {args.report, 'evidence/source-before.json'}
    required.update(args.extra_evidence)
    missing_optional = []
    for relative in selected:
        source = ROOT / relative
        if not source.is_file():
            if relative in required:
                raise FileNotFoundError(source)
            missing_optional.append(relative)
            continue
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
        if digest(source) != digest(target):
            raise RuntimeError(f'Copied metadata mismatch: {relative}')
        copied.append(relative)
    source_db = OUT / 'recovery-catalog.sqlite'
    frozen_db = destination / 'recovery-catalog.sqlite'
    lib = libsystem()
    if lib.clonefile(os.fsencode(source_db), os.fsencode(frozen_db), CLONE_NOFOLLOW | CLONE_NOFOLLOW_ANY | CLONE_ACL):
        raise OSError('Cannot clone catalogue; no full-copy fallback used')
    if digest(source_db) != digest(frozen_db):
        raise RuntimeError('Frozen catalogue mismatch')
    with sqlite3.connect(f'file:{frozen_db}?mode=ro', uri=True) as db:
        if db.execute('PRAGMA integrity_check').fetchone()[0] != 'ok':
            raise RuntimeError('Frozen catalogue failed SQLite integrity check')
    files = set()
    files.update(ROOT / relative for relative in copied)
    for p in passes:
        files.update(f for f in p['folder'].rglob('*') if f.is_file() and not f.is_symlink())
    for folder in (OUT, ROOT / 'tools/ghidra-processor-fixes', ROOT / 'tools/ghidra-decompiler-fixes'):
        files.update(p for p in folder.rglob('*') if p.is_file() and not p.is_symlink())
    for folder in ('scripts', 'reports'):
        files.update(p for p in (ROOT / folder).iterdir() if p.is_file())
    project_paths = []
    for name in (args.main_project, args.core_project):
        marker = ROOT / 'ghidra-projects' / (name + '.gpr')
        repository = ROOT / 'ghidra-projects' / (name + '.rep')
        if not marker.is_file() or not repository.is_dir():
            raise RuntimeError(f'Missing frozen project: {name}')
        project_paths.append(str(marker.relative_to(ROOT)))
        files.add(marker)
        files.update(p for p in repository.rglob('*') if p.is_file() and not p.is_symlink())
    for name in ('Arc', 'ArcCore'):
        files.add(ROOT / 'working' / (name + '.arm64'))
    files.add(source_db)
    records = []
    for file in sorted(files):
        before = file.stat()
        value = digest(file)
        after = file.stat()
        if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
            raise RuntimeError(f'File changed during checkpoint: {file}')
        records.append(dict(path=str(file.relative_to(ROOT)), bytes=before.st_size, sha256=value))
    if list((ROOT / 'ghidra-projects').glob('*.lock*')):
        raise RuntimeError('An analysis project opened during checkpoint')
    if {p['name'] for p in discover_passes()} != set(coverage['finalized_passes']):
        raise RuntimeError('An export finalized during checkpoint')
    result = dict(schema_version=1, checkpoint=args.name, created_utc=datetime.now(timezone.utc).isoformat(),
                  complete=True, recovery_paused_at_user_request=args.status == 'paused',
                  recovery_status=args.status,
                  interpretation='Saved analysis checkpoint; original-source recovery remains incomplete.',
                  scope='Frozen metadata/catalogue plus hashes of the in-place recovered corpus, processor-fix packages, scripts, reports, thin binaries and separate checkpoint Ghidra projects. Not a complete workspace archive.',
                  checkpoint_projects=project_paths, frozen_catalogue='recovery-catalog.sqlite',
                  frozen_catalogue_sha256=digest(frozen_db), copied_metadata=copied,
                  missing_optional_metadata=missing_optional, finalized_passes=coverage['finalized_passes'],
                  coverage=coverage, integrity=integrity, artifacts=records)
    (destination / 'manifest.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(dict(checkpoint=str(destination), complete=True, fingerprinted_files=len(records),
                         fingerprinted_bytes=sum(r['bytes'] for r in records), copied_metadata_files=len(copied)), indent=2))


if __name__ == '__main__':
    main()
