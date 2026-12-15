#!/usr/bin/env python3
"""Clone a CLOSED, local Ghidra project within this workspace using clonefile(2).

There is no byte-copy fallback. Existing destination paths are never replaced.
Source locks and file metadata are checked before and after cloning. Failures
retain any partial destination and write evidence; this script never removes
source or destination project files and never opens a project in Ghidra.

Local Ghidra 12.1.4 source evidence:
  Project-src.zip: ghidra/framework/model/ProjectLocator.java, lines 143-163
  Project-src.zip: ghidra/framework/data/DefaultProjectData.java, lines 283-320,
                  444-472
Project paths and lock names derive from ProjectLocator. project.prp containing
only OWNER describes the local projects used here. Shared-repository settings
are rejected because copying them would retain the remote repository identity.
Program FILE_IDs remain copied identifiers; this is an isolated analysis copy,
not a project merge/export or a promise that saved external URLs are rewritten.
"""
import argparse
import ctypes
import hashlib
import json
import os
import re
import shutil
import stat
import sys
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROJECTS = ROOT / 'ghidra-projects'
EVIDENCE = ROOT / 'evidence'
VALID_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]{0,99}')
CLONE_NOFOLLOW = 0x0001
CLONE_ACL = 0x0004
CLONE_NOFOLLOW_ANY = 0x0008


class StatFS64(ctypes.Structure):
    """Darwin LP64 sys/mount.h __DARWIN_STRUCT_STATFS64 layout."""
    _fields_ = [('f_bsize', ctypes.c_uint32), ('f_iosize', ctypes.c_int32),
                ('f_blocks', ctypes.c_uint64), ('f_bfree', ctypes.c_uint64),
                ('f_bavail', ctypes.c_uint64), ('f_files', ctypes.c_uint64),
                ('f_ffree', ctypes.c_uint64), ('f_fsid', ctypes.c_int32 * 2),
                ('f_owner', ctypes.c_uint32), ('f_type', ctypes.c_uint32),
                ('f_flags', ctypes.c_uint32), ('f_fssubtype', ctypes.c_uint32),
                ('f_fstypename', ctypes.c_char * 16),
                ('f_mntonname', ctypes.c_char * 1024),
                ('f_mntfromname', ctypes.c_char * 1024),
                ('f_flags_ext', ctypes.c_uint32), ('f_reserved', ctypes.c_uint32 * 7)]


def libsystem():
    if sys.platform != 'darwin' or ctypes.sizeof(ctypes.c_void_p) != 8:
        raise RuntimeError('This helper requires 64-bit macOS and APFS clonefile(2)')
    lib = ctypes.CDLL('/usr/lib/libSystem.B.dylib', use_errno=True)
    lib.clonefile.argtypes = (ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint32)
    lib.clonefile.restype = ctypes.c_int
    lib.statfs.argtypes = (ctypes.c_char_p, ctypes.POINTER(StatFS64))
    lib.statfs.restype = ctypes.c_int
    return lib


def filesystem(lib, path):
    info = StatFS64()
    if lib.statfs(os.fsencode(path), ctypes.byref(info)):
        number = ctypes.get_errno()
        raise OSError(number, os.strerror(number), str(path))
    return dict(type=bytes(info.f_fstypename).decode(), fsid=list(info.f_fsid),
                device=path.stat().st_dev)


def exists(path):
    return os.path.lexists(path)


def locks(name):
    return [PROJECTS / (name + suffix) for suffix in ('.lock', '.lock~')]


def require_unlocked(name):
    present = [str(path.relative_to(ROOT)) for path in locks(name) if exists(path)]
    if present:
        raise RuntimeError('Project is locked; refusing clone: ' + ', '.join(present))


def sha256(path):
    digest = hashlib.sha256()
    with path.open('rb') as file:
        for block in iter(lambda: file.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def paths(name):
    return PROJECTS / (name + '.gpr'), PROJECTS / (name + '.rep')


def capture_project(marker, repository):
    """Stat each entry without following links; preserve complete before/after tree."""
    tree = {}
    def visit(path, key):
        info = path.lstat()
        if stat.S_ISDIR(info.st_mode):
            kind = 'directory'
        elif stat.S_ISREG(info.st_mode):
            kind = 'file'
        elif stat.S_ISLNK(info.st_mode):
            kind = 'symlink'
        else:
            raise ValueError(f'Unsupported special file in project: {path}')
        record = dict(kind=kind, size=info.st_size, mtime_ns=info.st_mtime_ns,
                      ctime_ns=info.st_ctime_ns, mode=stat.S_IMODE(info.st_mode),
                      device=info.st_dev, inode=info.st_ino, nlink=info.st_nlink)
        if kind == 'symlink':
            record['target'] = os.readlink(path)
        tree[key] = record
        if kind == 'directory':
            for child in sorted(path.iterdir()):
                visit(child, key + '/' + child.name)
    if exists(marker):
        visit(marker, 'marker.gpr')
    if exists(repository):
        visit(repository, 'repository.rep')
    return tree


def changed_entries(before, after):
    return [key for key in sorted(set(before) | set(after)) if before.get(key) != after.get(key)]


def identity(repository):
    property_path = repository / 'project.prp'
    if property_path.is_symlink() or not property_path.is_file():
        raise ValueError('project.prp must be a regular file in the source repository')
    states = {node.attrib['NAME']: node.attrib.get('VALUE', '')
              for node in ET.fromstring(property_path.read_bytes()).iter('STATE')
              if 'NAME' in node.attrib}
    unknown = set(states) - {'OWNER'}
    if unknown:
        raise ValueError('Only verified local OWNER-only projects are supported; unreviewed project properties: ' + ', '.join(sorted(unknown)))
    if not states.get('OWNER'):
        raise ValueError('Source project has no owner; refusing unverified legacy project')
    return dict(project_prp_sha256=sha256(property_path), properties=states,
                classification='Local OWNER-only project; no remote repository configuration.',
                locator_evidence='Bundled Ghidra ProjectLocator.java 143-163 derives .gpr/.rep/.lock from destination path/name.',
                limitations='Program file identifiers remain copied. External project URLs or other saved references are not rewritten; no Ghidra open is performed.')


def internal_target(link, source_marker, source_repository):
    resolved = link.resolve(strict=True)
    if resolved == source_marker:
        return 'marker.gpr'
    if resolved == source_repository or resolved.is_relative_to(source_repository):
        return 'repository.rep' + ('/' + str(resolved.relative_to(source_repository)) if resolved != source_repository else '')
    raise ValueError(f'External project symlink rejected: {link} -> {os.readlink(link)}')


def path_for_key(key, marker, repository):
    if key == 'marker.gpr':
        return marker
    if key == 'repository.rep':
        return repository
    if key.startswith('repository.rep/'):
        return repository / key.removeprefix('repository.rep/')
    raise ValueError(f'Invalid tree key: {key}')


def clone_project(source_name, destination_name):
    for name in (source_name, destination_name):
        if not VALID_NAME.fullmatch(name):
            raise ValueError('Project names must use letters/digits/underscore/hyphen, start with a letter/digit, and omit extensions')
    if source_name == destination_name:
        raise ValueError('Source and destination project names must differ')
    if PROJECTS.is_symlink() or PROJECTS.resolve() != PROJECTS or not PROJECTS.is_dir():
        raise ValueError('ghidra-projects must be a real directory under this workspace')
    source_marker, source_repository = paths(source_name)
    destination_marker, destination_repository = paths(destination_name)
    evidence_path = EVIDENCE / f'ghidra-clone-{destination_name}-{uuid.uuid4().hex[:12]}.json'
    report = dict(schema_version=1, started_utc=datetime.now(timezone.utc).isoformat(),
                  source=source_name, destination=destination_name, status='preflight',
                  method='Direct clonefile(2) per regular file; no copyfile, cp, or byte-copy fallback.',
                  source_tree_before=None, source_tree_after=None, destination_tree=None,
                  completed_regular_file_clones=[], remapped_internal_symlinks=[],
                  ghidra_open_verified=False)
    before = None
    try:
        require_unlocked(source_name)
        for path in [destination_marker, destination_repository, *locks(destination_name)]:
            if exists(path):
                raise FileExistsError(f'Refusing existing destination path: {path}')
        if source_marker.is_symlink() or not source_marker.is_file():
            raise ValueError('Source .gpr must be a regular file')
        if source_repository.is_symlink() or not source_repository.is_dir():
            raise ValueError('Source .rep must be a real directory')
        lib = libsystem()
        source_fs, destination_fs = filesystem(lib, source_repository), filesystem(lib, PROJECTS)
        report['filesystems'] = dict(source=source_fs, destination_parent=destination_fs)
        if source_fs['type'] != 'apfs' or destination_fs['type'] != 'apfs':
            raise ValueError('Source and destination must use APFS')
        if source_fs['device'] != destination_fs['device'] or source_fs['fsid'] != destination_fs['fsid']:
            raise ValueError('Source and destination must be on the same APFS volume')
        report['same_volume_verified'] = True
        report['identity_assessment'] = identity(source_repository)
        before = capture_project(source_marker, source_repository)
        report['source_tree_before'] = before
        report['source_marker_sha256_before'] = sha256(source_marker)
        symlink_targets = {}
        for key, record in before.items():
            if record['device'] != destination_fs['device']:
                raise ValueError(f'Project entry crosses filesystem boundaries: {key}')
            if record['kind'] == 'symlink':
                symlink_targets[key] = internal_target(path_for_key(key, source_marker, source_repository), source_marker, source_repository)
        require_unlocked(source_name)
        if capture_project(source_marker, source_repository) != before:
            raise RuntimeError('Source changed during preflight')
        report['status'] = 'cloning'
        # Directories begin private. Preserve their original metadata after children.
        for key, record in before.items():
            require_unlocked(source_name)
            require_unlocked(destination_name)
            source = path_for_key(key, source_marker, source_repository)
            destination = path_for_key(key, destination_marker, destination_repository)
            if record['kind'] == 'directory':
                destination.mkdir(mode=0o700)
            elif record['kind'] == 'symlink':
                target_key = symlink_targets[key]
                target = path_for_key(target_key, destination_marker, destination_repository)
                relative = os.path.relpath(target, destination.parent)
                destination.symlink_to(relative)
                report['remapped_internal_symlinks'].append(dict(path=key, source_target=record['target'], clone_target=relative))
            else:
                flags = CLONE_NOFOLLOW | CLONE_NOFOLLOW_ANY | CLONE_ACL
                if lib.clonefile(os.fsencode(source), os.fsencode(destination), flags):
                    number = ctypes.get_errno()
                    raise OSError(number, 'clonefile failed without fallback: ' + os.strerror(number), str(source))
                actual = destination.lstat()
                if not stat.S_ISREG(actual.st_mode) or actual.st_size != record['size']:
                    raise RuntimeError(f'Cloned file size/type mismatch: {key}')
                if actual.st_ino == record['inode'] and actual.st_dev == record['device']:
                    raise RuntimeError(f'Destination is a hard link rather than an independent clone: {key}')
                report['completed_regular_file_clones'].append(key)
        for key in reversed(list(before)):
            if before[key]['kind'] == 'directory':
                shutil.copystat(path_for_key(key, source_marker, source_repository),
                                path_for_key(key, destination_marker, destination_repository), follow_symlinks=False)
        require_unlocked(source_name)
        require_unlocked(destination_name)
        after = capture_project(source_marker, source_repository)
        report['source_tree_after'] = after
        changed = changed_entries(before, after)
        report['changed_source_entries'] = changed
        if changed:
            raise RuntimeError('Source changed during clone: ' + ', '.join(changed))
        source_prp = sha256(source_repository / 'project.prp')
        destination_prp = sha256(destination_repository / 'project.prp')
        report['project_prp_sha256_after'] = dict(source=source_prp, destination=destination_prp)
        if source_prp != report['identity_assessment']['project_prp_sha256'] or destination_prp != source_prp:
            raise RuntimeError('Source/destination project.prp hashes disagree')
        if sha256(source_marker) != report['source_marker_sha256_before'] or sha256(destination_marker) != report['source_marker_sha256_before']:
            raise RuntimeError('Source/destination .gpr hashes disagree')
        destination_tree = capture_project(destination_marker, destination_repository)
        report['destination_tree'] = destination_tree
        if set(before) != set(destination_tree):
            raise RuntimeError('Destination file tree differs from source')
        for key, original in before.items():
            cloned = destination_tree[key]
            if original['kind'] != cloned['kind']:
                raise RuntimeError(f'Destination type mismatch: {key}')
            if original['kind'] == 'file' and any(original[field] != cloned[field] for field in ('size', 'mode', 'mtime_ns')):
                raise RuntimeError(f'Destination file metadata mismatch: {key}')
            if original['kind'] == 'symlink':
                if internal_target(path_for_key(key, destination_marker, destination_repository), destination_marker, destination_repository) != symlink_targets[key]:
                    raise RuntimeError(f'Destination symlink target mismatch: {key}')
        require_unlocked(source_name)
        require_unlocked(destination_name)
        report['source_unchanged'] = True
        report['status'] = 'success'
    except BaseException as error:
        report['status'] = 'failed'
        report['error'] = dict(type=type(error).__name__, message=str(error))
        report['partial_destination_retained'] = exists(destination_marker) or exists(destination_repository)
        try:
            report['source_tree_after'] = capture_project(source_marker, source_repository)
            if before is not None:
                report['changed_source_entries'] = changed_entries(before, report['source_tree_after'])
            report['destination_tree'] = capture_project(destination_marker, destination_repository)
        except Exception as secondary:
            report['capture_error'] = str(secondary)
        report['finished_utc'] = datetime.now(timezone.utc).isoformat()
        with evidence_path.open('x') as file:
            json.dump(report, file, indent=2)
            file.write('\n')
        raise RuntimeError(f'Clone refused or failed; evidence: {evidence_path}; {error}') from error
    report['finished_utc'] = datetime.now(timezone.utc).isoformat()
    with evidence_path.open('x') as file:
        json.dump(report, file, indent=2)
        file.write('\n')
    return evidence_path, report


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('source', help='Existing closed project name, without .gpr/.rep')
    parser.add_argument('destination', help='New project name, without .gpr/.rep')
    args = parser.parse_args()
    try:
        evidence, report = clone_project(args.source, args.destination)
    except (OSError, RuntimeError, ValueError) as error:
        parser.exit(2, str(error) + '\n')
    print(json.dumps(dict(status=report['status'], source=args.source, destination=args.destination,
                          cloned_regular_files=len(report['completed_regular_file_clones']),
                          source_unchanged=report['source_unchanged'], evidence=str(evidence.relative_to(ROOT))), indent=2))


if __name__ == '__main__':
    main()
