#!/usr/bin/env python3
"""Compare the current installed app to this session baseline, and the old snapshot to its baseline."""
import argparse
import datetime
import json
import plistlib
from snapshot import ROOT, SOURCE, DEST, manifest

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--session', default='2026-10-22')
args = parser.parse_args()
if not all(c in '0123456789-' for c in args.session):
    parser.error('Session must be a date label')
before = json.loads((ROOT / f'evidence/source-session-{args.session}.json').read_text())
original = json.loads((ROOT / 'evidence/source-before.json').read_text())
now, snapshot = manifest(SOURCE), manifest(DEST)
differences = [k for k in sorted(set(before) | set(now)) if before.get(k) != now.get(k)]
def version(path):
    info = plistlib.loads((path / 'Contents/Info.plist').read_bytes())
    return dict(version=info.get('CFBundleShortVersionString'), build=info.get('CFBundleVersion'))
result = dict(checked_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
              installed_version=version(SOURCE), analysis_snapshot_version=version(DEST),
              installed_unchanged_since_session_baseline=before == now,
              snapshot_matches_original_baseline=snapshot == original,
              installed_differs_from_original_analysis_version=now != original,
              changed_paths_since_session_baseline=differences)
(ROOT / f'evidence/integrity-{args.session}.json').write_text(json.dumps(result, indent=2) + '\n')
print(json.dumps(result, indent=2))
if differences or snapshot != original:
    raise SystemExit(1)
