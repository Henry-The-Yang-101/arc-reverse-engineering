#!/usr/bin/env python3
"""Inventory preserved source assets and version-qualified upstream candidates.

Default: regenerate a local manifest. --verify-upstream refreshes bounded public
metadata checks. --download-verified fetches four requested official tag archives
under a 250 MiB total budget, extracting regular files/directories only. No code
is executed and all writes stay in recovered/source-components.
"""
import argparse
import collections
import concurrent.futures
import csv
import datetime
import hashlib
import html
import io
import json
import os
from pathlib import Path, PurePosixPath
import plistlib
import re
import tarfile
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'recovered/source-components'
SNAPSHOT = ROOT / 'snapshots/Arc.app'
CREDITS = SNAPSHOT / 'Contents/Resources/ARC_AboutWindow.bundle/Contents/Resources/Credits.html'
REPOS = {
 'abseil':'abseil/abseil-cpp', 'analytics-swift':'segmentio/analytics-swift',
 'combine-schedulers':'pointfreeco/combine-schedulers', 'CombineExt':'CombineCommunity/CombineExt',
 'Datadog':'DataDog/dd-sdk-ios', 'Firebase':'firebase/firebase-ios-sdk',
 'GoogleDataTransport':'google/GoogleDataTransport', 'GoogleUtilities':'google/GoogleUtilities',
 'GRDB':'groue/GRDB.swift', 'gRPC':'grpc/grpc', 'gtm-session-fetcher':'google/gtm-session-fetcher',
 'Highlightr':'raspu/Highlightr', 'leveldb':'google/leveldb', 'Lottie':'airbnb/lottie-ios',
 'mlx-swift':'ml-explore/mlx-swift', 'nanopb':'nanopb/nanopb',
 'opentelemetry-swift':'open-telemetry/opentelemetry-swift',
 'PLCrashReporter':'microsoft/plcrashreporter', 'Promises':'google/promises',
 'SDWebImage':'SDWebImage/SDWebImage', 'SDWebImageSwiftUI':'SDWebImage/SDWebImageSwiftUI',
 'Sentry':'getsentry/sentry-cocoa', 'Sparkle':'sparkle-project/Sparkle',
 'swift-argument-parser':'apple/swift-argument-parser', 'swift-atomics':'apple/swift-atomics',
 'swift-case-paths':'pointfreeco/swift-case-paths', 'swift-collections':'apple/swift-collections',
 'swift-composable-architecture':'pointfreeco/swift-composable-architecture',
 'swift-crypto':'apple/swift-crypto', 'swift-custom-dump':'pointfreeco/swift-custom-dump',
 'swift-dependencies':'pointfreeco/swift-dependencies',
 'swift-identified-collections':'pointfreeco/swift-identified-collections',
 'swift-parsing':'pointfreeco/swift-parsing', 'SwiftProtobuf':'apple/swift-protobuf',
 'swift-syntax':'swiftlang/swift-syntax', 'SwiftSoup':'scinfu/SwiftSoup',
 'swiftui-introspect':'siteline/swiftui-introspect',
 'ZIPFoundation':'weichsel/ZIPFoundation', 'React':'facebook/react', 'DOMPurify':'cure53/DOMPurify'}
TAG_CANDIDATES = {
 'Sentry': ('8.53.1','8.53.1','exact packaged version label'),
 'Sparkle': ('2.9.4','2.9.4','exact packaged version label'),
 'Firebase': ('10.27.0','10.27.0','FirebaseFirestoreInternal framework packaged SDK version label'),
 'gRPC': ('1.62.1','v1.62.1','grpc and grpcpp packaged version labels'),
 'abseil': ('1.20240116.2','20240116.2','candidate normalization removing CocoaPods packaging prefix 1.'),
 'React': ('18.1.0','v18.1.0','runtime version literal in preserved Boosts JavaScript'),
 'DOMPurify': ('2.3.1','2.3.1','runtime version literal adjacent to DOMPurify policy creation in preserved Boosts JavaScript')}
DOWNLOAD_COMPONENTS = ('Sentry','Sparkle','Firebase','gRPC')
MAX_DOWNLOAD = 250 * 1024 * 1024
MAX_UNPACKED = 2 * 1024 * 1024 * 1024


def save(name, value):
    OUT.mkdir(parents=True, exist_ok=True)
    path = OUT / name
    temp = path.with_name('.' + path.name + '.tmp')
    temp.write_text(json.dumps(value, indent=2) + '\n')
    temp.replace(path)


def digest(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def relative(path):
    return str(path.relative_to(ROOT))


def fetch_json(url):
    request = urllib.request.Request(url, headers={'User-Agent':'Arc-source-provenance/1.0', 'Accept':'application/vnd.github+json'})
    result = {'url':url, 'checked_at':datetime.datetime.now(datetime.timezone.utc).isoformat()}
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            body = response.read(1024 * 1024 + 1)
            if len(body) > 1024 * 1024:
                raise ValueError('metadata response exceeds 1 MiB cap')
            result.update(http_status=response.status, final_url=response.url,
                          response_sha256=hashlib.sha256(body).hexdigest())
            # Gitiles JSON responses use an XSSI guard before the JSON body.
            parsed=body.split(b'\n',1)[1] if body.startswith(b")]}'") else body
            result['data']=json.loads(parsed)
    except Exception as error:
        result.update(error=str(error))
        if getattr(error,'code',None): result['http_status']=error.code
    return result


def verify_upstream():
    tasks = {f'repository:{name}':f'https://api.github.com/repos/{repo}' for name,repo in REPOS.items()}
    for name,(_,tag,_) in TAG_CANDIDATES.items():
        tasks[f'tag:{name}'] = f'https://api.github.com/repos/{REPOS[name]}/git/ref/tags/{tag}'
    tasks['commit:ReactDOM'] = 'https://api.github.com/repos/facebook/react/commits/22edb9f77'
    tasks['chromium_version_probe'] = 'https://chromium.googlesource.com/chromium/src/+/refs/tags/154.0.8037.93?format=JSON'
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        checks = dict(zip(tasks, pool.map(fetch_json,tasks.values())))
    for name in TAG_CANDIDATES:
        result = checks[f'tag:{name}']
        obj = result.get('data',{}).get('object',{})
        if obj.get('type') == 'tag':
            checks[f'tag_object:{name}'] = fetch_json(obj['url'])
    save('upstream-checks.json',checks)
    print(json.dumps({'checked':len(checks), 'successful':sum(x.get('http_status')==200 and 'error' not in x for x in checks.values())}))


def verified_tag(checks, name):
    result = checks.get(f'tag:{name}',{})
    obj = result.get('data',{}).get('object',{})
    if obj.get('type') == 'tag':
        obj = checks.get(f'tag_object:{name}',{}).get('data',{}).get('object',{})
    if obj.get('type') == 'commit' and re.fullmatch('[0-9a-f]{40}',obj.get('sha','')):
        return obj['sha']
    return None


def download_verified():
    checks = json.loads((OUT/'upstream-checks.json').read_text())
    upstream = OUT/'upstream'
    upstream.mkdir(parents=True, exist_ok=True)
    state_path = OUT/'archives.json'
    state = json.loads(state_path.read_text()) if state_path.exists() else {}
    downloaded = sum(p.stat().st_size for p in upstream.glob('*.tar.gz'))
    for name in DOWNLOAD_COMPONENTS:
        if state.get(name,{}).get('status') == 'extracted':
            continue
        commit = verified_tag(checks,name)
        if not commit:
            state[name] = {'status':'link_only','reason':'upstream tag could not be resolved to a verified commit'}
            continue
        tag = TAG_CANDIDATES[name][1]
        repo = REPOS[name]
        url = f'https://codeload.github.com/{repo}/tar.gz/refs/tags/{tag}'
        destination = upstream/(name+'-'+tag)
        archive = upstream/(name+'-'+tag+'.tar.gz')
        record = {'component':name,'repository':'https://github.com/'+repo,'tag':tag,
                  'upstream_commit':commit,'origin':url,'archive':relative(archive),
                  'classification':'matching-version upstream source candidate; Arc byte equivalence unproven',
                  'status':'downloading'}
        state[name]=record
        save('archives.json',state)
        try:
            if not archive.exists():
                if destination.exists():
                    raise ValueError('refusing to overwrite an existing extraction directory')
                partial=archive.with_suffix('.partial')
                request=urllib.request.Request(url,headers={'User-Agent':'Arc-source-provenance/1.0'})
                with urllib.request.urlopen(request,timeout=40) as response, partial.open('xb') as output:
                    declared=int(response.headers.get('Content-Length') or 0)
                    if declared > MAX_DOWNLOAD-downloaded:
                        raise ValueError('archive would exceed 250 MiB total download cap')
                    while True:
                        block=response.read(1024*1024)
                        if not block: break
                        downloaded+=len(block)
                        if downloaded>MAX_DOWNLOAD:
                            raise ValueError('250 MiB total download cap reached')
                        output.write(block)
                partial.replace(archive)
            record.update(archive_sha256=digest(archive),archive_bytes=archive.stat().st_size)
            if destination.exists():
                raise ValueError('refusing to overwrite an existing extraction directory')
            with tarfile.open(archive,'r:gz') as tar:
                members=tar.getmembers()
                if sum(m.size for m in members)>MAX_UNPACKED:
                    raise ValueError('archive exceeds 2 GiB unpacked cap')
                top={PurePosixPath(m.name).parts[0] for m in members}
                if len(top)!=1: raise ValueError('archive does not have one root directory')
                safe=[]; skipped=[]
                for member in members:
                    parts=PurePosixPath(member.name).parts
                    if member.name.startswith('/') or '..' in parts or '\\' in member.name:
                        raise ValueError('unsafe archive path rejected: '+member.name)
                    if member.isdir() or member.isfile(): safe.append((member,parts[1:]))
                    else: skipped.append({'name':member.name,'type':str(member.type),'reason':'links and special entries are not extracted'})
                destination.mkdir()
                count=0
                for member,parts in safe:
                    output=destination.joinpath(*parts)
                    if member.isdir(): output.mkdir(parents=True,exist_ok=True)
                    else:
                        output.parent.mkdir(parents=True,exist_ok=True)
                        with tar.extractfile(member) as src, output.open('xb') as dst:
                            for block in iter(lambda:src.read(1024*1024),b''): dst.write(block)
                        output.chmod(0o644)
                        count+=1
                licenses=[{'path':relative(p),'sha256':digest(p)} for p in destination.rglob('*')
                          if p.is_file() and re.fullmatch(r'(LICENSE|COPYING|NOTICE)(\..*)?',p.name,re.I)]
                record.update(status='extracted',directory=relative(destination),regular_files=count,
                              skipped_entries=skipped,license_and_notice_files=licenses,
                              source_tree_complete_within_archive=not skipped,
                              validation='All paths checked before extraction; only regular files/directories written; no upstream code executed; no submodules fetched.')
        except Exception as error:
            record.update(status='incomplete',error=str(error))
        save('archives.json',state)
        print(json.dumps({'component':name,'status':record['status'],'archive_bytes':record.get('archive_bytes'),'regular_files':record.get('regular_files'),'error':record.get('error')}),flush=True)


def build():
    OUT.mkdir(parents=True,exist_ok=True)
    checks=json.loads((OUT/'upstream-checks.json').read_text()) if (OUT/'upstream-checks.json').exists() else {}
    credits=CREDITS.read_text()
    sections=[]
    for match in re.finditer(r'<h2>(.*?)</h2>\s*<pre>(.*?)</pre>',credits,re.S):
        sections.append({'component':html.unescape(match[1]),'license_notice_text':html.unescape(match[2]),
                         'source':relative(CREDITS),'source_line':credits.count('\n',0,match.start())+1})
    save('credits-sections.json',sections)
    frameworks=[]
    for p in sorted((SNAPSHOT/'Contents/Frameworks').glob('*.framework/Versions/*/Resources/Info.plist')):
        if 'Current' in p.parts:continue
        d=plistlib.loads(p.read_bytes())
        frameworks.append({'framework':p.parts[-5], 'plist':relative(p),'sha256':digest(p),
                           'name':d.get('CFBundleName'),'identifier':d.get('CFBundleIdentifier'),
                           'packaged_version':d.get('CFBundleShortVersionString'),'bundle_build':d.get('CFBundleVersion')})
    save('framework-versions.json',frameworks)
    anchors=json.loads((ROOT/'recovered/source-anchors/address-source-paths.json').read_text())
    components=[]
    for section in sections:
        name=section['component']; repo=REPOS.get(name)
        entry={'component':name,'presence_evidence':[{'kind':'bundled_acknowledgement','file':section['source'],'line':section['source_line']}],
               'upstream_identity_status':'not_resolved','exact_build_revision_known':False,
               'byte_equivalence_to_arc':'not established'}
        if repo:
            check=checks.get(f'repository:{name}',{})
            if check.get('http_status')==200 and check.get('data',{}).get('full_name'):
                entry.update(upstream_identity_status='public upstream repository verified',
                             upstream_repository=check['data']['html_url'],
                             upstream_verification='upstream-checks.json:repository:'+name)
            else:
                entry['upstream_identity_status']='candidate repository verification unavailable'
        related=[]
        for f in frameworks:
            is_related=(name.lower()==(f['name'] or '').lower() or
                        (name=='Firebase' and (f['name'] or '').startswith('Firebase')) or
                        (name=='gRPC' and f['name'] in ('grpc','grpcpp')) or
                        (name=='abseil' and f['name']=='absl'))
            if is_related:related.append(f)
        if related:entry['packaged_frameworks']=related
        hits=[e for e in anchors if '/checkouts/'+name+'/' in e['source_path_literal']]
        if hits:
            entry['source_path_evidence']=[{'path_literal':e['source_path_literal'],'binary':e['binary'],'address':e['address']} for e in hits]
        if name in TAG_CANDIDATES:
            version,tag,basis=TAG_CANDIDATES[name]
            sha=verified_tag(checks,name)
            entry['version_evidence']={'packaged_version_label':version,'matching_basis':basis}
            if sha:
                entry['upstream_candidate']={'tag':tag,'commit':sha,'source_url':f'https://github.com/{repo}/tree/{tag}',
                                             'classification':'matching-version upstream candidate; no binary equivalence verification'}
        components.append(entry)
    js=ROOT/'recovered/readable-webui/boosts-editor.js'; code=js.read_text()
    for name,pattern in [('React',r'Ot\.version = "18\.1\.0"'),('DOMPurify',r'e\.version = "2\.3\.1"'),('ReactDOM',r'gr\.version = "18\.1\.0-next-22edb9f77-20220426"')]:
        match=re.search(pattern,code)
        entry={'component':name,'presence_evidence':[{'kind':'preserved_javascript_version_literal','file':relative(js),'line':code.count('\n',0,match.start())+1,'literal':match[0]}] if match else [],
               'exact_build_revision_known':False,'byte_equivalence_to_arc':'not established'}
        if name in TAG_CANDIDATES:
            version,tag,basis=TAG_CANDIDATES[name];sha=verified_tag(checks,name)
            entry['version_evidence']={'version':version,'basis':basis}
            if sha:entry['upstream_candidate']={'tag':tag,'commit':sha,'source_url':f'https://github.com/{REPOS[name]}/tree/{tag}','classification':'matching-version upstream source candidate'}
        else:
            sha=checks.get('commit:ReactDOM',{}).get('data',{}).get('sha')
            if sha:entry['upstream_candidate']={'commit':sha,'source_url':'https://github.com/facebook/react/tree/'+sha,'classification':'commit-prefix candidate from embedded ReactDOM version; build equivalence unproven'}
        components.append(entry)
    assets=[]
    asset_roots=[ROOT/'recovered/webui',ROOT/'recovered/boosts-editor',ROOT/'recovered/resources']
    for folder in asset_roots:
        for p in sorted(folder.rglob('*')):
            if not p.is_file() or p.suffix not in ('.js','.mjs','.css','.html','.h'):continue
            data=p.read_bytes()
            item={'path':relative(p),'bytes':len(data),'sha256':hashlib.sha256(data).hexdigest(),
                  'form':'deployed/generated source asset, not original authoring project',
                  'chromium_author_notice':b'The Chromium Authors' in data[:2048]}
            if p.is_relative_to(ROOT/'recovered/resources'):
                original=SNAPSHOT/p.relative_to(ROOT/'recovered/resources')
                if original.is_file():item['snapshot_bytes_match']=digest(original)==item['sha256']
            assets.append(item)
    save('preserved-source-assets.json',assets)
    headers=[a for a in assets if a['path'].endswith('.h')]
    components.append({'component':'Arc generated Mojo interface headers','presence_evidence':headers,
                       'classification':'Exact shipped generated interface declarations; implementation source and generator inputs are not recovered',
                       'public_upstream_match':'not established'})
    core=next(f for f in frameworks if f['identifier']=='company.thebrowser.browser.framework')
    components.append({'component':'Chromium / ArcCore','presence_evidence':[core],
                       'upstream_repository':'https://chromium.googlesource.com/chromium/src/',
                       'upstream_identity_status':'Chromium author notices preserved in deployed WebUI resources',
                       'chromium_noticed_assets':sum(a['chromium_author_notice'] for a in assets),
                       'exact_build_revision_known':False,
                       'version_caveat':'ArcCore package version alone does not prove the matching Chromium revision or Arc patch set. Version probe is recorded separately, not treated as a resolved source tag.'})
    components.append({'component':'Lottie version caveat','classification':'Framework CFBundleShortVersionString=1.0 is generic build metadata; no lottie-ios release selected from this value.'})
    components.append({'component':'openssl_grpc version caveat','classification':'Framework package version 0.0.32 does not establish an upstream OpenSSL or BoringSSL revision; no exact source mapping asserted.'})
    save('source-components.json',components)
    archive_state=json.loads((OUT/'archives.json').read_text()) if (OUT/'archives.json').exists() else {}
    summary={'acknowledged_components':len(sections),'manifest_records':len(components),
             'verified_public_repository_identities':sum(e.get('upstream_identity_status')=='public upstream repository verified' for e in components),
             'resolved_tag_or_commit_candidates':sum('upstream_candidate' in e for e in components),
             'preserved_source_assets':len(assets),'preserved_generated_headers':len(headers),
             'chromium_author_noticed_assets':sum(a['chromium_author_notice'] for a in assets),
             'downloaded_source_candidates':sum(a.get('status')=='extracted' for a in archive_state.values()),
             'candidate_archive_bytes':sum(a.get('archive_bytes',0) for a in archive_state.values()),
             'candidate_source_files':sum(a.get('regular_files',0) for a in archive_state.values()),
             'proven_byte_equivalent_upstream_components':0,
             'scope':'Local acknowledgements, framework metadata, preserved deployed resources and primary upstream metadata. No upstream code executed; no source repository is claimed to reconstruct Arc.'}
    save('summary.json',summary)
    stream=io.StringIO();writer=csv.writer(stream,delimiter='\t',lineterminator='\n')
    writer.writerow(['component','upstream_status','verified_source_candidate_url','candidate_commit','packaged_version'])
    for e in components:
        candidate=e.get('upstream_candidate',{});v=e.get('version_evidence',{})
        writer.writerow([e['component'],e.get('upstream_identity_status',''),candidate.get('source_url',''),candidate.get('commit',''),v.get('packaged_version_label',v.get('version',''))])
    (OUT/'source-components.tsv').write_text(stream.getvalue())
    page=['<!doctype html><meta charset="utf-8"><title>Source component provenance</title><style>body{font:16px system-ui;max-width:1100px;margin:3rem auto;padding:1rem}td,th{padding:.6rem;text-align:left;border-bottom:1px solid #ddd}p{line-height:1.5}code{overflow-wrap:anywhere}</style>',
          '<h1>Source component provenance</h1><p>Shipped version labels and public source candidates are recorded separately. A matching upstream version has not been proven byte-equivalent to Arc. Unknown revisions remain unknown.</p>',
          '<p>'+html.escape(json.dumps(summary))+'</p><table><tr><th>Component</th><th>Evidence</th><th>Verified source candidate</th></tr>']
    for e in components:
        candidate=e.get('upstream_candidate',{}); url=candidate.get('source_url',e.get('upstream_repository',''))
        label=candidate.get('tag',candidate.get('commit','public project identity only'))
        link='<a href="'+html.escape(url,quote=True)+'">'+html.escape(label)+'</a>' if url else 'Unresolved'
        page.append('<tr><td>'+html.escape(e['component'])+'</td><td>'+html.escape(e.get('upstream_identity_status',e.get('classification',str(e.get('version_evidence','')))))+'</td><td>'+link+'</td></tr>')
    page.append('</table><p>See source-components.json for individual evidence, archives.json for download hashes and extraction details, and preserved-source-assets.json for shipped file hashes.</p>')
    (OUT/'index.html').write_text('\n'.join(page))
    print(json.dumps(summary,indent=2))


def validate():
    state=json.loads((OUT/'archives.json').read_text())
    file_rows=[]
    archives=[]
    for name,entry in state.items():
        if entry.get('status')!='extracted':continue
        archive=ROOT/entry['archive'];destination=ROOT/entry['directory']
        assert digest(archive)==entry['archive_sha256'],archive
        checked=0
        with tarfile.open(archive,'r:gz') as tar:
            for member in tar:
                if not member.isfile():continue
                parts=PurePosixPath(member.name).parts
                assert not member.name.startswith('/') and '..' not in parts
                path=destination.joinpath(*parts[1:])
                assert path.is_file() and not path.is_symlink(),path
                with tar.extractfile(member) as source:
                    h=hashlib.sha256()
                    for block in iter(lambda:source.read(1024*1024),b''):h.update(block)
                actual=digest(path)
                assert actual==h.hexdigest(),path
                assert path.stat().st_mode & 0o111==0,path
                file_rows.append({'component':name,'path':relative(path),'sha256':actual,'bytes':path.stat().st_size})
                checked+=1
        assert checked==entry['regular_files']
        for license in entry['license_and_notice_files']:
            assert digest(ROOT/license['path'])==license['sha256']
        archives.append({'component':name,'archive_sha256':entry['archive_sha256'],
                         'regular_files_matched_to_archive':checked,'skipped_link_or_special_entries':len(entry['skipped_entries'])})
    save('upstream-file-hashes.json',file_rows)
    value={'status':'passed','archives':archives,'verified_regular_files':len(file_rows),
           'total_archive_bytes':sum(e.get('archive_bytes',0) for e in state.values()),
           'download_cap_bytes':MAX_DOWNLOAD,
           'scope':'Every extracted regular file compared with its official source archive; archive and license hashes checked; executable bits absent. Does not establish Arc binary/source equivalence.'}
    assert value['total_archive_bytes']<=MAX_DOWNLOAD
    save('validation.json',value)
    print(json.dumps(value,indent=2))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify-upstream',action='store_true')
    parser.add_argument('--download-verified',action='store_true')
    parser.add_argument('--validate',action='store_true')
    args=parser.parse_args()
    if args.verify_upstream:verify_upstream()
    if args.download_verified:download_verified()
    validate() if args.validate else build()
