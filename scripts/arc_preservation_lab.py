#!/usr/bin/env python3
"""Build and run a network-denied, disposable Arc 1.167 lab. No host clock changes.

Always run through this launcher, never by opening the inner app bundle.
The launch command validates the same sandbox and instrumentation with a canary.
"""
import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import plistlib
import subprocess
import struct
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
LAB = ROOT / "working/preservation-lab"
APP = LAB / "Arc Offline Lab.app"
SOURCE = ROOT / "snapshots/Arc.app"
HOST_HOME = Path.home()
IDENTIFIER = "local.arc-preservation.lab"


def run(*args, **kwargs):
    return subprocess.run(list(map(str, args)), check=True, **kwargs)


def build():
    LAB.mkdir(parents=True, exist_ok=True)
    if not APP.exists():
        # APFS copy-on-write; the immutable snapshot is never signed or edited.
        run("/bin/cp", "-cR", SOURCE, APP)
        info = APP / "Contents/Info.plist"
        data = plistlib.loads(info.read_bytes())
        assert data["CFBundleVersion"] == "88045", "Unexpected snapshot build"
        data.update(CFBundleIdentifier=IDENTIFIER, CFBundleName="Arc Offline Lab",
                    SUAutomaticallyUpdate=False, SUEnableAutomaticChecks=False)
        for key in ("CFBundleURLTypes", "CFBundleDocumentTypes", "NSUserActivityTypes", "NSDockTilePlugIn", "LSEnvironment"):
            data.pop(key, None)
        data["SUFeedURL"] = "http://127.0.0.1:9/disabled"
        info.write_bytes(plistlib.dumps(data))
        # No Apple identity, cloud, push, or shared-keychain entitlements.
        entitlements = LAB / "entitlements.plist"
        entitlements.write_bytes(plistlib.dumps({"com.apple.security.cs.allow-jit": True,
                                                "com.apple.security.cs.disable-library-validation": True}))
    executable = APP / "Contents/MacOS/Arc"
    run("xcrun", "lipo", SOURCE / "Contents/MacOS/Arc", "-thin", "arm64", "-output", executable)
    data = bytearray(executable.read_bytes())
    ncmds, sizeofcmds = struct.unpack_from("<II", data, 16)
    name = b"@executable_path/../Frameworks/ArcLabGuard.dylib\0"
    size = (24 + len(name) + 7) & ~7
    start = 32 + sizeofcmds
    if any(data[start:start + size]): raise SystemExit("No empty Mach-O header padding for launch guard")
    command = struct.pack("<IIIIII", 0xc, size, 24, 0, 0x10000, 0x10000) + name
    data[start:start + size] = command.ljust(size, b"\0")
    struct.pack_into("<II", data, 16, ncmds + 1, sizeofcmds + size)
    executable.write_bytes(data)
    executable.chmod(0o755)
    run("xcrun", "clang", "-dynamiclib", ROOT / "scripts/arc_lab_guard.c", "-o", APP / "Contents/Frameworks/ArcLabGuard.dylib")
    obsolete = executable.with_name("Arc.original")
    if obsolete.exists(): obsolete.unlink()
    run("/usr/bin/xattr", "-cr", APP)
    run("/usr/bin/codesign", "--force", "--deep", "--sign", "-", "--entitlements", LAB / "entitlements.plist", APP)
    run("xcrun", "clang", "-dynamiclib", "-fobjc-arc", "-framework", "Foundation", "-framework", "Security", "-framework", "CloudKit",
        ROOT / "scripts/arc_lab_shim.m", "-o", LAB / "arc_lab_shim.dylib")
    run("xcrun", "clang", "-fobjc-arc", "-framework", "Foundation", "-framework", "Security",
        ROOT / "scripts/arc_lab_probe.m", "-o", LAB / "probe")
    print(APP)


def context(name, date):
    if not name.replace("-", "").replace("_", "").isalnum():
        raise SystemExit("Profile must be a simple name")
    profile = LAB / "profiles" / name
    home = profile / "home"
    for directory in (home / "Library/Application Support/Arc Offline Lab", home / "Library/Preferences",
                      home / "Library/Caches", home / "Downloads", profile / "tmp", profile / "cache", profile / "logs"):
        directory.mkdir(parents=True, exist_ok=True)
    profile.chmod(0o700)
    env = dict(os.environ)
    env.update(HOME=str(home), CFFIXED_USER_HOME=str(home), CFPREFERENCES_AVOID_DAEMON="1", ARC_LAB_HOME=str(home),
               ARC_LAB_LAUNCHER="1",
               ARC_LAB_HOST_HOME=str(HOST_HOME), TMPDIR=str(profile / "tmp") + "/",
               ARC_LAB_CACHE=str(profile / "cache") + "/", DYLD_INSERT_LIBRARIES=str(LAB / "arc_lab_shim.dylib"))
    env["ARC_LAB_CLOCK_OFFSET"] = str(int(dt.datetime.fromisoformat(date).replace(tzinfo=dt.timezone.utc).timestamp() - time.time())) if date else "0"
    # Deny writes everywhere except this profile. Block access to the real home,
    # with explicit read-only allowance for the copied app and harness.
    q = json.dumps
    policy = f'''(version 1)
(allow default)
(deny network*)
(allow network-bind network-inbound network-outbound (local unix-socket (path-prefix {q(str(profile))})))
(allow network-outbound (remote unix-socket (path-prefix {q(str(profile))})))
(deny file-write*)
(allow file-write* (subpath {q(str(profile))}) (literal "/dev/null"))
(deny file-read-data file-read-xattr (subpath {q(str(HOST_HOME))}))
(allow file-read-data file-read-xattr (subpath {q(str(LAB))}))
(deny mach-lookup (global-name "com.apple.securityd") (global-name "com.apple.SecurityServer")
 (global-name "com.apple.security.agent") (global-name "com.apple.cloudd")
 (global-name "com.apple.cfprefsd.agent") (global-name "com.apple.cfprefsd.daemon")
 (global-name "com.apple.nsurlsessiond") (global-name "com.apple.nsurlsessiond.private"))
(deny user-preference-read user-preference-write (preference-domain "company.thebrowser.Browser"))
(deny appleevent-send)
'''
    sandbox = profile / "isolation.sb"
    sandbox.write_text(policy)
    return profile, env, sandbox


def probe(name, date):
    profile, env, sandbox = context(name, date)
    canary = HOST_HOME / ".arc-preservation-canary"
    if canary.exists():
        raise SystemExit("Host canary already exists; refusing to overwrite")
    try:
        canary.write_text("original\n")
        cp = run("/usr/bin/sandbox-exec", "-f", sandbox, "/usr/bin/env", "DYLD_INSERT_LIBRARIES=" + str(LAB / "arc_lab_shim.dylib"), LAB / "probe", env=env,
                 capture_output=True, text=True, timeout=20)
        result = json.loads(cp.stdout)
        result["host_canary_unchanged"] = canary.read_text() == "original\n"
        expected = time.time() + int(env["ARC_LAB_CLOCK_OFFSET"])
        result["clock_verified"] = all(abs(result[k] - expected) < 10 for k in
                                        ("cf_unix", "ns_unix", "time_unix", "gettimeofday_unix"))
        result["home_verified"] = result["home"] == env["ARC_LAB_HOME"] == result["passwd_home"]
        result["passed"] = all(result[k] for k in ("host_canary_read_blocked", "host_canary_write_blocked",
                              "host_canary_unchanged", "lab_write_ok", "network_blocked", "clock_verified", "home_verified")) and result["keychain_status"] == -25300 and not result["preferences_synced"]
        (profile / "probe.json").write_text(json.dumps(result, indent=2))
        print(json.dumps(result, indent=2))
        if not result["passed"]:
            raise SystemExit("Isolation probe failed; Arc was not launched")
    finally:
        canary.unlink()
    return profile, env, sandbox


def seed(name):
    profile, _, _ = context(name, None)
    auth = profile / "home/Library/Application Support/Arc Offline Lab/StorableAuthState.json"
    if auth.exists():
        raise SystemExit("Auth state already exists; refusing to overwrite")
    auth.write_text(json.dumps({"version": 1, "session": {"finishedOnboarding": True, "wasExistingUser": True,
        "user": {"name": "Offline Lab", "id": "arc-offline-synthetic-user", "email": "offline@example.invalid",
                 "avatarUrl": "https://example.invalid/avatar.png", "createdAt": 725760000}}}, indent=2))
    print("Seeded synthetic local auth state; no real account or tokens")


def launch(name, date, synthetic_auth=False):
    profile, env, sandbox = probe(name, date)
    if synthetic_auth: env["ARC_LAB_SYNTHETIC_AUTH"] = "1"
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    log = profile / "logs" / (stamp + ".log")
    args = ["/usr/bin/sandbox-exec", "-f", str(sandbox), "/usr/bin/env", "DYLD_INSERT_LIBRARIES=" + str(LAB / "arc_lab_shim.dylib"), str(APP / "Contents/MacOS/Arc"),
            "--user-data-dir=" + str(profile / "home/Library/Application Support/Arc Offline Lab/User Data"),
            "--use-mock-keychain", "--disable-software-updater", "--no-first-run", "--no-default-browser-check",
            "--no-sandbox"]  # macOS cannot nest Chromium's sandbox inside this offline Seatbelt harness.
    if synthetic_auth: args += ["--onboarding-force-complete", "--onboarding-skip-wizard"]
    with log.open("w") as output:
        process = subprocess.Popen(args, env=env, stdout=output, stderr=subprocess.STDOUT, start_new_session=True, cwd=profile)
    record = {"pid": process.pid, "log": str(log), "date": date, "synthetic_auth": synthetic_auth, "clock_offset": env["ARC_LAB_CLOCK_OFFSET"], "argv": args}
    (profile / "last-launch.json").write_text(json.dumps(record, indent=2))
    print(json.dumps(record, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("build", "probe", "seed", "launch"))
    parser.add_argument("--profile", default="fresh")
    parser.add_argument("--date", help="Process wall clock in UTC, e.g. 2026-12-23T12:00:00")
    parser.add_argument("--synthetic-auth", action="store_true", help="Replace Firebase's local user/listeners with a synthetic identity (all network remains denied)")
    args = parser.parse_args()
    if args.action == "build": build()
    elif args.action == "probe": probe(args.profile, args.date)
    elif args.action == "seed": seed(args.profile)
    else: launch(args.profile, args.date, args.synthetic_auth)
