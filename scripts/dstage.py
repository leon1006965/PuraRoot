#!/usr/bin/env python3
"""dstage.py — push the repack payload set and dwrap it onto /system.

The kTLS write primitive handles ~45056 bytes (11 pages) per connection
(measured), so each file is split into32 KB windows on-device
(u466 mkslice) and each window is dwrap'ed in its own adb call (fresh
socket = fresh budget), followed by a streaming full-file verify
(u466 vfy). One piped shell script per file keeps roundtrips low.

Usage: dstage.py [--test]     (--test = flag file only, sanity check)
"""
import math
import os
import subprocess
import sys

ADB = ["/home/leone/platform-tools/adb", "-s", "53K0225925000515"]
OUT = "/home/leone/hwaudit/gsi/out"
STG = "/data/local/tmp/stg"
CHUNK = 32768

TARGETS = {
    "framework.jar.dw": "/system/framework/framework.jar",
    "services.jar.dw": "/system/framework/services.jar",
    "framework-res.apk.dw": "/system/framework/framework-res.apk",
    "telephony-common.jar.dw": "/system/framework/telephony-common.jar",
    "voip-common.jar.dw": "/system/framework/voip-common.jar",
    "ims-common.jar.dw": "/system/framework/ims-common.jar",
    "framework-graphics.jar.dw": "/system/framework/framework-graphics.jar",
    "Settings.apk.dw": "/system/priv-app/Settings/Settings.apk",
    "services.odex.nz": "/system/framework/oat/arm64/services.odex",
    "services.vdex.nz": "/system/framework/oat/arm64/services.vdex",
    "services.art.nz": "/system/framework/oat/arm64/services.art",
    "Settings.odex.nz": "/system/priv-app/Settings/oat/arm64/Settings.odex",
    "Settings.vdex.nz": "/system/priv-app/Settings/oat/arm64/Settings.vdex",
    "flag_notice.txt": "/system/etc/NOTICE.txt",
}


def adb_shell(script, timeout=900):
    r = subprocess.run(ADB + ["shell", "sh"], input=script.encode(),
                       capture_output=True, timeout=timeout)
    return (r.stdout + r.stderr).decode(errors="replace")


def stage(name):
    tgt = TARGETS[name]
    src_local = os.path.join(OUT, name)
    size = os.path.getsize(src_local)
    nwin = math.ceil(size / CHUNK)
    remote = f"{STG}/{name}"
    base = f"{STG}/{name}.w"
    print(f"== {name} ({size} B -> {tgt}, {nwin} windows) ==")
    r = subprocess.run(ADB + ["push", src_local, remote],
                       capture_output=True, timeout=600)
    if b"error" in r.stderr:
        print("  PUSH FAILED:", r.stderr.decode())
        return False
    out = adb_shell(f"/data/local/tmp/u466 mkslice {remote} {base} {CHUNK}\n",
                    timeout=300)
    if "windows" not in out:
        print("  MKSLICE FAILED:", out.strip()[:300])
        return False
    lines = []
    for i in range(nwin):
        lines.append(f"/data/local/tmp/u466 dwrap {tgt} {base}.{i:04d} "
                     f"{i * CHUNK} || echo FAILWIN_{i}")
    lines.append(f"/data/local/tmp/u466 vfy {tgt} {remote} || echo VFAIL")
    lines.append(f"rm -f {base}.* {remote}")
    lines.append("echo __STAGE_DONE__")
    out = adb_shell("\n".join(lines) + "\n",
                    timeout=900 + nwin * 2)
    if "__STAGE_DONE__" not in out:
        print("  SCRIPT DID NOT FINISH:", out.strip()[-400:])
        return False
    fails = [l for l in out.splitlines()
             if "FAILWIN_" in l or "VFAIL" in l or "DIFF" in l]
    if fails:
        print("  FAILED:", fails[:5])
        return False
    if "VERIFIED" not in out:
        print("  no verify line:", out.strip()[-300:])
        return False
    print(f"  OK ({nwin} windows verified)")
    return True


def main():
    names = (["flag_notice.txt"] if "--test" in sys.argv
             else list(TARGETS))
    ok = fail = 0
    for n in names:
        try:
            if stage(n):
                ok += 1
            else:
                fail += 1
        except Exception as e:
            print(f"  EXC: {e}")
            fail += 1
    print(f"\nstaged {ok} ok, {fail} failed")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
