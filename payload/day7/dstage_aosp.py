#!/usr/bin/env python3
"""dstage_aosp.py — stage the full AOSP userspace set (35 files + flag).

Import of dstage with the AOSP TARGETS table. Every source was size-checked
against its device target by extract_stage.py (dwrap cannot extend files).
Run ONLY while the stall is live (payload holding the zygote slot).
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dstage

BOOT = ["framework", "framework-graphics", "ext", "telephony-common",
        "voip-common", "ims-common", "core-icu4j"]

dstage.TARGETS = {
    # small/stable files first; the boot-critical trio (boot images,
    # framework-res, framework.jar) goes LAST — page-cache eviction of
    # early-staged files caused the attempt5 "Invalid offset" CNFE.
    "telephony-common.jar.dw": "/system/framework/telephony-common.jar",
    "voip-common.jar.dw": "/system/framework/voip-common.jar",
    "ims-common.jar.dw": "/system/framework/ims-common.jar",
    "libandroid_runtime.so.dw": "/system/lib64/libandroid_runtime.so",
    "libandroid_servers.so.dw": "/system/lib64/libandroid_servers.so",
    "SystemUI.apk.dw": "/system/priv-app/SystemUI/SystemUI.apk",
    "Settings.apk.dw": "/system/priv-app/Settings/Settings.apk",
    "Launcher3QuickStep.apk.dw": "/system/app/HwLauncher6/base-master.apk",
    "SettingsProvider.apk.dw":
        "/system/priv-app/SettingsProvider/SettingsProvider.apk",
    "PackageInstaller.apk.dw":
        "/system/priv-app/PackageInstaller/PackageInstaller.apk",
    "privapp-permissions-platform.xml.dw":
        "/system/etc/permissions/privapp-permissions-platform.xml",
    "services.jar.dw": "/system/framework/services.jar",
    "flag_notice.txt": "/system/etc/NOTICE.txt",
}
for b in BOOT:
    dstage.TARGETS[f"boot-{b}.art.dw"] = f"/system/framework/arm64/boot-{b}.art"
    dstage.TARGETS[f"boot-{b}.oat.dw"] = f"/system/framework/arm64/boot-{b}.oat"
    dstage.TARGETS[f"boot-{b}.vdex.dw"] = f"/system/framework/boot-{b}.vdex"
# freshest last: read within the first second of the jumped zygote
dstage.TARGETS["framework-res.apk.dw"] = "/system/framework/framework-res.apk"
dstage.TARGETS["framework.jar.dw"] = "/system/framework/framework.jar"

if __name__ == "__main__":
    names = sys.argv[1:] or list(dstage.TARGETS)
    ok = fail = 0
    for n in names:
        try:
            if dstage.stage(n):
                ok += 1
            else:
                fail += 1
        except Exception as e:
            print(f"  EXC: {e}")
            fail += 1
    print(f"\nstaged {ok} ok, {fail} failed")
    sys.exit(0 if fail == 0 else 1)
