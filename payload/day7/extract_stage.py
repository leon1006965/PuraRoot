#!/usr/bin/env python3
"""extract_stage.py — pull the AOSP stage set from the GSI image into out/,
verifying each source fits its device target (dwrap cannot extend files)."""
import subprocess, sys, os

IMG = "/home/leone/hwaudit/gsi/system-squeak-arm64-ab-vanilla.img"
OUT = "/home/leone/hwaudit/gsi/out"
ADB = ["/home/leone/platform-tools/adb", "-s", "53K0225925000515"]

# (gsi source, out name, device target)
BOOT = ["framework", "framework-graphics", "ext", "telephony-common",
        "voip-common", "ims-common", "core-icu4j"]
FILES = [
    ("/system/framework/framework.jar", "framework.jar.dw",
     "/system/framework/framework.jar"),
    ("/system/framework/framework-res.apk", "framework-res.apk.dw",
     "/system/framework/framework-res.apk"),
    ("/system/framework/services.jar", "services.jar.dw",
     "/system/framework/services.jar"),
    ("/system/framework/telephony-common.jar", "telephony-common.jar.dw",
     "/system/framework/telephony-common.jar"),
    ("/system/framework/voip-common.jar", "voip-common.jar.dw",
     "/system/framework/voip-common.jar"),
    ("/system/framework/ims-common.jar", "ims-common.jar.dw",
     "/system/framework/ims-common.jar"),
    ("/system/lib64/libandroid_runtime.so", "libandroid_runtime.so.dw",
     "/system/lib64/libandroid_runtime.so"),
    ("/system/lib64/libandroid_servers.so", "libandroid_servers.so.dw",
     "/system/lib64/libandroid_servers.so"),
    ("/system_ext/priv-app/SystemUI/SystemUI.apk", "SystemUI.apk.dw",
     "/system/priv-app/SystemUI/SystemUI.apk"),
    ("/system_ext/priv-app/Settings/Settings.apk", "Settings.apk.dw",
     "/system/priv-app/Settings/Settings.apk"),
    ("/system_ext/priv-app/Launcher3QuickStep/Launcher3QuickStep.apk",
     "Launcher3QuickStep.apk.dw", "/system/app/HwLauncher6/base-master.apk"),
    ("/system/priv-app/SettingsProvider/SettingsProvider.apk",
     "SettingsProvider.apk.dw",
     "/system/priv-app/SettingsProvider/SettingsProvider.apk"),
    ("/system/priv-app/PackageInstaller/PackageInstaller.apk",
     "PackageInstaller.apk.dw",
     "/system/priv-app/PackageInstaller/PackageInstaller.apk"),
    ("/system/etc/permissions/privapp-permissions-platform.xml",
     "privapp-permissions-platform.xml.dw",
     "/system/etc/permissions/privapp-permissions-platform.xml"),
]
for b in BOOT:
    FILES.append((f"/system/framework/arm64/boot-{b}.art",
                  f"boot-{b}.art.dw", f"/system/framework/arm64/boot-{b}.art"))
    FILES.append((f"/system/framework/arm64/boot-{b}.oat",
                  f"boot-{b}.oat.dw", f"/system/framework/arm64/boot-{b}.oat"))
    FILES.append((f"/system/framework/boot-{b}.vdex",
                  f"boot-{b}.vdex.dw", f"/system/framework/boot-{b}.vdex"))


def debugfs_stat(path):
    r = subprocess.run(["debugfs", "-R", f"stat {path}", IMG],
                       capture_output=True, text=True)
    for line in r.stdout.splitlines():
        if "Size:" in line and "Fragment" not in line:
            return int(line.split("Size:")[1].split()[0])
    return None


def debugfs_dump(src, dst):
    r = subprocess.run(["debugfs", "-R", f"dump {src} {dst}", IMG],
                       capture_output=True, text=True)
    return os.path.exists(dst) and os.path.getsize(dst) > 0


def device_sizes(targets):
    script = " ; ".join(f'echo "$(stat -c %s {t} 2>/dev/null || echo -1) {t}"'
                        for t in targets)
    r = subprocess.run(ADB + ["shell", script], capture_output=True,
                       text=True, timeout=120)
    sizes = {}
    for line in (r.stdout + r.stderr).splitlines():
        parts = line.strip().split()
        if len(parts) == 2 and parts[0].lstrip("-").isdigit():
            sizes[parts[1]] = int(parts[0])
    return sizes


def main():
    only_missing = "--new" in sys.argv
    dev = device_sizes(sorted(set(t for _, _, t in FILES)))
    bad, ok, skip = [], 0, 0
    for src, name, tgt in FILES:
        dst = os.path.join(OUT, name)
        gsz = debugfs_stat(src)
        if gsz is None:
            print(f"  GSI MISSING: {src}")
            bad.append(src)
            continue
        dsz = dev.get(tgt, -1)
        if dsz < 0:
            print(f"  DEVICE MISSING TARGET: {tgt}")
            bad.append(tgt)
            continue
        if gsz > dsz:
            print(f"  TOO BIG: {name} {gsz} > target {dsz} ({tgt})")
            bad.append(name)
            continue
        if only_missing and os.path.exists(dst) and os.path.getsize(dst) == gsz:
            skip += 1
            continue
        if debugfs_dump(src, dst) and os.path.getsize(dst) == gsz:
            print(f"  ok {name} {gsz} <= {dsz}")
            ok += 1
        else:
            print(f"  DUMP FAIL: {src}")
            bad.append(src)
    print(f"\nextracted {ok}, up-to-date {skip}, problems {len(bad)}")
    if bad:
        for b in bad: print("   !", b)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
