#!/usr/bin/env python3
"""NOP the cbz-to-fail after GetMethodID at EMUI's per-method check sites
for the runtime-confirmed failing names (libart logs these via RegisterNatives)."""
import re, subprocess, struct, sys
PATH = "/home/leone/hwaudit/gsi/out/libandroid_runtime.so.dw"
data = bytearray(open(PATH, "rb").read())
NAMES = ["nativeOpen", "nativeSetDbidFlag", "nativeGetPackageName",
         "setThreadGroupAndCpusetNative", "nSetTrackCalledPid"]
dis = subprocess.run(["aarch64-linux-gnu-objdump", "-d", "--no-show-raw-insn", PATH],
                     capture_output=True, text=True).stdout
insns = []
for line in dis.splitlines():
    m = re.match(r"\s+([0-9a-f]+):\s+(\S+)\s+(.*)", line)
    if m: insns.append((int(m.group(1),16), m.group(2), m.group(3)))
# string addrs
addrs = {}
for n in NAMES:
    a = data.find(n.encode()+b"\0")
    if a >= 0: addrs[n] = a
# find xrefs (adrp/add) -> then the GetMethodID blr + cbz after
regs, xrefs = {}, []
for addr, mn, op in insns:
    if mn in ("adrp","adr"):
        m = re.match(r"(x\d+),\s+([0-9a-fx]+)", op)
        if m:
            try: regs[m.group(1)] = int(m.group(2),16)
            except ValueError: pass
    elif mn == "add":
        m = re.match(r"(x\d+),\s*(x\d+),\s*#(?:0x([0-9a-f]+)|(\d+))", op)
        if m and m.group(2) in regs:
            v = regs[m.group(2)] + (int(m.group(3),16) if m.group(3) else int(m.group(4)))
            regs[m.group(1)] = v
            for n, a in addrs.items():
                if v == a: xrefs.append((addr, n))
print("xrefs:", [(hex(a), n) for a, n in xrefs])
NOP = bytes.fromhex("1f2003d5")
patched = []
for xa, name in xrefs:
    # walk forward: find blr (GetMethodID) then the cbz after it
    i = next((k for k,(a,m,o) in enumerate(insns) if a == xa), None)
    if i is None: continue
    seen_blr = False
    for k in range(i, min(i+40, len(insns))):
        a, mn, op = insns[k]
        if mn == "blr": seen_blr = True
        elif seen_blr and mn == "cbz":
            patched.append((a, name, op))
            break
print("cbz to patch:", [(hex(a), n, o[:30]) for a, n, o in patched])
if "--apply" in sys.argv:
    for a, n, o in patched:
        data[a:a+4] = NOP
    open(PATH, "wb").write(data)
    print(f"NOPed {len(patched)} check-cbz")
