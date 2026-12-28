#!/usr/bin/env python3
"""surgery5.py — SPEC5 (runtime-confirmed failing registrations) located via
the PROVEN class-string -> register fn -> registerNativeMethods(array,count)
method, diffed with remove-vs-repoint rules, applied to
out/libandroid_runtime.so.dw (patched base)."""
import re, subprocess, sys, struct
sys.path.insert(0, "/home/leone/hwaudit/tools")
import dexscan

SPEC = [  # (class_path_for_string, aosp_class_desc, dump_name, dump_sig)
    ("android/util/MemoryIntArray", "android/util/MemoryIntArray",
     "nativeOpen", "(IZI)J"),
    ("android/content/res/AssetManager", "android/content/res/AssetManager",
     "nativeSetDbidFlag", "(JZ)V"),
    ("android/content/res/ApkAssets", "android/content/res/ApkAssets",
     "nativeGetPackageName", "(J)Ljava/lang/String;"),
    ("android/os/Process", "android/os/Process",
     "setThreadGroupAndCpusetNative", "(II)V"),
    ("com/android/internal/os/BinderInternal", "com/android/internal/os/BinderInternal",
     "nSetTrackCalledPid", "(I)V"),
]
PATH = "/home/leone/hwaudit/gsi/out/libandroid_runtime.so.dw"
data = bytearray(open(PATH, "rb").read())

def rs(v):
    if 0 <= v < len(data):
        try:
            e = data.index(b"\x00", v)
            s = data[v:e]
            if s and all(32 <= b < 127 for b in s):
                return s.decode()
        except Exception:
            return None
    return None

aosp, aosp_names = {}, {}
for jar in ("/home/leone/hwaudit/gsi/out/services_aosp.jar",
            "/tmp/opencode/framework_aosp.jar"):
    for d in dexscan.read_dex(jar):
        types, m_names, m_cls, class_methods, mso = dexscan.parse(d)
        seen = set()
        for t in types:
            if t in seen or not t.startswith(("Landroid/", "Lcom/android/")):
                continue
            seen.add(t)
            try:
                ms = class_methods(types.index(t))
            except Exception:
                ms = []
            if ms:
                aosp.setdefault(t, set()).update((m[0], m[1]) for m in ms)
                aosp_names.setdefault(t, {}).update({m[0]: m[1] for m in ms})

dis = subprocess.run(["aarch64-linux-gnu-objdump", "-d", "--no-show-raw-insn", PATH],
                     capture_output=True, text=True).stdout
INSNS = []
for line in dis.splitlines():
    m = re.match(r"\s+([0-9a-f]+):\s+(\S+)\s+(.*)", line)
    if m:
        INSNS.append((int(m.group(1), 16), m.group(2), m.group(3)))

# register_* symbols
SYMS = []
out = subprocess.run(["readelf", "-sW", PATH], capture_output=True, text=True).stdout
for line in out.splitlines():
    m = re.search(r":\s+([0-9a-f]+)\s+\d+\s+FUNC\s+\S+\s+\S+\s+\S+\s+(\S*register_\S*)", line)
    if m:
        SYMS.append((int(m.group(1), 16), m.group(2)))
SYMS.sort()

def str_addr(s):
    return data.find(s.encode() + b"\x00")

def slots_to(addr):
    pat = struct.pack("<Q", addr)
    out, i = [], -1
    while True:
        i = data.find(pat, i + 1)
        if i < 0: break
        if i % 8 == 0: out.append(i)
    return out

def ref_count(base):
    """declared count: mov w3,#N + registerNativeMethods bl near a code ref to base"""
    refs, regs = [], {}
    for addr, mn, op in INSNS:
        if mn in ("adrp", "adr"):
            m = re.match(r"(x\d+),\s+([0-9a-fx]+)", op)
            if m:
                try: regs[m.group(1)] = int(m.group(2), 16)
                except ValueError: pass
        elif mn == "add":
            m = re.match(r"(x\d+),\s*(x\d+),\s*#(?:0x([0-9a-f]+)|(\d+))", op)
            if m and m.group(2) in regs:
                v = regs[m.group(2)] + (int(m.group(3), 16) if m.group(3) else int(m.group(4)))
                regs[m.group(1)] = v
                if v == base: refs.append(addr)
    for h0 in refs:
        pend = None
        for addr, mn, op in INSNS:
            if abs(addr - h0) > 0x1400: continue
            if mn == "mov" and op.startswith("w3,"):
                m = re.match(r"w3, #(?:0x([0-9a-f]+)|(\d+))", op)
                if m:
                    pend = (int(m.group(1), 16) if m.group(1) else int(m.group(2)), addr)
            elif mn == "bl" and "registerNativeMethods" in op and pend and pend[1] < addr:
                return pend
    return None

def find_calls(str_va):
    """addrs computing str_va"""
    regs, hits = {}, []
    for addr, mn, op in INSNS:
        if mn in ("adrp", "adr"):
            m = re.match(r"(x\d+),\s+([0-9a-fx]+)", op)
            if m:
                try: regs[m.group(1)] = int(m.group(2), 16)
                except ValueError: pass
        elif mn == "add":
            m = re.match(r"(x\d+),\s*(x\d+),\s*#(?:0x([0-9a-f]+)|(\d+))", op)
            if m and m.group(2) in regs:
                v = regs[m.group(2)] + (int(m.group(3), 16) if m.group(3) else int(m.group(4)))
                regs[m.group(1)] = v
                if v == str_va:
                    hits.append(addr)
    if not hits:
        return []
    first = min(hits)
    faddr = None
    for a, n in SYMS:
        if a <= first: faddr = a
        else: break
    if faddr is None:
        return []
    # walk faddr..first+0x600 tracking x2/w3
    results, regs, pend = [], {}, {}
    started = False
    for addr, mn, op in INSNS:
        if addr < faddr: continue
        if addr > first + 0x2400: break
        if mn in ("adrp", "adr"):
            m = re.match(r"(x\d+),\s+([0-9a-fx]+)", op)
            if m:
                try: regs[m.group(1)] = int(m.group(2), 16)
                except ValueError: pass
        elif mn == "add":
            m = re.match(r"(x\d+),\s*(x\d+),\s*#(?:0x([0-9a-f]+)|(\d+))", op)
            if m and m.group(2) in regs:
                v = regs[m.group(2)] + (int(m.group(3), 16) if m.group(3) else int(m.group(4)))
                regs[m.group(1)] = v
        elif mn == "mov" and op.startswith("w3,"):
            m = re.match(r"w3, #(?:0x([0-9a-f]+)|(\d+))", op)
            if m:
                pend = {"cnt": int(m.group(1), 16) if m.group(1) else int(m.group(2)),
                        "addr": addr}
        elif mn == "bl" and "registerNativeMethods" in op:
            if regs.get("x2") and pend:
                results.append((regs["x2"], pend["cnt"], pend["addr"]))
            pend = {}
    return results

def parse_array(start, count):
    out = []
    for i in range(count):
        b = start + i*24
        if b + 24 > len(data): break
        n, s, f = struct.unpack_from("<QQQ", data, b)
        name, sig = rs(n), rs(s)
        if not name or not sig or not sig.startswith("("): break
        out.append((name, sig))
    return out

APPLY = "--apply" in sys.argv
report = []
for cpath, cdesc, dname, dsig in SPEC:
    aset = aosp.get("L" + cdesc + ";", set())
    anames = aosp_names.get("L" + cdesc + ";", {})
    sva = str_addr(cpath)
    if sva < 0:
        print(f"  SKIP {cpath}: class string absent"); continue
    calls = find_calls(sva)
    if not calls:
        print(f"  SKIP {cpath}: register call not located"); continue
    done = False
    for arr, cnt, cnt_addr in calls:
        entries = parse_array(arr, cnt)
        if len(entries) != cnt: continue
        if (dname, dsig) not in entries: continue   # this is OUR class's array
        removes, repoints = [], []
        for i, e in enumerate(entries):
            if e in aset: continue
            name, sig = e
            if name in anames:
                repoints.append((i, name, sig, anames[name]))
            else:
                removes.append((i, name))
        if not removes and not repoints:
            print(f"  OK {cpath}: {cnt} entries all match AOSP"); done = True; break
        print(f"  {cpath} @array {arr:#x} cnt={cnt} @ {cnt_addr:#x}")
        if removes: print(f"    REMOVE {removes}")
        if repoints: print(f"    REPOINT {[(i, n, s, '->', t) for i, n, s, t in repoints]}")
        report.append((cpath, arr, cnt, cnt_addr, removes, repoints))
        done = True
        break
    if not done:
        # fallback: locate the entry via its sig-string pointer slot
        sva2 = data.find(dsig.encode() + b"\x00")
        entry_off = None
        if sva2 >= 0:
            for sl in slots_to(sva2):
                if sl >= 8:
                    n, s, f = struct.unpack_from("<QQQ", data, sl - 8)
                    if rs(n) == dname:
                        entry_off = sl - 8
                        break
        if entry_off is None:
            print(f"  SKIP {cpath}: entry not found via slots"); continue
        # walk back to boundary
        b = entry_off
        while True:
            n, s, f = struct.unpack_from("<QQQ", data, b - 24)
            if not (rs(n) and rs(s) and rs(s).startswith("(")): break
            b -= 24
        ci = ref_count(b)
        if not ci:
            print(f"  SKIP {cpath}: count not found for fallback base {b:#x}"); continue
        declared, cnt_addr = ci
        entries = parse_array(b, declared)
        if len(entries) != declared or (dname, dsig) not in entries:
            print(f"  SKIP {cpath}: fallback parse {len(entries)}/{declared}"); continue
        removes, repoints = [], []
        for i, e in enumerate(entries):
            if e in aset: continue
            name, sig = e
            if name in anames:
                repoints.append((i, name, sig, anames[name]))
            else:
                removes.append((i, name))
        print(f"  {cpath} (fallback) @array {b:#x} cnt={declared} @ {cnt_addr:#x}")
        if removes: print(f"    REMOVE {removes}")
        if repoints: print(f"    REPOINT {[(i, n, s, '->', t) for i, n, s, t in repoints]}")
        report.append((cpath, b, declared, cnt_addr, removes, repoints))

print(f"\nclasses to patch: {len(report)}")
if not APPLY:
    print("(dry run)"); sys.exit(0)

for cpath, base, declared, cnt_addr, removes, repoints in report:
    for i, name, old_sig, new_sig in repoints:
        sa = data.find(new_sig.encode() + b"\x00")
        if sa < 0:
            print(f"  !! {cpath}: AOSP sig for {name} absent"); continue
        struct.pack_into("<Q", data, base + i*24 + 8, sa)
        print(f"  {cpath}: repoint {name} -> {new_sig}")
    cur = declared
    rem = set(i for i, n in removes)
    while rem:
        i = min(rem)
        last = cur - 1
        if i != last:
            bi, bl = base + i*24, base + last*24
            data[bi:bi+24], data[bl:bl+24] = bytes(data[bl:bl+24]), bytes(data[bi:bi+24])
        cur -= 1
        rem.discard(i)
        if last in rem:
            rem.discard(last); rem.add(i)
    w = struct.unpack_from("<I", data, cnt_addr)[0]
    if (w & 0xFF800000) == 0x52800000:
        imm = (w >> 5) & 0xFFFF
        nw = (w & ~(0xFFFF << 5)) | ((imm - (declared - cur)) << 5)
        struct.pack_into("<I", data, cnt_addr, nw)
        print(f"  {cpath}: count {imm}->{imm - (declared - cur)} @ {cnt_addr:#x}")
    else:
        print(f"  !! {cpath}: count insn {w:#x}")

open(PATH, "wb").write(data)
print(f"wrote {PATH} ({len(data)} B)")
