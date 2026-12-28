#!/usr/bin/env python3
"""surgery3.py — final per-class array surgery in EMUI libandroid_runtime.

Rules per JNINativeMethod entry (vs the AOSP class's (name,sig) set):
  - name absent from AOSP class      -> REMOVE entry (Huawei-only)
  - name present, sig differs        -> REPOINT entry's sig ptr to the
                                        AOSP sig string (keeps AOSP's
                                        declared native bindable)
Array base = the anchor name's pointer slot walked back to a candidate
that the CODE references (adrp/add) = the exact array the register call
passes; length = the declared mov w3 count (no boundary bleed).
Source: out/libandroid_runtime.so.dw (carries patch_emui_lar patches).
"""
import re, subprocess, sys, struct

sys.path.insert(0, "/home/leone/hwaudit/tools")
import dexscan

CLASSES = [
    "android/view/SurfaceControl",
    "android/view/Surface",
    "android/view/InputEventReceiver",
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

aosp = {}       # class -> {(name,sig)}
aosp_names = {} # class -> {name: sig}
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

def code_refs(target):
    """does any adrp/add compute `target`?"""
    regs = {}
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
                if v == target:
                    return True
    return False

def str_addr(name):
    return data.find(name.encode() + b"\x00")

def slots_to(addr):
    pat = struct.pack("<Q", addr)
    out, i = [], -1
    while True:
        i = data.find(pat, i + 1)
        if i < 0: break
        if i % 8 == 0: out.append(i)
    return out

def valid_entry(off):
    n, s, f = struct.unpack_from("<QQQ", data, off)
    name, sig = rs(n), rs(s)
    return bool(name and sig and sig.startswith("(")
                and re.match(r"^[A-Za-z_$][A-Za-z0-9_$]*$", name))

def count_insn(arr):
    regs, pend = {}, None
    h0 = None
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
                if v == arr and h0 is None:
                    h0 = addr
    if h0 is None: return None
    pend = None
    for addr, mn, op in INSNS:
        if addr < h0 or addr > h0 + 0x1400: continue
        if mn == "mov" and op.startswith("w3,"):
            m = re.match(r"w3, #(?:0x([0-9a-f]+)|(\d+))", op)
            if m:
                pend = (int(m.group(1), 16) if m.group(1) else int(m.group(2)), addr)
        elif mn == "bl" and "registerNativeMethods" in op and pend:
            return pend
    return None

APPLY = "--apply" in sys.argv
report = []
for cls in CLASSES:
    cdesc = "L" + cls + ";"
    aset = aosp.get(cdesc)
    anames = aosp_names.get(cdesc)
    if not aset:
        print(f"  SKIP {cls}: no AOSP methods"); continue
    # anchor: an AOSP-owned name that has pointer slots
    anchor = None
    for name in sorted(anames):
        a = str_addr(name)
        if a < 0: continue
        for sl in slots_to(a):
            # candidate bases: sl - k*24, code-referenced
            for k in range(0, 300):
                cand = sl - k * 24
                if cand < 0: break
                if valid_entry(cand) and code_refs(cand):
                    anchor = (cand, name, sl)
                    break
            if anchor: break
        if anchor: break
    if not anchor:
        # fallback: first slot without code-ref requirement
        for name in sorted(anames):
            a = str_addr(name)
            if a < 0: continue
            for sl in slots_to(a):
                for k in range(0, 300):
                    cand = sl - k * 24
                    if cand < 0: break
                    if valid_entry(cand):
                        anchor = (cand, name, sl); break
                if anchor: break
            if anchor: break
    if not anchor:
        print(f"  SKIP {cls}: no array found"); continue
    base, aname, _ = anchor
    ci = count_insn(base)
    if not ci:
        print(f"  SKIP {cls}: count insn not found"); continue
    declared, cnt_addr = ci
    entries = []
    ok = True
    for i in range(declared):
        off = base + i * 24
        if not valid_entry(off):
            ok = False; break
        n, s, f = struct.unpack_from("<QQQ", data, off)
        entries.append((rs(n), rs(s)))
    if not ok or len(entries) != declared:
        print(f"  SKIP {cls}: array parse failed ({len(entries)}/{declared})"); continue
    removes, repoints = [], []
    for i, e in enumerate(entries):
        if e in aset: continue
        name, sig = e
        if name in anames:
            repoints.append((i, name, sig, anames[name]))
        else:
            removes.append((i, name))
    if not removes and not repoints:
        print(f"  OK {cls}: {declared} entries all match AOSP"); continue
    print(f"  {cls} @array {base:#x} cnt={declared} @ {cnt_addr:#x}")
    if removes: print(f"    REMOVE {removes}")
    if repoints: print(f"    REPOINT {[(i, n, s, '->', t) for i, n, s, t in repoints]}")
    report.append((cls, base, declared, cnt_addr, removes, repoints, entries, anames))

print(f"\nclasses to patch: {len(report)}")
if not APPLY:
    print("(dry run)"); sys.exit(0)

for cls, base, declared, cnt_addr, removes, repoints, entries, anames in report:
    #1. sig repoints (write u64 at entry+8) — do first, entries unmoved
    for i, name, old_sig, new_sig in repoints:
        sa = str_addr(new_sig)
        if sa < 0:
            print(f"  !! {cls}: AOSP sig string for {name} absent — repoint skipped")
            continue
        struct.pack_into("<Q", data, base + i*24 + 8, sa)
        print(f"  {cls}: repoint {name} sig -> {new_sig} @ {base+i*24+8:#x}")
    #2. removals (swap with last, dec count)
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
        print(f"  {cls}: count {imm}->{imm - (declared - cur)} @ {cnt_addr:#x}")
    else:
        print(f"  !! {cls}: count insn {w:#x}")

open(PATH, "wb").write(data)
print(f"wrote {PATH} ({len(data)} B)")
