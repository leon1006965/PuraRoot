#!/usr/bin/env python3
"""regscan.py — for each register_* function in libandroid_runtime, extract
the (array, count) passed to AndroidRuntime::registerNativeMethods and list
entry names; diff against AOSP framework/services dex methods.
Usage: regscan.py <lar> <services.jar> <framework.jar>"""
import re, subprocess, sys, struct

lar, services, framework = sys.argv[1:4]
data = open(lar, "rb").read()

def u16(o): return struct.unpack_from("<H", data, o)[0]
def u32(o): return struct.unpack_from("<I", data, o)[0]
def u64(o): return struct.unpack_from("<Q", data, o)[0]

# PIE: vaddr == file offset (first PT_LOAD at0)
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

# --- symbols: register_* functions ---
syms = []
out = subprocess.run(["readelf", "-sW", lar], capture_output=True, text=True).stdout
for line in out.splitlines():
    m = re.search(r":\s+([0-9a-f]+)\s+\d+\s+FUNC\s+\S+\s+\S+\s+\S+\s+(\S*register_\S*)", line)
    if m:
        syms.append((int(m.group(1), 16), m.group(2)))
syms.sort()

# --- disasm ---
dis = subprocess.run(["aarch64-linux-gnu-objdump", "-d", "--no-show-raw-insn", lar],
                     capture_output=True, text=True).stdout
insns = []
for line in dis.splitlines():
    m = re.match(r"\s+([0-9a-f]+):\s+(\S+)\s*(.*)", line)
    if m:
        insns.append((int(m.group(1), 16), m.group(2), m.group(3)))
by_fn = {}
for i, (addr, mn, op) in enumerate(insns):
    by_fn[addr] = i

# registerNativeMethods@plt target (tail-branch resolution): plt at0x26dc40 area;
# we detect calls by looking for `bl <...registerNativeMethods...>`
RN_CALL = re.compile(r"bl\s+[0-9a-f]+ <_ZN7android14AndroidRuntime21registerNativeMethods")

def parse_array(start, count):
    out = []
    for i in range(count):
        b = start + i * 24
        if b + 24 > len(data):
            break
        n, s, f = struct.unpack_from("<QQQ", data, b)
        name, sig = rs(n), rs(s)
        if not name or not sig or not sig.startswith("("):
            break
        out.append((name, sig))
    return out

results = []   # (fn_name, fn_addr, call_addr, array_va, count, entries, class)
for fi, (faddr, fname) in enumerate(syms):
    fend = syms[fi + 1][0] if fi + 1 < len(syms) else faddr + 0x4000
    i = by_fn.get(faddr)
    if i is None:
        continue
    regs = {}   # reg -> val
    last_call = None
    pend = {}
    j = i
    while j < len(insns) and insns[j][0] < fend:
        addr, mn, op = insns[j]
        if mn == "adrp":
            m = re.match(r"(x\d+),\s+([0-9a-fx]+)", op)
            if m:
                try: regs[m.group(1)] = int(m.group(2), 16)
                except ValueError: pass
        elif mn == "adr":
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
                pend["cnt"] = int(m.group(1), 16) if m.group(1) else int(m.group(2))
                pend["cnt_addr"] = addr
        elif mn == "bl" and "registerNativeMethods" in op:
            arr = regs.get("x2")
            cnt = pend.get("cnt")
            if arr and cnt:
                entries = parse_array(arr, cnt)
                # class string: FindClass arg x1 (adrp/add before an ldr #48 call)
                results.append((fname, faddr, addr, arr, cnt, pend["cnt_addr"], entries))
            pend = {}
        elif mn == "blr":
            pass
        j += 1

# --- AOSP dex method sets ---
sys.path.insert(0, "/home/leone/hwaudit/tools")
import dexscan
aosp_methods = {}   # class -> set(names)
for jar in (services, framework):
    for d in dexscan.read_dex(jar):
        types, m_names, m_cls, class_methods, mso = dexscan.parse(d)
        for t in set(types):
            if t.startswith(("Lcom/android/server/", "Landroid/", "Lcom/android/internal/")):
                ms = class_methods(types.index(t))
                if ms:
                    aosp_methods.setdefault(t, set()).update(m[0] for m in ms)

print(f"register fns with arrays: {len(results)}")
missing_total = []
for fname, faddr, call, arr, cnt, cnt_addr, entries in results:
    # class: FindClass string = adrp/add x1 near ldr #48 in this fn
    i = by_fn.get(faddr)
    cls = None
    if i is not None:
        regs = {}
        j = i
        fend = faddr + 0x6000
        while j < len(insns) and insns[j][0] < fend:
            addr, mn, op = insns[j]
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
            elif mn == "ldr" and "#48]" in op and "x1" in regs:
                s = rs(regs["x1"])
                if s and "/" in s:
                    cls = s
                    break
            elif "registerNativeMethods" in op:
                break
            j += 1
    cdesc = "L" + cls.replace(".", "/") + ";" if cls else None
    ams = aosp_methods.get(cdesc)
    if ams is None:
        print(f"  ?? {fname[:60]} class={cls} (not in AOSP dex) cnt={cnt}")
        continue
    miss = [(i, n, s) for i, (n, s) in enumerate(entries) if n not in ams]
    if miss:
        print(f"  MISSING in {cls}: {[(i, n) for i, n, s in miss]} (cnt={cnt} @ {cnt_addr:#x})")
        missing_total.append((cls, cnt_addr, cnt, entries, miss))
print(f"\nclasses needing patches: {len(missing_total)}")
