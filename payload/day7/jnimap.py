#!/usr/bin/env python3
"""Map libandroid_servers.so register_* functions -> class -> native method names.
Each RegisterNatives call (vtable slot1720) is paired with the x2 array pointer
and w3 count live at the call site; class string comes from FindClass (slot48).
Usage: jnimap.py <so> <missing-names-file> [--full]
"""
import re, subprocess, sys, struct

so = sys.argv[1]
missing = set(l.strip() for l in open(sys.argv[2]) if l.strip())
FULL = '--full' in sys.argv

# --- symbols: register_* functions ---
syms = []
out = subprocess.run(['readelf', '-sW', so], capture_output=True, text=True).stdout
for line in out.splitlines():
    m = re.search(r'^\s*\d+:\s+([0-9a-f]+)\s+(\d+)\s+FUNC\s+\S+\s+\S+\s+\S+\s+(\S+)', line)
    if m:
        addr, size, name = int(m.group(1), 16), int(m.group(2)), m.group(3)
        if size and 'register_' in name:
            syms.append((addr, size, name))
syms.sort()

# --- section ranges ---
secs = {}
out = subprocess.run(['readelf', '-SW', so], capture_output=True, text=True).stdout
for line in out.splitlines():
    m = re.search(r'\s\.(rodata|data\.rel\.ro)\s+\S+\s+([0-9a-f]+)\s+[0-9a-f]+\s+([0-9a-f]+)', line)
    if m:
        addr, size = int(m.group(2), 16), int(m.group(3), 16)
        secs[m.group(1)] = (addr, addr + size)
ro_lo, ro_hi = secs['rodata']
dr_lo, dr_hi = secs['data.rel.ro']
data = open(so, 'rb').read()

def ro_str(addr):
    if not (ro_lo <= addr < ro_hi): return None
    try:
        end = data.index(b'\x00', addr)
    except ValueError:
        return None
    s = data[addr:end]
    if not s or not all(32 <= b < 127 for b in s): return None
    return s.decode('utf-8', 'replace')

# --- disassemble once ---
dis = subprocess.run(['aarch64-linux-gnu-objdump', '-d', '--no-show-raw-insn', so],
                     capture_output=True, text=True).stdout
insns = []
for line in dis.splitlines():
    m = re.match(r'\s+([0-9a-f]+):\s+(\S+)\s*(.*)', line)
    if m:
        insns.append((int(m.group(1), 16), m.group(2), m.group(3)))

def scan_func(fa, fsz):
    """-> (class_string_refs[], [(array_addr, count)])"""
    strrefs, calls = [], []
    regs = {}
    pend = None
    for addr, mn, op in [(a, m, o) for a, m, o in insns if fa <= a < fa + fsz]:
        if mn == 'adrp':
            m = re.match(r'(x\d+|w\d+),\s+([0-9a-fx]+)', op)
            if m:
                try: regs[m.group(1)] = int(m.group(2), 16)
                except ValueError: pass
        elif mn == 'adr':
            m = re.match(r'(x\d+),\s+([0-9a-fx]+)', op)
            if m:
                try:
                    val = int(m.group(2), 16)
                    regs[m.group(1)] = val
                    if ro_lo <= val < ro_hi: strrefs.append(val)
                except ValueError: pass
        elif mn == 'add':
            m = re.match(r'(x\d+),\s*(x\d+),\s*#(?:0x([0-9a-f]+)|(\d+))', op)
            if m and m.group(2) in regs:
                val = regs[m.group(2)] + (int(m.group(3), 16) if m.group(3) else int(m.group(4)))
                regs[m.group(1)] = val
                if ro_lo <= val < ro_hi: strrefs.append(val)
        elif mn == 'ldr' and '#1720]' in op:
            pend = {'arr': regs.get('x2'), 'w3': None}
        elif pend is not None and mn == 'mov' and op.startswith('w3,'):
            m = re.match(r'w3, #(?:0x([0-9a-f]+)|(\d+))', op)
            if m:
                pend['w3'] = int(m.group(1), 16) if m.group(1) else int(m.group(2))
        elif pend is not None and mn == 'blr':
            if pend['arr'] is not None and pend['w3']:
                calls.append((pend['arr'], pend['w3']))
            pend = None
    return strrefs, calls

def read_array(start, maxn):
    out = []
    for i in range(maxn):
        base = start + i*24
        if base + 24 > len(data): break
        n, s, fn = struct.unpack_from('<QQQ', data, base)
        name, sig = ro_str(n), ro_str(s)
        if not name or not re.match(r'^[A-Za-z_$][A-Za-z0-9_$]*$', name): break
        if not sig or not sig.startswith('('): break
        out.append((name, sig, fn))
    return out

results = {}   # cls -> {name: sig}
for addr, size, sname in syms:
    strrefs, calls = scan_func(addr, size)
    cls = None
    for a in strrefs:
        s = ro_str(a)
        if s and re.match(r'^(com|android)/[A-Za-z0-9_/$]+$', s):
            cls = s; break
    if not cls: continue
    for arr, cnt in calls:
        for nm, sg, fn in read_array(arr, cnt):
            results.setdefault(cls, {})[nm] = sg

print(f"classes with RegisterNatives arrays: {len(results)}")
total_missing = set()
for cls in sorted(results):
    miss = sorted(m for m in results[cls] if m in missing)
    if miss:
        print(f"MISSING on {cls}: {miss}")
        total_missing.update(miss)
unassigned = sorted(missing - total_missing - {'.so'})
print(f"\nmissing not in any parsed array ({len(unassigned)}): {unassigned}")
if FULL:
    for cls in sorted(results):
        if any(m in missing for m in results[cls]):
            print(f"{cls} ({len(results[cls])}): {sorted(results[cls])}")
