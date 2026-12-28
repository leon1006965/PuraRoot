#!/usr/bin/env python3
"""patch_lar.py — GSI libandroid_runtime adapted to the Huawei device:
the2 missing DT_NEEDED libs (spatializer-aidl-cpp.so: zero relocations,
libandroidicu.so: zero imports) are renamed in place to existing libs.
Source: libandroid_runtime.so.gsi -> libandroid_runtime.so.dw"""
import shutil, os

OUT = "/home/leone/hwaudit/gsi/out"
SRC = os.path.join(OUT, "libandroid_runtime.so.gsi")
DST = os.path.join(OUT, "libandroid_runtime.so.dw")

RENAMES = {
    b"spatializer-aidl-cpp.so": b"libbase.so",
    b"libandroidicu.so": b"liblog.so",
}

if not os.path.exists(SRC):
    shutil.copy(DST, SRC)
data = bytearray(open(SRC, "rb").read())

import struct
def u16(o): return struct.unpack_from("<H", data, o)[0]
def u32(o): return struct.unpack_from("<I", data, o)[0]
def u64(o): return struct.unpack_from("<Q", data, o)[0]

e_phoff, e_phentsize, e_phnum = u64(0x20), u16(0x36), u16(0x38)
loads, dyn = [], None
for i in range(e_phnum):
    p = e_phoff + i * e_phentsize
    p_type = u32(p)
    p_offset, p_vaddr, p_filesz = u64(p + 8), u64(p + 16), u64(p + 32)
    if p_type == 1:
        loads.append((p_vaddr, p_offset, p_filesz))
    elif p_type == 2:
        dyn = (p_offset, p_filesz)

def v2f(v):
    for lo, off, sz in loads:
        if lo <= v < lo + sz:
            return off + (v - lo)
    raise ValueError(hex(v))

dynstr_vaddr = None
off, size = dyn
entries = []
while True:
    tag, val = u64(off), u64(off + 8)
    entries.append((tag, val, off))
    if tag == 0:
        break
    off += 16
    if tag == 5:
        dynstr_vaddr = val
dynstr = v2f(dynstr_vaddr)

renamed = 0
for tag, val, eoff in entries:
    if tag == 1:  # DT_NEEDED
        s = bytes(data[dynstr + val:dynstr + val + 80])
        s = s[:s.index(0)]
        if s in RENAMES:
            new = RENAMES[s]
            assert len(new) <= len(s), s
            data[dynstr + val:dynstr + val + len(s) + 1] = \
                new + b"\0" * (len(s) + 1 - len(new))
            print(f"  NEEDED {s.decode()} -> {new.decode()}")
            renamed += 1
assert renamed == len(RENAMES), f"renamed {renamed}/{len(RENAMES)}"
open(DST, "wb").write(data)
print(f"wrote {DST} ({len(data)} B)")
