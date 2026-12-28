#!/usr/bin/env python3
"""aps2.py — decode Android packed .rela.dyn (APS2), report symbol-dependent
eager relocations. Format (verified vs Ghidra/bionic): magic, sleb count,
sleb baseOffset, then groups: sleb gsize, sleb gflags, [gdelta][ginfo][gaddend],
per-reloc data unless fully grouped."""
import struct, sys

so = sys.argv[1] if len(sys.argv) > 1 else \
    "/home/leone/hwaudit/gsi/out/libandroid_servers.so.dw"
data = open(so, "rb").read()

def u16(o): return struct.unpack_from("<H", data, o)[0]
def u32(o): return struct.unpack_from("<I", data, o)[0]
def u64(o): return struct.unpack_from("<Q", data, o)[0]

e_shoff = u64(0x28); e_shentsize = u16(0x3A); e_shnum = u16(0x3C)
e_shstrndx = u16(0x3E)
sho = e_shoff + e_shstrndx * e_shentsize
shstr_off = u64(sho + 24)
secs = {}
for i in range(e_shnum):
    p = e_shoff + i * e_shentsize
    name_off = u32(p)
    nm = data[shstr_off + name_off:data.index(b"\0", shstr_off + name_off)]
    secs[nm.decode()] = (u64(p + 24), u64(p + 32))

sym_off, sym_size = secs[".dynsym"]
str_off, str_size = secs[".dynstr"]
def sym_name(idx):
    p = sym_off + idx * 24
    no = u32(p)
    return data[str_off + no:data.index(b"\0", str_off + no)].decode()

rel_off, rel_size = secs[".rela.dyn"]
stream = data[rel_off:rel_off + rel_size]
assert stream[:4] == b"APS2", stream[:4]
pos = 4

def sleb():
    global pos
    n, sh = 0, 0
    while True:
        b = stream[pos]; pos += 1
        n |= (b & 0x7F) << sh; sh += 7
        if not (b & 0x80):
            if b & 0x40: n -= 1 << sh
            return n

count = sleb()
base = sleb()
r_offset = base
entries = []
remaining = count
while remaining > 0 and pos < len(stream):
    gsize = sleb()
    gflags = sleb()
    by_info = gflags & 1; by_delta = gflags & 2
    by_addend = gflags & 4; has_addend = gflags & 8
    gdelta = sleb() if by_delta else 0
    ginfo = sleb() if by_info else 0
    if by_addend and has_addend: sleb()
    if by_delta and by_info and (not has_addend or by_addend):
        for _ in range(gsize):
            r_offset += gdelta
            entries.append((r_offset, ginfo))
    else:
        for _ in range(gsize):
            if by_delta: r_offset += gdelta
            else: r_offset += sleb()
            info = ginfo if by_info else sleb()
            if has_addend and not by_addend: sleb()
            entries.append((r_offset, info))
    remaining -= gsize

print(f"total relocs: {len(entries)} (header count {count})")
types = {}
nonrel = []
for off, info in entries:
    typ = info & 0xFFFFFFFF
    types[typ] = types.get(typ, 0) + 1
    if typ != 0x403:
        nonrel.append((off, typ, info >> 32))
TYPENAME = {0x400: "ABS64", 0x401: "JUMP_SLOT", 0x402: "GLOB_DAT",
            0x403: "RELATIVE", 0x408: "IRELATIVE"}
print("types:", {TYPENAME.get(k, hex(k)): v for k, v in sorted(types.items())})
CONCERN = ("spatializer", "icu", "samsung", "adb_pair", "statspull",
           "statssocket", "nativehelper")
print(f"non-RELATIVE: {len(nonrel)}")
worried = []
for off, typ, sym in nonrel:
    n = sym_name(sym)
    if any(c in n.lower() for c in CONCERN):
        worried.append((off, TYPENAME.get(typ, hex(typ)), n))
print("CONCERN eager (must be none):")
for w in worried: print("  ", w)
jl = [(TYPENAME.get(info & 0xFFFFFFFF, hex(info & 0xFFFFFFFF)),
       sym_name(info >> 32)) for off, info in entries
      if (info & 0xFFFFFFFF) != 0x403
      and any(c in sym_name(info >> 32).lower() for c in CONCERN)]
from collections import Counter
print("concern non-relative by type:", Counter(jl))
