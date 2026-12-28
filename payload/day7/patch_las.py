#!/usr/bin/env python3
"""patch_las.py — adapt GSI libandroid_servers.so to the Huawei device:
 1. clear DF_BIND_NOW / DF_1_NOW (lazy binding: renamed libs' symbols only
    resolve if actually called)
 2. rename8 DT_NEEDED entries whose files don't exist on the device to
    existing libs (string-in-place; shorter names are NUL-padded)
 3. stub the2 Samsung light-HAL PLT entries (called at JNI registration)
    with `mov x0,#0; ret` so they never hit the resolver
Source: libandroid_servers.so.gsi (pristine GSI copy) -> libandroid_servers.so.dw
"""
import struct, shutil, os, sys

OUT = "/home/leone/hwaudit/gsi/out"
SRC = os.path.join(OUT, "libandroid_servers.so.gsi")
DST = os.path.join(OUT, "libandroid_servers.so.dw")

RENAMES = {
    b"libadb_pairing_server.so": b"liblog.so",
    b"libadb_pairing_connection.so": b"libbase.so",
    b"libnativehelper.so": b"libutils.so",
    b"libstatspull.so": b"libbase.so",
    b"libstatssocket.so": b"libbase.so",
    b"vendor.samsung.hardware.light@2.0.so": b"libhardware.so",
    b"vendor.samsung.hardware.light@3.0.so": b"libhardware.so",
    b"vendor.samsung.hardware.miscpower@2.0.so": b"libhardware.so",
}
# PLT stub vaddrs (from objdump) -> mov x0,#0; ret
#   b9b30/b9b40  ISecLight/ISehLight::getService (LightsService, boot-time)
#   b9b10/b9b20  sp<ISecLight>/sp<ISehLight>::~sp (scope exit after getService)
#   b8ed0/ef0/f00 pairing_server_* (adb pairing only; never called at boot)
STUBS = [0xB9B30, 0xB9B40, 0xB9B10, 0xB9B20, 0xB8ED0, 0xB8EF0, 0xB8F00]
STUB_BYTES = bytes.fromhex("000080d2c0035fd6")

if not os.path.exists(SRC):
    shutil.copy(DST, SRC)  # first run: .dw is still pristine GSI
data = bytearray(open(SRC, "rb").read())

def u16(o): return struct.unpack_from("<H", data, o)[0]
def u32(o): return struct.unpack_from("<I", data, o)[0]
def u64(o): return struct.unpack_from("<Q", data, o)[0]

e_phoff, e_phentsize, e_phnum = u64(0x20), u16(0x36), u16(0x38)
loads, dyn = [], None
for i in range(e_phnum):
    p = e_phoff + i * e_phentsize
    p_type, p_flags = u32(p), u32(p + 4)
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

# dynstr: DT_STRTAB (5)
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

renamed = needed_seen = 0
for tag, val, eoff in entries:
    if tag == 1:  # DT_NEEDED
        needed_seen += 1
        s = bytes(data[dynstr + val:dynstr + val + 80])
        s = s[:s.index(0)]
        if s in RENAMES:
            new = RENAMES[s]
            assert len(new) <= len(s), s
            data[dynstr + val:dynstr + val + len(s) + 1] = new + b"\0" * (len(s) + 1 - len(new))
            print(f"  NEEDED {s.decode()} -> {new.decode()}")
            renamed += 1
    elif tag == 0x1E:  # DT_FLAGS
        old = val
        val &= ~0x8  # DF_BIND_NOW
        struct.pack_into("<Q", data, eoff + 8, val)
        print(f"  DT_FLAGS {old:#x} -> {val:#x}")
    elif tag == 0x6FFFFFFB:  # DT_FLAGS_1
        old = val
        val &= ~0x1  # DF_1_NOW
        struct.pack_into("<Q", data, eoff + 8, val)
        print(f"  DT_FLAGS_1 {old:#x} -> {val:#x}")

for va in STUBS:
    fo = v2f(va)
    old = bytes(data[fo:fo + 8])
    data[fo:fo + 8] = STUB_BYTES
    print(f"  STUB @{va:#x}: {old.hex()} -> {STUB_BYTES.hex()}")

assert renamed == len(RENAMES), f"renamed {renamed}/{len(RENAMES)}"
open(DST, "wb").write(data)
print(f"wrote {DST} ({len(data)} B, {needed_seen} DT_NEEDED total)")
