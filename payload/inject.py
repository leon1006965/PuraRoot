#!/usr/bin/env python3
"""inject.py — splice the zhook blob into stock app_process64.

Stock layout facts (verified on LMR-L29 app_process64, sha 0ca25e6a):
  - ET_DYN, e_entry 0x2000,11 PHDRs (no free slot -> grow, don't add)
  - RX PT_LOAD: vaddr/file0x2000, filesz0x1250 (ends0x3250 = .plt end)
  - file/VA0x3250..0x4000 = section-free padding (RW starts at0x4000)
  - no GNU property note -> BTI unenforced; entry starts `bti j`

Result (.z1i): e_entry ->0x3250 (zhook), RX filesz/memsz ->0x2000,
blob at file offset0x3250. Section headers untouched (still parseable).
"""
import struct
import sys

ORIG, BLOB, OUT = sys.argv[1], sys.argv[2], sys.argv[3]
VADDR = 0x3250
FILESZ_NEW = 0x2000  # 0x2000..0x4000

img = bytearray(open(ORIG, "rb").read())
blob = open(BLOB, "rb").read()
if len(img) != 20408:
    sys.exit(f"unexpected orig size {len(img)}")
if VADDR + len(blob) > 0x4000:
    sys.exit(f"blob too big: {VADDR}+{len(blob)} > 0x4000")
if bytes(img[VADDR:VADDR + len(blob)]) == blob:
    sys.exit("already injected?")

orig_entry = struct.unpack_from("<Q", img, 24)[0]

# grow the RX PT_LOAD (type=1, flags=5, vaddr=0x2000)
# ELF64: e_phoff u64@32, e_phentsize u16@54, e_phnum u16@56
phoff = struct.unpack_from("<Q", img, 32)[0]
phentsize = struct.unpack_from("<H", img, 54)[0]
phnum = struct.unpack_from("<H", img, 56)[0]
grown = False
for i in range(phnum):
    o = phoff + i * phentsize
    p_type, p_flags = struct.unpack_from("<II", img, o)
    p_offset, p_vaddr = struct.unpack_from("<QQ", img, o + 8)
    p_filesz, p_memsz = struct.unpack_from("<QQ", img, o + 32)
    if p_type == 1 and p_flags == 5 and p_vaddr == 0x2000:
        if p_filesz != 0x1250:
            sys.exit(f"unexpected RX filesz {p_filesz:#x}")
        struct.pack_into("<QQ", img, o + 32, FILESZ_NEW, FILESZ_NEW)
        grown = True
        print(f"grew RX PHDR[{i}]: filesz/memsz {p_filesz:#x} -> {FILESZ_NEW:#x}")
if not grown:
    sys.exit("RX PT_LOAD not found")

# splice the blob and retarget e_entry
img[VADDR:VADDR + len(blob)] = blob
struct.pack_into("<Q", img, 24, VADDR)
open(OUT, "wb").write(img)
print(f"e_entry {orig_entry:#x} -> {VADDR:#x}, blob {len(blob)} B at {VADDR:#x}")
print(f"wrote {OUT} ({len(img)} B)")
