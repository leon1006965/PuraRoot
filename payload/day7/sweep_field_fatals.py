#!/usr/bin/env python3
"""sweep_field_fatals.py - NOP every conditional guard that jumps into an
inline lookup-fatal block of a register_* function in libandroid_runtime.so.dw.

Covers the families (attempt22: activeRects field; attempt23: linkToDeathRemotely
method):
    Unable to find method %s with signature %s
    Unable to find static method %s with signature %s
    Unable to find field %s with signature %s
    Unable to find static field %s with signature %s
    Failed to find constructor for '%s' '%s'

"Unable to find class/exception class" is deliberately NOT swept: a NULL jclass
flowing into RegisterNatives just aborts differently under CheckJNI.

Case A: a conditional branch (CBZ/CBNZ/B.cond/TB*) outside the block targets it
 -> NOP the guard (miss falls through to the ok path with a NULL id).
Case B: block entered by fall-through, prev insn jumps past the block
 -> overwrite the block's first insn with an unconditional b to that target.
Run automatically at the end of patch_emui_lar.py, or standalone.
"""
import struct
from collections import Counter

PATH = "/home/leone/hwaudit/gsi/out/libandroid_runtime.so.dw"
NOP = 0xD503201F
PATTERNS = [
    b"Unable to find method %s with signature %s",
    b"Unable to find static method %s with signature %s",
    b"Unable to find field %s with signature %s",
    b"Unable to find static field %s with signature %s",
    b"Failed to find constructor for '%s' '%s'",
]

lar = bytearray(open(PATH, "rb").read())

# --- ELF loads + dynsym ---
e_phoff = struct.unpack_from("<Q", lar, 0x20)[0]
e_phentsize = struct.unpack_from("<H", lar, 0x36)[0]
e_phnum = struct.unpack_from("<H", lar, 0x38)[0]
loads = []
for n in range(e_phnum):
    o = e_phoff + n * e_phentsize
    if struct.unpack_from("<I", lar, o)[0] == 1:
        po, pv, _, _, pf, _ = struct.unpack_from("<QQQQQQ", lar, o + 8)
        loads.append((po, pv, pf))


def va2off(va):
    for po, pv, pf in loads:
        if pv <= va < pv + pf:
            return po + (va - pv)
    return None


e_shoff = struct.unpack_from("<Q", lar, 0x28)[0]
e_shentsize = struct.unpack_from("<H", lar, 0x3A)[0]
e_shnum = struct.unpack_from("<H", lar, 0x3C)[0]
e_shstrndx = struct.unpack_from("<H", lar, 0x3E)[0]


def shdr(i):
    return struct.unpack_from("<IIQQQQIIQQ", lar, e_shoff + i * e_shentsize)


shstr = shdr(e_shstrndx)
shstrtab = bytes(lar[shstr[4]:shstr[4] + shstr[5]])
secs = {}
for i in range(e_shnum):
    s = shdr(i)
    secs[shstrtab[s[0]:].split(b"\0", 1)[0].decode()] = s
dynsym, dynstr = secs[".dynsym"], secs[".dynstr"]
dstr = bytes(lar[dynstr[4]:dynstr[4] + dynstr[5]])
entsize = dynsym[9] or 24
syms = []
for o in range(dynsym[4], dynsym[4] + dynsym[5], entsize):
    st_name, _, _, _, st_value, st_size = struct.unpack_from("<IBBHQQ", lar, o)
    if st_size and st_value:
        syms.append((st_value, st_value + st_size,
                     dstr[st_name:].split(b"\0", 1)[0].decode(errors="replace")))
syms.sort()


def func_of(a):
    lo, hi, res = 0, len(syms) - 1, None
    while lo <= hi:
        m = (lo + hi) // 2
        if syms[m][0] <= a:
            res = syms[m]
            lo = m + 1
        else:
            hi = m - 1
    return res if res and res[0] <= a < res[1] else None


def u32off(o):
    return struct.unpack_from("<I", lar, o)[0]


# --- string vaddrs (content-based, robust to layout) ---
str_vas = set()
for pat in PATTERNS:
    st = 0
    while True:
        i = lar.find(pat, st)
        if i < 0:
            break
        for po, pv, pf in loads:
            if po <= i < po + pf:
                str_vas.add(pv + (i - po))
        st = i + 1
assert str_vas, "no fatal strings found"
print(f"fatal string vaddrs: {sorted(hex(v) for v in str_vas)}")

# --- instruction decoding ---
def cond_target(w, pc):
    if (w & 0x7E000000) == 0x34000000:          # CBZ/CBNZ
        imm = (w >> 5) & 0x7FFFF
        if imm & (1 << 18):
            imm -= 1 << 19
        return pc + imm * 4
    if (w & 0xFF000010) == 0x54000000:          # B.cond
        imm = (w >> 5) & 0x7FFFF
        if imm & (1 << 18):
            imm -= 1 << 19
        return pc + imm * 4
    if (w & 0x7E000000) == 0x36000000:          # TBZ/TBNZ
        imm = (w >> 5) & 0x3FFF
        if imm & (1 << 13):
            imm -= 1 << 14
        return pc + imm * 4
    return None


def is_branch(w):
    return (w >> 26) & 0x3F in (0b000101, 0b100101) or cond_target(w, 0) is not None


def parse_adrp(w, pc):
    if (w >> 31) == 1 and ((w >> 24) & 0x1F) == 0b10000:
        immlo = (w >> 29) & 3
        immhi = (w >> 5) & 0x7FFFF
        imm = (immhi << 2) | immlo
        if imm & (1 << 20):
            imm -= 1 << 21
        return (pc & ~0xFFF) + (imm << 12), w & 0x1F
    return None


def parse_add(w):
    if (w >> 24) & 0xFF == 0x91:
        imm = (w >> 10) & 0xFFF
        if (w >> 22) & 1:
            imm <<= 12
        return imm, (w >> 5) & 0x1F, w & 0x1F
    return None


# --- refs to fatal strings inside register_* funcs ---
refs = []
for po, pv, pf in loads:
    for k in range(0, pf - 16, 4):
        w = struct.unpack_from("<I", lar, po + k)[0]
        r = parse_adrp(w, pv + k)
        if not r:
            continue
        page, rd = r
        for j in range(1, 6):
            w2 = struct.unpack_from("<I", lar, po + k + j * 4)[0]
            a = parse_add(w2)
            if a and a[1] == rd:
                if page + a[0] in str_vas:
                    pc = pv + k
                    f = func_of(pc)
                    if f and "register_" in f[2]:
                        refs.append((pc, f))
                break
print(f"refs in register_ funcs: {len(refs)}")

# --- block starts + guards ---
blocks = {}
for pc, f in refs:
    off = va2off(pc)
    b = pc
    for back in range(1, 16):
        w = struct.unpack_from("<I", lar, off - back * 4)[0]
        if is_branch(w):
            break
        if (parse_adrp(w, pc - back * 4) or parse_add(w)
                or (w >> 24) & 0xFF in (0xD2, 0x52, 0x92, 0x2A, 0x4A, 0x0A,
                                        0x6A, 0x8B, 0xCB, 0xAA, 0x1A, 0x3A,
                                        0x5A, 0x7A)):
            b = pc - back * 4
            continue
        break
    blocks.setdefault((f[0], f[2], f[1]), []).append((b, pc))

nopA, nopB, seenA, seenB = [], [], set(), set()
for (fstart, fnm, fend), bl in blocks.items():
    foff = va2off(fstart)
    n = (fend - fstart) // 4
    for bstart, refpc in bl:
        bend = refpc + 0x30
        guards = []
        for k in range(n):
            pc = fstart + k * 4
            if bstart <= pc < bend:
                continue
            w = u32off(foff + k * 4)
            t = cond_target(w, pc)
            if t is not None and bstart <= t < bend:
                guards.append(pc)
            if (w >> 26) & 0x3F == 0b000101:      # unconditional b into block
                imm = w & 0x3FFFFFF
                if imm & (1 << 25):
                    imm -= 1 << 26
                if bstart <= pc + imm * 4 < bend and k > 0:
                    pt = cond_target(u32off(foff + (k - 1) * 4), pc - 4)
                    if pt is not None and pt >= bend:
                        guards.append(pc)
        real = [g for g in guards if g not in seenA]
        if real:
            for g in real:
                seenA.add(g)
                nopA.append((g, fnm))
        else:
            if bstart > fstart + 4:
                pt = cond_target(u32off(va2off(bstart - 4)), bstart - 4)
                if pt is not None and pt >= bend and bstart not in seenB:
                    seenB.add(bstart)
                    nopB.append((bstart, pt, fnm))

print(f"case A NOP: {len(nopA)} {Counter(f for _, f in nopA).most_common(8)}")
print(f"case B b-insert: {len(nopB)} {Counter(f for _, _, f in nopB).most_common(6)}")
for g, _ in nopA:
    struct.pack_into("<I", lar, va2off(g), NOP)
for bs, t, _ in nopB:
    imm = (t - bs) // 4
    struct.pack_into("<I", lar, va2off(bs), 0x14000000 | (imm & 0x3FFFFFF))
open(PATH, "wb").write(lar)
print(f"written {PATH}")
