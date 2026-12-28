#!/usr/bin/env python3
"""patch_libart.py — neutralize ART's pending-exception asserts.

With the lar NOPed fatal branches (attempt11), failed GetStaticMethodID
lookups leave NoSuchMethodError pending; the NEXT failed lookup then hits
Thread::ThrowNewException's "unexpected pending exception" abort
(thread.cc:2743, seen in attempt11).

Both assert functions test Thread's pending slot [x0,#160] and branch to a
FATAL when set. NOP the branches -> the asserts always report clean:
  - AssertNoPendingException              cbnz @0x6adbc8
  - AssertNoPendingExceptionForNewException cbnz @0x6aede0
Pending exceptions then get overwritten by the next throw (normal JNI
semantics) or cleared by the registerNativeMethods ExceptionClear patch.

Source: libart_emui.so (pristine pull) -> libart_patched.so (staged to
/apex/com.android.art/lib64/libart.so — same size, raw ELF, no zip fix)."""
import struct, shutil, os, subprocess, re

OUT = "/home/leone/hwaudit/gsi/out"
SRC = os.path.join(OUT, "libart_emui.so")
DST = os.path.join(OUT, "libart_patched.so")
FALLBACK = "/tmp/opencode/libart_emui.so"

if not os.path.exists(SRC):
    shutil.copy(FALLBACK, SRC)
data = bytearray(open(SRC, "rb").read())

NOP = bytes.fromhex("1f2003d5")
PATCHES = [
    (0x6ADBC8, "AssertNoPendingException"),
    (0x6AEDE0, "AssertNoPendingExceptionForNewException"),
]
for addr, name in PATCHES:
    w = struct.unpack_from("<I", data, addr)[0]
    # cbnz x8, imm19: top byte0xb5 (CBNZ64)
    assert (w >> 24) == 0xB5, f"{name}: unexpected insn {w:#x}"
    data[addr:addr + 4] = NOP
    print(f"  NOP {name} cbnz @ {addr:#x} ({w:#x})")

# ThrowNoSuchMethodError -> immediate ret: Get*ID misses then return null
# WITHOUT ever constructing the exception (no pending created, no ctor
# resolution, no thread.cc:3709 CHECK). Callers already fall through to
# `return nullptr` / default return values.
RET = bytes.fromhex("c0035fd6")
TSNME = 0x2EE9C8
w = struct.unpack_from("<I", data, TSNME)[0]
assert (w & 0xFF000000) == 0xD1000000, f"ThrowNSE: unexpected {w:#x}"  # sub sp,sp,#imm
data[TSNME:TSNME + 4] = RET
print(f"  RET ThrowNoSuchMethodError @ {TSNME:#x} ({w:#x})")



# RegisterNatives (JNI<false>, release path) miss-throw: NOP the two
# Thread::ThrowNewExceptionF calls -> no NoSuchMethodError construction ->
# no ctor-CHECK3709 death; RegisterNatives returns error, lar's helper
# masks it (w21=0 + ExceptionClear) -> registration non-fatal.
RN_LO, RN_HI = 0x4DF2EC, 0x4E02EC
import re as _re
_dis = subprocess.run(["aarch64-linux-gnu-objdump", "-d", "--no-show-raw-insn",
                       SRC, f"--start-address={RN_LO:#x}", f"--stop-address={RN_HI:#x}"],
                      capture_output=True, text=True).stdout
sites = []
for line in _dis.splitlines():
    m = _re.match(r"\s+([0-9a-f]+):\s+bl\s+6b3d84\b", line)
    if m:
        sites.append(int(m.group(1), 16))
assert len(sites) == 2, f"expected2 throw sites, got {sites}"
for a in sites:
    data[a:a+4] = NOP
    print(f"  NOP ThrowNewExceptionF bl @ {a:#x}")


# FindMethodJNI/FindFieldJNI miss-path: NOP ThrowNewExceptionF calls so
# JNI Get*ID misses return null with NO exception (attempt16's death path:
# FindMethodJNI -> ThrowNewExceptionF -> ctor-CHECK3709).
for _lo, _hi, _nm in ((0x481C44, 0x481F08, "FindMethodJNI"),
                      (0x481F08, 0x4822E0, "FindFieldJNI")):
    _d2 = subprocess.run(["aarch64-linux-gnu-objdump", "-d", "--no-show-raw-insn",
                          SRC, f"--start-address={_lo:#x}", f"--stop-address={_hi:#x}"],
                         capture_output=True, text=True).stdout
    _s2 = []
    for _line in _d2.splitlines():
        _m = re.match(r"\s+([0-9a-f]+):\s+bl\s+6b3d84\b", _line)
        if _m: _s2.append(int(_m.group(1), 16))
    for _a in _s2:
        data[_a:_a+4] = NOP
    print(f"  NOP {len(_s2)} ThrowNewExceptionF in {_nm}")

open(DST, "wb").write(data)
print(f"wrote {DST} ({len(data)} B)")
