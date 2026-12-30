#!/usr/bin/env python3
"""patch_emui_lar.py — EMUI libandroid_runtime vs AOSP framework.jar.

Three patches (source: lar_emui_stock -> libandroid_runtime.so.dw):

1. register_android_util_Log: count4->3 @0x104818 (drops EMUI-only
   print_powerlog_native; AOSP Log keeps isLoggable/println/logger_entry).
2. registerNativeMethods helper @0x108c38 — make a failed RegisterNatives
   NON-FATAL for all classes (ends the per-class whack-a-mole):
   a. @0x108ca8 mov w21,w0 -> mov w21,wzr   (treat failure as success)
   b. @0x108cb4 ldr x8,[x8,#184] -> #136    (DeleteLocalRef -> ExceptionClear;
      clears the pending NoSuchMethodError so the next FindClass won't assert)
   Table indices verified from jni.h anchors: FindClass=6 (observed #48),
   DeleteLocalRef=23 (observed #184), ExceptionClear=17 -> offset136.
"""
import shutil, os, struct, subprocess, re, sys

APPLY = "--apply" in sys.argv

OUT = "/home/leone/hwaudit/gsi/out"
SRC = os.path.join(OUT, "lar_emui_stock")
DST = os.path.join(OUT, "libandroid_runtime.so.dw")
FALLBACK = "/tmp/opencode/lar_emui.so"

if not os.path.exists(SRC):
    shutil.copy(FALLBACK, SRC)
data = bytearray(open(SRC, "rb").read())

def u32(o): return struct.unpack_from("<I", data, o)[0]
def p32(o, v): struct.pack_into("<I", data, o, v)

# --- patch1: Log register count4->3 ---
assert u32(0x104818) == 0x52800083, hex(u32(0x104818))
p32(0x104818, 0x52800063)
print("1. Log count4->3 @0x104818")

# --- patch2a: mov w21, w0 -> mov w21, wzr ---
w = u32(0x108ca8)
assert w == 0x2a0003f5, hex(w)      # orr w21, wzr, w0
p32(0x108ca8, (w & ~(0x1F << 16)) | (31 << 16))
print(f"2a. w21 forced0: {w:#x} -> {u32(0x108ca8):#x} @0x108ca8")

# --- patch2b: ldr x8,[x8,#184] -> #136 (ExceptionClear) ---
w = u32(0x108cb4)
imm12 = (w >> 10) & 0xFFF
assert imm12 * 8 == 184, hex(w)
p32(0x108cb4, (w & ~(0xFFF << 10)) | (17 << 10))
print(f"2b. ldr #184->#136: {w:#x} -> {u32(0x108cb4):#x} @0x108cb4")


# --- patch3: NOP every conditional branch whose target block is the
# "Unable to find method %s with signature %s" LOG(FATAL). Branches never
# taken (method exists) are unaffected; missing methods become non-fatal
# (null cached instead of aborting startReg). ---
dis = subprocess.run(["aarch64-linux-gnu-objdump", "-d", "--no-show-raw-insn",
                      SRC], capture_output=True, text=True).stdout
lines = dis.splitlines()
idx = {}   # addr -> line index
addrs = []
for i, l in enumerate(lines):
    m = re.match(r"\s+([0-9a-f]+):", l)
    if m:
        idx[int(m.group(1), 16)] = i
        addrs.append((int(m.group(1), 16), i))
def fatal_block(addr):
    i = idx.get(addr)
    if i is None: return False
    window = "\n".join(lines[i:i+40])
    return "#0xe5b" in window and "__android_log_assert" in window
nops = []
BR = re.compile(r"^\s+([0-9a-f]+):\s+(cbz|cbnz|b\.eq|b\.ne|b\.hi|b\.ls|b\.ge|b\.lt|b\.gt|b\.le|b\.cs|b\.cc)\s+[^,]+,\s+([0-9a-f]+)")
for addr, i in addrs:
    m = BR.match(lines[i])
    if m:
        tgt = int(m.group(3), 16)
        if fatal_block(tgt):
            nops.append((addr, tgt))
print(f"3. found {len(nops)} conditional branches -> fatal blocks")
for addr, tgt in nops[:10]:
    print(f"   {addr:#x} -> {tgt:#x}")
if APPLY:
    NOP = bytes.fromhex("1f2003d5")   # nop
    for addr, tgt in nops:
        data[addr:addr+4] = NOP
    print(f"   NOPed {len(nops)} branches")


# --- patch4: registerNativeMethods FindClass-null: retarget the fail branch
# (cbz x0,109080 = assert) to the success tail at108ca4 (ExceptionClear +
# return0) so a missing class (e.g. hwextdevice without hwframework) is
# tolerated like a missing method. ---
FCBZ = 0x108C80
w = struct.unpack_from("<I", data, FCBZ)[0]
assert (w >> 24) == 0xB4, f"FindClass cbz: unexpected {w:#x}"
imm = (0x108CA4 - FCBZ) // 4
new = (w & ~(0x7FFFF << 5)) | ((imm & 0x7FFFF) << 5)
struct.pack_into("<I", data, FCBZ, new)
print(f"4. FindClass-null cbz retarget {w:#x} -> {new:#x} (->0x108ca4)")


# --- patch5: NOP conditional branches whose target block logs EMUI's
# per-method check failure ("Failed to register native method ... in ...").
# These GetMethodID checks run on removed array entries; their fail-path
# logs + throws -> ctor-CHECK death. Branch never taken when method exists.
import re as _re2
_dis2 = subprocess.run(["aarch64-linux-gnu-objdump", "-d", "--no-show-raw-insn", SRC],
                       capture_output=True, text=True).stdout
_lines2 = _dis2.splitlines()
_idx2, _addrs2 = {}, []
for _i, _l in enumerate(_lines2):
    _m = _re2.match(r"\s+([0-9a-f]+):", _l)
    if _m:
        _idx2[int(_m.group(1), 16)] = _i
        _addrs2.append((int(_m.group(1), 16), _i))
def _fblock(a):
    i = _idx2.get(a)
    if i is None: return False
    w = "\n".join(_lines2[i:i+40])
    return "Failed to register native method" in w and "__android_log" in w
_BR = _re2.compile(r"^\s+([0-9a-f]+):\s+(cbz|cbnz|b\.eq|b\.ne|b\.hi|b\.ls|b\.ge|b\.lt|b\.gt|b\.le|b\.cs|b\.cc)\s+[^,]+,\s+([0-9a-f]+)")
_n5 = []
for _a, _i in _addrs2:
    _m = _BR.match(_lines2[_i])
    if _m and _fblock(int(_m.group(3), 16)):
        _n5.append(_a)
print(f"5. found {len(_n5)} branches -> 'Failed to register' blocks")
for _a in _n5[:8]:
    print(f"   {_a:#x}")
for _a in _n5:
    data[_a:_a+4] = NOP

open(DST, "wb").write(data)
print(f"wrote {DST} ({len(data)} B)")

# final step: NOP every conditional guard into an "Unable to find field"
# fatal block (register_* funcs) -- attempt22's activeRects death.
import subprocess, sys
subprocess.run([sys.executable,
    "/home/leone/hwaudit/tools/sweep_field_fatals.py"], check=True)
