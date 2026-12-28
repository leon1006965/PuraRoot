#!/usr/bin/env python3
"""patch_emui_lar.py — neutralize EMUI libandroid_runtime's one registration
that AOSP framework.jar cannot satisfy.

register_android_util_Log() calls registerNativeMethods(env,
"android/util/Log", array@0x27a4d0, count=4):
  [0] isLoggable, [1] println_native, [2] logger_entry_max_payload_native,
  [3] print_powerlog_native   <-- EMUI-only; AOSP Log lacks it ->
      RegisterNatives -> NoSuchMethodError -> abort (attempt7).

print_powerlog_native is referenced ONLY by that array entry (verified:
no pointer refs, no adrp/add immediates in the register fn). Patch the
count immediate: mov w3,#4 -> mov w3,#3 (imm bits -> one byte).
The first3 methods all exist in AOSP Log (attempt7 proved they registered
before hitting print_powerlog), so Log keeps working.

Source: lar_emui_stock (pristine EMUI) -> libandroid_runtime.so.dw"""
import shutil, os, struct

OUT = "/home/leone/hwaudit/gsi/out"
SRC = os.path.join(OUT, "lar_emui_stock")
DST = os.path.join(OUT, "libandroid_runtime.so.dw")
FALLBACK = "/tmp/opencode/lar_emui.so"     # pulled earlier from device
COUNT_VA = 0x104818                        # mov w3, #4 inside register_android_util_Log

if not os.path.exists(SRC):
    shutil.copy(FALLBACK, SRC)
data = bytearray(open(SRC, "rb").read())

# PIE: vaddr == file offset for the first PT_LOAD (verify)
assert struct.unpack_from("<I", data, 0x104818)[0] == 0x52800083, \
    hex(struct.unpack_from("<I", data, 0x104818)[0])
# mov w3,#4 = 0x52800083 -> mov w3,#3 = 0x52800063 (imm16 field bits[20:5])
data[0x104818] = 0x63
assert struct.unpack_from("<I", data, 0x104818)[0] == 0x52800063
open(DST, "wb").write(data)
print(f"patched count4->3 at {COUNT_VA:#x}; wrote {DST} ({len(data)} B)")
