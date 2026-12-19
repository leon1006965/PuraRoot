# payload build

Freestanding aarch64, no libc. The payload replaces the first N bytes of
`/system/bin/app_process64` (total budget: **20 408 bytes**, the stock file
size — the kernel cannot map anything past EOF).

## Generate `app64_lz4.h`

The payload embeds an LZ4 (raw block) compression of the **original**
`app_process64` so it can restore the file on-device. The header is not
committed here because it contains Huawei's binary — regenerate it from
your own device's file:

```sh
adb pull /system/bin/app_process64 orig_app64
lz4 -9 --block orig_app64 app64.lz4     # raw block, no frame/sizes

python3 - > app64_lz4.h <<'EOF'
import sys
data = open("app64.lz4", "rb").read()
print("/* orig app_process64 (%d bytes) compressed with lz4.block (raw) */" % len(open("orig_app64","rb").read()))
print("static const unsigned char app64_lz4[] = {")
for i in range(0, len(data), 16):
    print("\t" + ",".join(str(b) for b in data[i:i+16]) + ",")
print("};")
EOF
```

Sanity-check the decoder round-trips: decompressed size must equal 20408.

## Compile

```sh
aarch64-linux-gnu-gcc -nostdlib -nostartfiles -static -Os -fno-builtin \
  -fno-unwind-tables -fno-asynchronous-unwind-tables -fno-ident \
  -ffunction-sections -fdata-sections \
  -Wl,--gc-sections -Wl,-n -Wl,-z,max-page-size=16 -Wl,--build-id=none \
  -e _start -o payload payload.c
aarch64-linux-gnu-strip --strip-all payload
```

Notes that matter:

- `-Wl,-n` (nmagic): the payload is linked ET_EXEC at `0x400000`; the
  relocating loader math in `v9_relocate()` assumes `p_vaddr - p_offset`
  of the first PT_LOAD equals the load base.
- `-Wl,-z,max-page-size=16`: without this the data segment aligns to 64 K
  and the file balloons to ~130 KB, far past the 20 408-byte budget.
- Final size must be ≤ 20408. v9 ships at ~14 400.

## Expected sha of a patched file

```sh
python3 -c "
import hashlib
pay = open('payload','rb').read()
orig = open('orig_app64','rb').read()
print(hashlib.sha256(pay + orig[len(pay):]).hexdigest())"
```

Use that value to verify the on-device dwrap (loop until it matches —
the primitive is flaky by nature).
