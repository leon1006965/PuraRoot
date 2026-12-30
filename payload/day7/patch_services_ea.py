#!/usr/bin/env python3
"""patch_services_ea.py - NOP the ExtremeAnimation cancel call in EMUI services.jar.

The freeze: tap-B during gesture-close -> SurfaceAnimator cancels the closing
app's spring -> SurfaceAnimationRunner.onAnimationCancelled ->
anim.mAnimSpec.cancelEa(leash) -> IHwExtremeAnimationManager.cancelExtremeAnimation
-> surfaceflinger kills the spring mid-flight = frozen closing animation.

Patch: NOP the single invoke-interface to cancelEa inside
SurfaceAnimationRunner.onAnimationCancelled(Landroid/view/SurfaceControl;)V.
Java-side bookkeeping (map removal + notifyAnimationCancelled) is untouched;
the SF spring then runs to natural end, whose EaSpecListener.onEnd posts the
finish callback -> the close transition finishes cleanly, in parallel with the
new app's open animation.

services.jar: classes*.dex are STORED -> fully in-place patch (same file size):
  1. dex: NOP the3 code units of the invoke-interface
  2. dex: recompute SHA-1 signature (bytes12..32) + adler32 checksum (bytes8..12)
  3. zip: update the entry's CRC32 in the central directory (same field size)
No signature wall: framework jars are not APK-signed.
Usage: patch_services_ea.py <in.jar> <out.jar>
"""
import hashlib
import struct
import sys
import zlib


def u16(d, o):
    return struct.unpack_from("<H", d, o)[0]


def u32(d, o):
    return struct.unpack_from("<I", d, o)[0]


def uleb(d, p):
    n = s = 0
    while True:
        b = d[p]
        p += 1
        n |= (b & 0x7F) << s
        if not (b & 0x80):
            return n, p
        s += 7


def parse_dex_strings(d):
    sso, ssoff = u32(d, 0x38), u32(d, 0x3C)
    strs = []
    for i in range(sso):
        off = u32(d, ssoff + i * 4)
        n = sh = 0
        while True:
            b = d[off]
            off += 1
            n |= (b & 0x7F) << sh
            sh += 7
            if not (b & 0x80):
                break
        end = off
        while d[end] != 0:
            end += 1
        strs.append(d[off:end].decode("utf-8", "replace"))
    return strs


def patch_dex(d):
    """d: bytearray of one dex. Returns True if patched."""
    strs = parse_dex_strings(d)
    tso, tsoff = u32(d, 0x40), u32(d, 0x44)
    types = [strs[u32(d, tsoff + i * 4)] for i in range(tso)]
    mso, msoff = u32(d, 0x58), u32(d, 0x5C)

    cancel_ea_idx = None
    on_cancel_idx = None
    for i in range(mso):
        cls = u16(d, msoff + i * 8)
        name = strs[u32(d, msoff + i * 8 + 4)]
        if name == "cancelEa" and types[cls] == \
                "Lcom/android/server/wm/LocalAnimationAdapter$AnimationSpec;":
            cancel_ea_idx = i
        if name == "onAnimationCancelled" and types[cls] == \
                "Lcom/android/server/wm/SurfaceAnimationRunner;":
            on_cancel_idx = i
    if cancel_ea_idx is None or on_cancel_idx is None:
        print(f"  ids: cancelEa={cancel_ea_idx} onAnimationCancelled={on_cancel_idx}")
        return False
    print(f"  method_ids: cancelEa=#{cancel_ea_idx} onAnimationCancelled=#{on_cancel_idx}")

    # find class_def for SurfaceAnimationRunner -> class_data -> code_off
    cdo, cdoff = u32(d, 0x60), u32(d, 0x64)
    target_cls = types.index("Lcom/android/server/wm/SurfaceAnimationRunner;")
    code_off = None
    for i in range(cdo):
        base = cdoff + i * 32
        if u32(d, base) != target_cls:
            continue
        cdata = u32(d, base + 24)
        if not cdata:
            continue
        p = cdata
        # empirical (this dex builder): counts are uniform
        # static, direct_fields, direct_methods, virtual_methods;
        # data order: static_fields, direct_fields, direct_methods, virtual_methods
        sfc, p = uleb(d, p)
        dfc, p = uleb(d, p)
        dmc, p = uleb(d, p)
        vmc, p = uleb(d, p)
        for _ in range(sfc):  # encoded_field: idx_diff uleb + access uleb
            _, p = uleb(d, p)
            _, p = uleb(d, p)
        for _ in range(dfc):
            _, p = uleb(d, p)
            _, p = uleb(d, p)
        mid = 0
        for _ in range(dmc):
            diff, p = uleb(d, p)
            _, p = uleb(d, p)
            co, p = uleb(d, p)
            mid += diff
            if mid == on_cancel_idx:
                code_off = co
        mid = 0
        for _ in range(vmc):
            diff, p = uleb(d, p)
            _, p = uleb(d, p)
            co, p = uleb(d, p)
            mid += diff
            if mid == on_cancel_idx and code_off is None:
                code_off = co
        break
    if not code_off:
        print("  code_off not found")
        return False

    insns_size = u32(d, code_off + 12)
    insns = code_off + 16
    print(f"  code_off={code_off:#x} insns={insns_size}")
    hits = []
    for i in range(insns_size - 2):
        w0 = u16(d, insns + i * 2)
        if (w0 & 0xFF) == 0x72 and u16(d, insns + (i + 2) * 2) == cancel_ea_idx:
            hits.append(i)
    if len(hits) != 1:
        print(f"  expected1 invoke hit, got {len(hits)}: {hits}")
        return False
    i = hits[0]
    print(f"  invoke-interface cancelEa at insn[{i}] (file {insns + i * 2:#x}) -> NOP")
    for k in range(3):
        struct.pack_into("<H", d, insns + (i + k) * 2, 0x0000)

    # recompute dex checksum + signature
    sig = hashlib.sha1(d[32:]).digest()
    d[12:32] = sig
    struct.pack_into("<I", d, 8, zlib.adler32(bytes(d[12:])) & 0xFFFFFFFF)
    return True


def find_zip_entry_crc_offset(raw, name):
    """Locate the CRC32 field of `name` in the zip central directory."""
    eocd = raw.rfind(b"PK\x05\x06")
    if eocd < 0:
        raise RuntimeError("no EOCD")
    cd_size = u32(raw, eocd + 12)
    cd_off = u32(raw, eocd + 16)
    p = cd_off
    end = cd_off + cd_size
    while p < end:
        if raw[p:p + 4] != b"PK\x01\x02":
            raise RuntimeError("bad central dir")
        nlen = u16(raw, p + 28)
        elen = u16(raw, p + 30)
        clen = u16(raw, p + 32)
        fname = raw[p + 46:p + 46 + nlen].decode()
        if fname == name:
            return p + 16  # crc32 field
        p += 46 + nlen + elen + clen
    raise RuntimeError(f"entry {name} not found")


def main():
    src, dst = sys.argv[1], sys.argv[2]
    raw = bytearray(open(src, "rb").read())
    import zipfile
    z = zipfile.ZipFile(src)
    dex_names = [n for n in z.namelist() if n.endswith(".dex")]
    patched = False
    for dn in dex_names:
        info = z.getinfo(dn)
        if info.compress_type != 0:
            print(f"{dn}: not STORED, skipping")
            continue
        off = info.header_offset
        # local header:30 + nlen + elen
        nlen = u16(raw, off + 26)
        elen = u16(raw, off + 28)
        data_off = off + 30 + nlen + elen
        d = bytearray(raw[data_off:data_off + info.file_size])
        print(f"{dn}: @ {data_off:#x} size {len(d)}")
        if patch_dex(d):
            raw[data_off:data_off + len(d)] = d
            crc_off = find_zip_entry_crc_offset(raw, dn)
            newcrc = zlib.adler32(bytes(d)) & 0xFFFFFFFF  # zip crc32 = zlib.crc32
            newcrc = zlib.crc32(bytes(d)) & 0xFFFFFFFF
            struct.pack_into("<I", raw, crc_off, newcrc)
            # also local header crc (offset+14)
            struct.pack_into("<I", raw, off + 14, newcrc)
            print(f"  {dn}: patched, crc={newcrc:#010x}")
            patched = True
    if not patched:
        print("NOTHING PATCHED")
        sys.exit(1)
    open(dst, "wb").write(raw)
    # verify
    z2 = zipfile.ZipFile(dst)
    bad = z2.testzip()
    print("verify zip CRC:", "OK" if bad is None else f"FAIL {bad}")
    assert len(raw) == len(open(src, "rb").read()), "size changed!"
    print(f"wrote {dst} (size {len(raw)} unchanged)")


if __name__ == "__main__":
    main()
