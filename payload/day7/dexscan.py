#!/usr/bin/env python3
"""Robust dex mini-parser: list methods per class, all method names, native flags.
Usage: dexscan.py <jar-or-dex> [class_descriptor ...]
"""
import sys, zipfile, struct

def read_dex(path):
    if path.endswith('.zip') or path.endswith('.jar'):
        z = zipfile.ZipFile(path)
        return [z.read(n) for n in sorted(z.namelist()) if n.endswith('.dex')]
    return [open(path, 'rb').read()]

def parse(d):
    def u32(o): return struct.unpack_from("<I", d, o)[0]
    sso, ssoff = u32(0x38), u32(0x3C)
    tso, tsoff = u32(0x40), u32(0x44)
    pso, psoff = u32(0x48), u32(0x4C)
    mso, msoff = u32(0x58), u32(0x5C)
    cdo, cdoff = u32(0x60), u32(0x64)
    strs = []
    for i in range(sso):
        off = struct.unpack_from("<I", d, ssoff + i*4)[0]
        n, sh = 0, 0
        while True:
            b = d[off]; off += 1
            n |= (b & 0x7F) << sh; sh += 7
            if not (b & 0x80): break
        end = off
        while d[end] != 0: end += 1
        strs.append(d[off:end].decode("utf-8", "replace"))
    types = [strs[struct.unpack_from("<I", d, tsoff + i*4)[0]] for i in range(tso)]
    # method_ids: class_idx u2, proto_idx u2, name_idx u4
    m_names = [strs[struct.unpack_from("<I", d, msoff + i*8 + 4)[0]] for i in range(mso)]
    m_cls = [struct.unpack_from("<H", d, msoff + i*8)[0] for i in range(mso)]
    m_proto = [struct.unpack_from("<H", d, msoff + i*8 + 2)[0] for i in range(mso)]
    # proto_ids: shorty_idx u4, return_type_idx u4, params_off u4
    protos = []
    for i in range(pso):
        so = struct.unpack_from("<I", d, psoff + i*12)[0]
        ret = struct.unpack_from("<I", d, psoff + i*12 + 4)[0]
        po = struct.unpack_from("<I", d, psoff + i*12 + 8)[0]
        params = []
        if po:
            sz = struct.unpack_from("<I", d, po)[0]
            params = [types[struct.unpack_from("<H", d, po + 4 + j*2)[0]] for j in range(sz)]
        protos.append((strs[so], types[ret], params))
    # class_defs: stride32 (spec); select by plausibility (class_defs NOT sorted)
    stride = None
    n = min(cdo, 500)
    for st in (32, 24):
        if cdo == 0: break
        ok = sum(1 for i in range(n)
                 if struct.unpack_from("<I", d, cdoff + i*st)[0] < tso
                 and struct.unpack_from("<I", d, cdoff + i*st + (24 if st == 32 else 20))[0] < len(d))
        if ok >= n * 0.99:
            stride = st; break
    if stride is None: raise RuntimeError("no plausible class_def stride")
    # parse class_data for given class_idx targets
    def uleb(buf, p):
        n, sh = 0, 0
        while True:
            b = buf[p]; p += 1
            n |= (b & 0x7F) << sh; sh += 7
            if not (b & 0x80): return n, p
    def class_methods(cd_idx):
        # linear scan (class_defs not sorted)
        for mid in range(cdo):
            ci = struct.unpack_from("<I", d, cdoff + mid*stride)[0]
            if ci == cd_idx:
                cdo2 = struct.unpack_from("<I", d, cdoff + mid*stride + 24)[0]
                if not cdo2: return []
                p = cdo2
                sf, p = uleb(d, p); if_, p = uleb(d, p)
                dm, p = uleb(d, p); vm, p = uleb(d, p)
                for _ in range(sf + if_):
                    _, p = uleb(d, p); _, p = uleb(d, p)
                out = []
                for count, kind in ((dm, 'direct'), (vm, 'virtual')):
                    mid2 = 0
                    for _ in range(count):
                        diff, p = uleb(d, p); mid2 += diff
                        acc, p = uleb(d, p); code, p = uleb(d, p)
                        shorty, ret, params = protos[m_proto[mid2]]
                        sig = "(" + "".join(params) + ")" + ret
                        out.append((m_names[mid2], sig, acc, kind))
                return out
        return []
    return types, m_names, m_cls, class_methods, mso

def main():
    path = sys.argv[1]
    targets = sys.argv[2:]
    all_names = set()
    per_class = {}
    for d in read_dex(path):
        types, m_names, m_cls, class_methods, mso = parse(d)
        all_names.update(m_names)
        for t in targets:
            if t in types:
                idx = types.index(t)
                meths = class_methods(idx)
                per_class.setdefault(t, []).extend(meths)
    if targets:
        for t in targets:
            ms = per_class.get(t, [])
            print(f"== {t}: {len(ms)} methods ==")
            for name, sig, acc, kind in ms:
                if sig == "(Z)V" or (acc & 0x100):
                    print(f"   {name}{sig} {'NATIVE' if acc & 0x100 else ''} {kind} acc={acc:#x}")
    # missing-list diff
    if len(sys.argv) > 2 and sys.argv[-1] == '--diff':
        so = [l.strip() for l in open('/tmp/opencode/so_natives.txt') if l.strip()]
        ident = [s for s in so if s.startswith('native') and s[6:7].isupper()
                 and all(c.isalnum() or c == '_' for c in s)]
        miss = [s for s in sorted(set(ident)) if s not in all_names]
        print(f"\n== .so native identifiers: {len(set(ident))}, in services.jar: "
              f"{len(set(ident)) - len(miss)}, MISSING: {len(miss)} ==")
        for s in miss: print("   MISSING:", s)

if __name__ == '__main__':
    main()
