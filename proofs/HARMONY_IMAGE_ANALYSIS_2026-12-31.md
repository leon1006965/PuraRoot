# Harmony reference image analysis (2026-12-31)

Source: `/home/leone/Downloads/Harmonyos-LMR-AL00-12-...-MysticGSI.zip` → single
`system.img` (6,795,759,616 B, ext4) — **identical to the already-extracted
`/home/leone/system.img`** (same size/date; zip not re-extracted).

## Identity
- `ro.build.version.sdk=31`, `release=12` (Android12 — SAME base as LMR-L29 EMUI15)
- `ro.build.version.security_patch=2021-10-05`, `ro.product.model=LMR-AL00`
- `ro.build.display.id=Ported.By.MysticTech`, `generic_a15-user ... eng.huawei.20250808`
- `ro.treble.enabled=true`; image root carries `ph/`+`phh/` dirs (phh treble bits)
- NOT a1:1 of our EMUI15 (different build, +drift) but same Android base + same LMR family

## Extracted to `hwaudit/harmony/` (via debugfs, no mount/root)
services.jar, framework.jar, libandroid_runtime.so, libextremeanimation.so,
app_process64 (20408 B!), build.prop, art.apex → apex_payload.img → libart.so

## Portability verdicts (our patch surface vs this2025 build)
| file | result |
|---|---|
| libextremeanimation.so (SF cancel NOP @0x24e80/0x24f68) | **BYTE-IDENTICAL** (md573db566e... matches live device stock) — patch fully portable |
| libandroid_runtime.so (lar) | size +40 B, but **ALL5 fixed patch sites byte-identical at same offsets**: Log count @0x104818, w21 @0x108ca8, ldr @0x108cb4, FindClass cbz @0x108C80, activeRects guard @0x18125c. Strings at same vaddrs (field fatal @0x8ce08). → patch_emui_lar.py + sweep apply VERBATIM |
| libart.so | size +8 B, fixed offsets **DIFFER** (build-specific) — must re-locate per build (tombstone/content method, as done for the live build) |
| services.jar / framework.jar | differ (normal build drift) — dex-level patches are per-build anyway |
| app_process64 |20408 B = exactly our .z1i4/.orig size — the whole injection/restores scheme is full-file-copy of this stub; harmony md5=958a140b (compare with device stock when adb returns) |
| /system/etc/NOTICE.txt | present in both builds (GO2 flag target path stable) |

## Cross-validation of the AOSP-ladder analysis
- `Unable to find field/method` fatals, `print_powerlog_native`, `activeRects`
  ALL present in the harmony build → the EMUI register-fatal structure is
  family-wide, not an artifact of our build.
- The lar sweep tooling (content-based) works on this build as-is.

## Pending / next
- Device: revert reboot sent2026-12-3100:13 (page-cache patches cleared = stock);
  adb disconnected — verify stock md5s when back.
- AOSP ladder next wall (attempt24): `java_class == null` —
  FindClass("android.view.SurfaceControl$HdrMetadata") null → GetFieldID(null)
  CheckJNI abort in register_android_view_SurfaceControl. Fix = skip that
  FindClass/GetFieldID block in our lar (content-based locate, same technique
  as the sweep).
