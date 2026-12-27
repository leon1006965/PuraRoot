# Day-6 evening: the guest-zygote loop (attempts N+5..N+12) — what works, what's left

Session ran19:00–21:45. All attempts followed the proven cycle:
`patch → tap → tiny-set stage → dwrap .z1i4 → restore (.orig) → GO2 (NOTICE) → watch`.
Every failure produced one concrete fix; the loop is now ~6 min per round.

## The v4.12→v4.15 zhook line (the GO2 architecture — WORKS)

Final flow (zhook v4.15, blob2295 B, `.z1i4` sha `514f22eaabb6fd27`):
1. init execs app_process64 (zhook) → markers `.zh="v415"` (dalvik-cache)
2. **self-COW the code page** (mprotect RWX=7 → dirty → RX=5): the host restore
   overwrites the page-cache page under us (v4.10 SIGILL lesson: `mprotect(RW)`
   strips X from the executing page → SIGSEGV on next fetch — prot must be7)
3. rewrite env strings in place on the entry stack: BOOTCLASSPATH /
   SYSTEMSERVERCLASSPATH (stock slots, always longer than ours) — ANDROID_ART_ROOT
   left stock since v4.13 (replacing it correlated with silent ZygoteInit exits)
4. poll /system/etc/NOTICE.txt for `GO2` (host-writable flag file; zygote may read it)
5. HOST after the .z1i4 write: `dwrap .orig` (byte-exact stock — host opens of the
   exe are harmless, proven) → `dwrap NOTICE ← GO2` → parent returns to the asm
   shim → jumps to load_base+0x2000 (original entry) with the rewritten env

Result: the guest zygote boots (preload ✓ ZygoteInit ~600ms ✓) every round now.
The killer checks content at boot_progress — file is byte-exact stock by then.

**v4.11 SIGSEGV (pc in blob, fault=pc) = mprotect(RW) on own code page — fixed in v4.12.**
**v4.8/4.9 restore-child dance failed (zygote can't search /data/local/tmp: avc;
untrusted child can't write dalvik-cache) — replaced by the host-driven GO2 flow.**

## The whack-a-mole: SYSTEMSERVERCLASSPATH jars (flag v3→v8)

With a stock BOOTCLASSPATH (flag v3: verbatim64-jar stock BCP — fixes the
`HWExtDeviceManager` JNI abort that killed all AOSP-BCP guests), the guest
system_server (EMUI services.jar, NOT staged — N-1's formula) boots deep but
dies on one missing class per round. Added each round (flag SS-CP, now12 entries):

| flag | missing class (fatal) | jar added |
|------|----------------------|-----------|
| v3 | (baseline3: location, ethernet, services) | — |
| v4 | `RuntimePermissionsPersistence` (PMS bootstrap) | **service-permission.jar** (+all5 apex service jars) |
| v5 | `IHwZygoteServiceEx.isArkEnabled()` NPE (PMS) | **hwServices.jar** |
| v6 | `HwDFRServicesFactory` NCDFE | **hwPartDefaultDFRServices.jar** |
| v7 | `UserManagerInternal` null via missing `HwPartBasicPlatformServicesFactory` (UMS never hooked → HwPMS NPE) | **hwPartBasicplatformServices.jar** |
| v8 | `SettingsAddWifiShareInfoProvider` (content provider install) | **hwWifi-service.jar** |

Non-fatal along the way (caught, fine): `HwServiceFactoryImpl` CNFE,
`LightsServiceBridge`/`HwPowerManagerService` create-failed, `EasyInvokeUtils`
NoSuchMethod, wifi/location reflection misses.

**Each round: guest system_server dies at point X → guest zygote suicides →
init restarts → stock file → HOST EMUI boots (the "stock again" screens — the
tiny-set staging does NOT break host boots — proven repeatedly).**

## Key infrastructure facts (stable)

- **tiny-set staging**: flag +6 neutered odex/vdex/art + framework-graphics ≈7s.
  services.jar windowed ~16–60s when target pages are warm (dwrap deterministic
  route ~60ms/window; cold → race route ~2.2s → ALWAYS `cat target > /dev/null` first).
- **NO sleeper32** (dropped: framework.jar stays EMUI → stock zygote32 works;
  the sleeper instead blocked `waitForSecondaryZygote` for20s → eRecovery).
- **NO services.jar / libandroid_servers staging**: GSI libandroid_servers needs
  Samsung HALs (`vendor.samsung.hardware.light@2.0` etc. — GSI ships them but
  **dwrap cannot create files that don't exist on the device** — overwrite-only);
  EMUI libandroid_servers needs `PowerManagerService.nativeSetFsEnable` (absent
  from AOSP services.jar) — the AOSP-services path stays blocked pending dex surgery.
- **prep order: `adb tcpip` FIRST, then persistent logcat** (tcpip kills the
  setsid'd logcat — cost us two attempt logs).
- flag format: `GUEST1\nBOOTCLASSPATH=<stock64>\nSYSTEMSERVERCLASSPATH=<slim>\n`
  — must fit zhook's `fbuf[4096]` (v8 flag =3345 B).
- device: page-cache only; every reboot returns stock EMUI; /data keeps markers
  (`.zh`, `.pp`, `.hb`) + guest.log (persistent logcat).

## Next session

1. Reconnect adb (last seen unreachable23:31) → pull `/data/local/tmp/guest.log`
   for the v8 round's outcome (did hwWifi-service clear the provider error?).
2. Continue the loop: next fatal class → add its jar to the flag → cycle.
   Convergence risk: the tail may be long (EMUI's factory lattice); if ~3+ more
   jars are needed, consider whether a full-stock-SS-CP "booted guest with slim
   env only" still counts for M1, or pivot to the AOSP-services path (dex surgery
   to add `nativeSetFsEnable` to AOSP PowerManagerService).
3. M1 = screen + touch + Settings under our zygote. A booting system_server with
   the slim SS-CP (Huawei services dropped) is the current differentiation.
4. Backup: this doc + payload/zhook.c (v4.15) + payload/flag_notice.txt (v8) +
   payload/builds/z1i4_v415 + scripts/cycle.sh committed; push needs a fresh
   GitHub token.
