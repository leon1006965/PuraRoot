# Day-7: AOSP userspace phase —9 attempts, the full failure ladder

Goal: boot the actual AOSP userspace (framework/services/SystemUI/Launcher/Settings)
on the locked Pura 80 Pro via page-cache injection only. GO2 mechanics (zhook
v4.16→v4.18, early-.z1i4 ordering, flag staging) are proven; today peeled the
onion from "zhook never runs" down to "one EMUI-only JNI registration at a time".

## The ladder (each step = one root cause removed)

| # | failure | root cause | fix |
|---|---------|-----------|-----|
| 1 | eRecovery +120s | GO2 never sent (manual step omitted) | GO2 automated into cycle.sh |
| 2 | eRecovery | waited for `zhG` before GO2 — zhG only appears AFTER GO2 (zhook polls with comm app_process64); dex2oat `--boot-classpath='$X'` literal quotes → rc=1 | fixed grace→restore→GO2 order; unquoted |
| 3 | eRecovery | guard SIGKILL'd during37MB odex churn (heartbeat .hb stopped) → no handoff → no zhook | dropped dex2oat+odex; .z1i4 at tap+13s (guard alive) |
| 4 | eRecovery | **zhook ran for the first time** (.zh=v416 ✓) but jump died SIGSEGV: AOSP libandroid_runtime staged UNDER the live process mapped with EMUI lar (page swap) + restarts died CANNOT LINK `spatializer-aidl-cpp.so` | zhook v4.17 logging (.zlog, sig handler, zhW watcher) |
| 5 | plain reboot | **stale-zip-EOCD bug**: dwrap can't change i_size → readers scan backward from EMUI's i_size, find EMUI's OLD EOCD → garbage central dir → `framework.jar: Invalid offset` → `ClassNotFoundException: RuntimeInit` | zero-pad attempt (too slow) |
| 6 | plain reboot | same bug (7s-old staging also failed ⇒ not eviction, content) | — |
| 7 | eRecovery | **EOCD tail-copy fix WORKED** (CNFE gone, startReg reached) → next layer: EMUI lar `register_android_util_Log` registers EMUI-only `print_powerlog_native` on AOSP Log → NoSuchMethodError → abort | EOCD record copied to target end (~22B) |
| 8 | eRecovery | AOSP-lar path unsound:32 ABI-drifted symbols (GSI=Samsung A12-QPR3 vs EMUI base; boot-critical AssetManager ctor) + live EMUI→AOSP lar swap = SIGSEGV | reverted to EMUI lar |
| 9 | eRecovery | **one-byte lar patch worked** (register count4→3 drops print_powerlog_native; banner +1.4s) → next: `MemoryIntArray.nativeOpen(IZI)J` — same class of failure | patch_emui_lar.py |

## Standing facts (verified today)

- **Huawei watchdog ≈100-120s** after zygote death → eRecovery; native services
  degrade at ~90s. GO2 must land before that (v9 proved tap+10s works).
- **zhook v4.18** (.zlog0644 + signal numbers + .zflag restart re-entry +
  zhW parent-watch + b=/s= env-length logs) — blob3340/3500.
- **dwrap cannot change i_size**: for every GSI file smaller than its device
  target, the stale EMUI tail (incl. zip EOCD) must be neutralized —
  dstage.py copies the source's EOCD record to the target's end.
- **Live pre-staging kills the host**: overwriting SystemUI/Settings on a running
  system crashed host system_server (16:0x). Staging ONLY inside the stall.
- **AOSP lar path dead** (ABI drift). **EMUI lar + AOSP framework** = the pair,
  whittled down registration by registration.
- Payload guard heartbeats (.hb) die ~50-85s after tap; handoff needs .z1i4
  inside that window (cycle v3: flag→.z1i4 at tap+8s→restore→stage→GO2).

## Where we are (end of day7)

`regscan.py` enumerates every register_* (array,count) in EMUI lar and diffs
entry names against AOSP framework/services dex: **18 candidate classes**
(MemoryIntArray, SparseArray×3, Camera startPreviewInner, BackupData*,
OverlayableInfo, ObbInfo, CameraCharacteristics$Key — several look like
class-attribution false positives: whole-array-missing results). Next step:
validate the list, then patch each array (swap missing entry with last entry +
decrement the count immediate — general fix, like the Log one-byte patch),
rebuild, attempt10.

## Key paths

- uar/: zhook.c (v4.18), cycle.sh (v3), dstage.py (EOCD fix), dstage_aosp.py
- gsi/out/: flag_notice.txt (v13 = AOSP12 BCP + hwframework.jar), stage set
  (35 files, EOCD-fixed), services_aosp.jar, framework.jar.dw (GSI), lar copies
- tools/: patch_las.py (GSI libandroid_servers: NEEDED renames +7 PLT stubs),
  patch_emui_lar.py (Log count byte), patch_lar.py (unused, AOSP path),
  dexscan/jnimap/aps2/regscan/extract_stage
- logs: /tmp/opencode/cycle_v*.log, aosp*.log, watch*.log (this session)
- full backup: ~/backups/full-backup-2026-12-28.tar.gz
