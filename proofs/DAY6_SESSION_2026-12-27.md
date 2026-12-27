# Day-6 session: attempts N+2…N+4 — the SIGABRT loop, v4.5, and what's next

Log sources: device `/data/local/tmp/guest.log` (persistent; pulled copies in
`proofs/`), host `/tmp/opencode/finish_stage.log`. Device ended **stock, healthy,
e64=03, no stall running** (safe to leave).

## What each attempt did

### Attempt N+2 (11:01–12:31, payload armed by the PATCH itself — no tap needed!)
- The dwrap of the payload at11:01:14 reaped zygote within3s (killer fires on
  app_process64 writes of *valid-zygote-class* content? — actually the payload
  write is e_type02; the observed death at+3s needs a note: patch→framework death
  with NO crasher tap — the stall began by itself). `.pp`=11:01:14.
- `cycle.sh` ran the full chain in ~80s (stage14 → dex2oat(guest BCP) → odex →
  dwrap .z1i4) — **the pipeline works end-to-end**.
- zhook **v4.3** ran, guest exec'd (yesterday's analysis), guest died imageless
  (flag BCP lacked apex jars — since fixed: flag is now stock's first12).

### Attempt N+3 (12:37 write →13:11 eRecovery) — zhook v4.4
- v4.4 = no-fork/no-exec in-place design (mutate entry envp, return to shim's
  `load_base+0x2000` jump).
- `.zh`/`.genv` written12:37 (v4.3's run actually — v4.4's first run at13:10).
- Guest child (pid10981) reached `ZygoteInit` + `boot_progress_start` then died
  **silently ~1s in** (no tombstone = SIGKILL) — the **re-open rule** of the
  pinned killer: the child's *second* execve of app_process64 after a write event
  = re-open → reaped. (Post-scan execs are spared, but a re-open by an alive
  process is not.)
- **v4.4's own death: SIGABRT SI_USER ×4 in a5-second cadence**
  (13:09:48 / :53 / :58 /13:10:03) — each: tmp `avc denied {search}` (zygote can't
  traverse /data/local/tmp)7ms before the signal, **pc = zhook blob+0x5DC =
  right after the `mmap` svc#0**, crash_dump tombstone, then init's5s restart
  throttle →4 rounds → init critical-service recovery = fast eRecovery.
  The `.z1i4` write at~13:09:48 was the trigger of the loop.
- **Root cause class: v4.4's anon `mmap(4096,RW,ANON)` from a zygote-class
  process** (only delta vs the surviving v4.3 run). The `/data/local/tmp` avc
  denials are ALSO new-ish (v4.3 had them at12:37 and survived — so denial alone
  is not the killer; the mmap is the prime suspect).

### Attempt N+4 (13:39 tap →13:43 takeover → eRecovery ~13:44) — zhook v4.5
- v4.5 = **in-place string rewrite**: locate stock `BOOTCLASSPATH=`,
  `SYSTEMSERVERCLASSPATH=`, `ANDROID_ART_ROOT=` strings on the entry stack and
  overwrite their BYTES with the flag lines / `ONEOS_GUEST=1` (stock strings are
  strictly longer → always fit). Same pointers, same envp array, **zero new
  syscalls**, no fork/exec/mmap/tmp. Markers to dalvik-cache only (`v45`).
- **Ran at13:43:05 (markers ✓), ZERO SI_USER SIGABRTs ✓ — the mmap fix worked.**
- Death: **UNKNOWN** — eRecovery within ~60s. **The persistent logcat died at
  13:35:09 because `adb tcpip` (run AFTER starting logcat) restarts adbd and
  kills it** — prep-order bug repeated from this morning. No log = no diagnosis.

## Proven facts to keep

1. **dwrap speed**: single-shot dwrap fails >~45 KB (EAGAIN race loop,15 B/iter
   =2.2 s/window). Windowed (32 KB) + **warming the target first** (`cat target
   > /dev/null`) → deterministic route: **~60 ms/window, `VERIFIED after N
   iterations`**. Cold pages → race route (2.2 s/window). Always warm, always
   verify (`u466 vfy`), reruns are idempotent.
2. **Minimal staging set for M1**: flag (NOTICE.txt),6 neutered odex/vdex/art
   pairs, framework-graphics, **services.jar** (AOSP system_server, windowed
   ~2 min warm). Everything else intentionally left as **EMUI** (API-superset
   compatible with AOSP code, loads with the real boot images = faster boot;
   EMUI Settings opened by the *guest's* PMS still proves M1).
3. **sleeper32** (`payload/sleeper32.c`,668 B arm32 ELF): armed over
   app_process32 BEFORE the .z1i4 write — kills the `onrestart` zygote32 crash
   loop (stock app_process32 + staged AOSP framework.jar = print_powerlog
   NoSuchMethodError → loop → eRecovery).
4. **Prep order: `adb tcpip` FIRST, then persistent logcat, then NO adbd
   restarts** (tcpip kills the setsid'd logcat — lost TWO attempt logs this way).
5. The killer model (README Part7) holds: trigger = valid-zygote-class
   (e_type03) content writes to app_process64; reaps app_process* holders with
   ≠ content; post-scan execs spared; **re-opens by alive processes are NOT
   spared** (the v4.3 child exec death) — so the guest must never exec the file
   a second time → v4.5's return-to-shim design (init's exec is the guest).
6. Stall has **no timer** (90+ min observed); eRecovery comes from zygote
   *crash-loops* (init critical recovery), not from time. Avoid crash loops and
   the stall lasts.

## Next attempt (everything is staged for it)

- Device: stock ✓, `.z1i4` v4.5 on device ✓ (sha `5dc18c4543dc025d`),
  payload v3.29 ✓, sleeper32 ✓, logcat growing ✓ (after tcpip), watcher ✓,98%.
- Cycle: passcode check → open crasher → patch → tap → quick-stage (tiny set
  seconds + services.jar ~2 min warm) → dwrap .z1i4 → **watch zhG + ZygoteInit +
  boot_progress + system_server** with the log actually alive.
- If v4.5's guest dies again: the log will say where. Suspects if ART starts:
  (a) env rewrite correctness — read `.genv` next time via a root socket spawned
  by the payload (payload can fork a listener before the takeover), or have zhook
  write `.genv` to `/data/dalvik-cache` **and** chmod via fchmod (already does —
  root-only; the fchmod syscall number needs verification: mode stayed0600),
  (b) image loading with the new flag BCP (stock's first12 = apex5 first —
  aligned with the base image's component_count=5, should load), (c) the
  in-place string rewrite hitting a shorter-than-expected stock string (verify:
  stock BOOTCL≈2500 B ≫ ours530 B ✓, stock SS-CP≈1500 ≫ ours150 ✓ — safe).

## Files

- `payload/zhook.c` — **v4.5** (in-place string rewrite; v4.4/v4.3 history in
  comments), `payload/sleeper32.c`, `payload/builds/z1i4_v45_20261227.bin`,
  `scripts/cycle.sh` (sleeper arming + guest-BCP dex2oat), `payload/flag_notice.txt`
  (12-entry stock-prefix BCP).
- `proofs/guest_attemptN_20261226.log.gz` — yesterday's full log (10.3 MB).
- This doc = the day-6 record.
