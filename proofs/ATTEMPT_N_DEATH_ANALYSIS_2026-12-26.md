# Attempt N death analysis (2026-12-26 22:16–22:30) + v4.2 fix set

Log: `/data/local/tmp/guest.log` (persistent, survives reboots) pulled to
`/tmp/opencode/guest.log` (10.3 MB, spans attempt N-1 @21:37 + attempt N @22:16–22:30).

## What happened (attempt N)

1. 22:16:07 tap → stall held (payload parent + guard heartbeats in `.pp`/`.hb`).
2. 22:21–22:22 staging14 OK, dex2oat pre-dopt of services.jar OK (37 MB odex staged+verified).
3. `.z1i4` write: first attempt died on the `for i in1` typo; the corrected write DID land
   (proved after the fact — `.zh`/`.genv` exist with mtime 22:30:01; the earlier
   "ABSENT" readings were `cat` permission failures + `|| echo ABSENT`, not absence).
4. 22:29:39.9 `.poll` heartbeat stops, 22:29:40.7 `.hb` stops, `.sig` ABSENT
   → **payload parent SIGKILLed at ~22:29:40** (13m33s after tap = Huawei rescue timer).
   Mass kill took zygote32 + AudioFlinger/media/camera with it.
5. 22:29:41–22:30:01 init restarts zygote(64)+zygote_secondary(32) every 5 s; all abort;
   eRecovery → reboot → stock.

## The death chain (guest exec, pid 28679, markers written 22:30:01.308)

```
AndroidRuntime: Using default boot image            (no -Ximage anywhere; props unset)
E app_process64: Could not create image space with image file
  '/apex/com.android.art/javalib/boot.art:/system/framework/boot-framework.art!/system/etc/boot-image.prof'.
  Error was: Failed to open '/apex/com.android.art/javalib/arm64/boot-ext.art'
  → fall back to IMAGELESS running
E app_process64: Failed to return pre-allocated NoClassDefFoundError
F app_process64: thread.cc:4791] Check failed: new_exception != nullptr   → ABORT
```

Proven chain:

- **v4.1 inherited the full init env** (incl. `ANDROID_ART_ROOT=/apex/com.android.art`)
  → image/extension path resolution diverges (`javalib/arm64/boot-ext.art` — that file
  does not exist; real images live under `javalib/arm64/` for apex jars and
  `framework/arm64/` for system jars) → image load fails → **imageless**.
- Imageless mode must resolve every core class from BCP **dex** files, but the old flag
  BCP was only7 AOSP jars — **no ART-apex jars (core-oj/core-libart/okhttp/bouncycastle/
  apache-xml)** → `java.lang.Object` etc. unfindable → `CheckSystemClass` fails →
  ART cannot even allocate the pre-allocated NoClassDefFoundError → abort.
- Stock zygote32 (init env + stock BCP) instead logged
  `expected5 uncompressed dex files, but found4 in framework.jar` (EMUI boot-framework.oat
  vs staged AOSP framework.jar) then died on `NoSuchMethodError:
  android.util.Log.print_powerlog_native` (EMUI code + AOSP Log) — only after it RESTARTED;
  it survived the stall with its old private mappings.
- dex2oat had already warned about the same5-vs-4 mismatch at 22:21:42.

## Why attempt N-1 (21:37) survived the same staging

N-1 ran the **flag-only env** (no inherited init env, no `ANDROID_ART_ROOT`) → image
resolution took the working path → primary image loaded → apex classes came from the
image → system_server booted (packages.xml 21:37, SYSTEM_BOOT 21:37:50) → died only to
the same rescue timer ("boot never completed → rescue → eRecovery").

## v4.2 fix set (built, pushed, sha-verified)

1. **flag BCP = stock's first12** (apex5 FIRST, then framework, framework-graphics, ext,
   telephony-common, voip-common, ims-common, core-icu4j) — aligns with the primary
   image's component_count=5 AND makes imageless mode survivable (core classes present
   as dex). `payload/flag_notice.txt`.
2. **zhook v4.2** (`payload/zhook.c`): append init env but **skip `ANDROID_ART_ROOT=`,
   `BOOTCLASSPATH=`, `SYSTEMSERVERCLASSPATH=`**; `fchmod0644` after open (zygote umask
   0077 was leaving `.zh`/`.genv`0600 = shell-unreadable); forensics buffer4000 B;
   markers `v42` written to BOTH `/data/dalvik-cache/` and `/data/local/tmp/` (both
   shell-readable now — no root socket needed). blob2640 B ≤3504, `.z1i4` sha
   `e727fd5559ba85b0`.
3. **payload v3.29** (`payload/payload.c`): stall-start fork+exec of
   `setprop persist.sys.disable_rescue1` and `setprop persist.adb.tcp.port5555`
   (zygote/uid0 is the only domain that might get `set`; host verifies with getprop
   during the stall). bin sha `2e68a965a65bab59`,8688 B.
4. **`scripts/cycle.sh`** — one-shot post-tap script: sanity(e64=02) → dstage14 →
   `dex2oat --boot-classpath=<flag12>` (odex now matches the guest BCP checksum →
   actually accepted → fast system_server) → pull+stage odex/vdex → dwrap `.z1i4`
   (verified with `u466 vfy`) → watch zhP/zhL/zhG + system_server for9 min.

## Next attempt checklist

- **Ask passcode OFF (standing rule) before the AOSP attempt.**
- After any reboot: PIN → "Transfer files" → remove PIN; `adb tcpip5555`;
  restart persistent logcat (`setsid sh -c "logcat -f /data/local/tmp/guest.log -b all"`
  — never `pkill -f "logcat -f"` in the same command: it self-matches and kills the shell);
  restart `tw.sh`.
- Patch phase → user taps → run `scripts/cycle.sh` → watch markers → patient guest boot.
- Rescue budget ≈13.5 min from tap unless the `disable_rescue` probe landed
  (check `getprop persist.sys.disable_rescue` during the stall).
- M1 = screen + touch + open Settings; guest completion signal: new system_server pid +
  `zhG` comm + user confirming on-screen.
