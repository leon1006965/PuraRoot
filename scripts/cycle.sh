#!/bin/bash
# cycle.sh — ONE-SHOT post-tap cycle: stage14 (new flag) -> dex2oat with the
# GUEST boot classpath -> stage odex/vdex -> write .z1i4 (zhook v4.2) -> watch.
# Run ONLY while the stall is live (payload holding the zygote slot).
set -u
ADB="/home/leone/platform-tools/adb"
S="$ADB -s53K0225925000515"
cd /home/leone/hwaudit/uar || exit 1
FLAG_BCP=$(grep '^BOOTCLASSPATH=' /home/leone/hwaudit/gsi/out/flag_notice.txt | cut -d= -f2-)
echo "[cycle] flag BCP entries: $(echo "$FLAG_BCP" | tr ':' '\n' | wc -l)  $(date +%H:%M:%S)"

# --- stall sanity ---
ST=$(timeout 15 $S shell 'echo e64=$(head -c 18 /system/bin/app_process64 | od -An -tx1 | sed -n 2p | awk "{print \$1}"); ps -A -o NAME | grep -cx app_process64' </dev/null 2>&1)
echo "[cycle] stall: $ST"
case "$ST" in *e64=02*) ;; *) echo "[cycle] ABORT: payload not armed (e64!=02)"; exit 2;; esac

# --- 0.5) arm zygote_secondary with the sleeper BEFORE anything restarts
# it: init's onrestart chain restarts zygote32 when zygote64 restarts, and
# stock app_process32 + staged AOSP framework.jar = print_powerlog death
# -> crash loop -> fast eRecovery (seen 10:41 on attempt2). ---
echo "[cycle] arming app_process32 sleeper..."
timeout 60 $S push /tmp/opencode/sleeper32 /data/local/tmp/sleeper32 2>&1 | tail -1
timeout 30 $S shell '/data/local/tmp/u466 dwrap /system/bin/app_process32 /data/local/tmp/sleeper32 0 >/dev/null 2>&1; echo "e32=$(head -c 18 /system/bin/app_process32 | od -An -tx1 | sed -n 2p | awk "{print \$1}") (expect 02)"' </dev/null 2>&1

# --- 1) stage the14 files (incl. the new12-entry-BCP flag) ---
echo "[cycle] dstage14..."
python3 -u dstage.py 2>&1 | tail -4 || { echo "[cycle] dstage FAILED"; exit 3; }

# --- 2) pre-dexopt services.jar against the GUEST classpath ---
echo "[cycle] dex2oat (guest BCP)..."
timeout 240 $S shell "rm -f /data/local/tmp/s.odex /data/local/tmp/s.vdex; /system/bin/dex2oat --dex-file=/system/framework/services.jar --oat-file=/data/local/tmp/s.odex --instruction-set=arm64 --boot-classpath='$FLAG_BCP' >/dev/null 2>&1; echo rc=\$?; ls -la /data/local/tmp/s.odex 2>&1 | head -1" </dev/null 2>&1

# --- 3) pull + stage the odex/vdex into the oat path ---
timeout 90 $S pull /data/local/tmp/s.odex /home/leone/hwaudit/gsi/out/services.odex.dw 2>&1 | tail -1
timeout 60 $S pull /data/local/tmp/s.vdex /home/leone/hwaudit/gsi/out/services.vdex.dw 2>&1 | tail -1
python3 - <<'PY'
import sys
sys.path.insert(0, '.')
import dstage
dstage.TARGETS["services.odex.dw"] = "/system/framework/oat/arm64/services.odex"
dstage.TARGETS["services.vdex.dw"] = "/system/framework/oat/arm64/services.vdex"
ok = dstage.stage("services.odex.dw")
ok2 = dstage.stage("services.vdex.dw")
print("[cycle] odex stage:", ok, ok2)
sys.exit(0 if (ok and ok2) else 1)
PY
[ $? -eq 0 ] || { echo "[cycle] odex stage FAILED (continuing without pre-dexopt)"; }

# --- 4) WRITE .z1i4 (zhook v4.2) — verify with vfy ---
echo "[cycle] writing .z1i4..."
timeout 150 $S shell 'for i in 1 2 3; do /data/local/tmp/u466 dwrap /system/bin/app_process64 /data/local/tmp/.z1i4 0 >/dev/null 2>&1 && break; sleep 2; done; /data/local/tmp/u466 vfy /system/bin/app_process64 /data/local/tmp/.z1i4 2>&1 | tail -1' </dev/null 2>&1
echo "[cycle] $(date +%H:%M:%S) — takeover window open, watching..."

# --- 5) watch takeover markers + guest boot ---
for i in $(seq 1 90); do
  sleep 6
  OUT=$(timeout 8 $S shell 'comms=$(for p in /proc/[0-9]*; do cat $p/comm 2>/dev/null; done | grep -E "^zh" | tr "\n" ","); z=$(ps -A -o NAME | grep -cx "zygote64"); s=$(ps -A -o NAME | grep -cx "system_server"); bc=$(getprop sys.boot_completed); echo "comms=[$comms] z=$z s=$s bc=$bc"' </dev/null 2>/dev/null)
  echo "[t+$((i*6))s] $OUT"
  echo "$OUT" | grep -q "zhG" && echo "[cycle] >>> GUEST EXEC (zhG) SEEN"
  if echo "$OUT" | grep -q "s=1" && echo "$OUT" | grep -qv "comms=\[\]"; then
    if echo "$OUT" | grep -qE "zhG|zhL"; then
      echo "[cycle] >>>>> GUEST SYSTEM_SERVER UP — check the screen (M1: swipe + Settings)"
    fi
  fi
done
echo "[cycle] watch window ended $(date +%H:%M:%S)"
timeout 20 $S shell 'echo "zh=$(cat /data/local/tmp/.zh 2>/dev/null || echo ABSENT)"; echo "genv=$(head -c 200 /data/local/tmp/.genv 2>/dev/null || echo ABSENT)"; echo "genv_dc=$(head -c 120 /data/dalvik-cache/.genv 2>/dev/null || echo ABSENT)"' </dev/null 2>&1
