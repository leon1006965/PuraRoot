#!/bin/bash
# cycle.sh — AOSP cycle v3 (guard-lifetime ordering):
#   tap+0 sanity/sleeper -> FLAG -> .z1i4 at ~tap+13s (payload guard is
#   alive ~50s; it must see the content change to hand off to zhook) ->
#   grace3 -> restore .orig -> stage the35 heavy files WHILE zhook polls
#   (COW'd, immune) -> GO2 at ~tap+65s -> jump -> AOSP boot.
# Everything must land before ~tap+90s (native degradation) / ~100-120s
# (Huawei watchdog -> eRecovery). zhook v4.17 logs every step to
# /data/dalvik-cache/.zlog (incl. crash signal numbers).
set -u
ADB="/home/leone/platform-tools/adb"
S="$ADB -s53K0225925000515"
cd /home/leone/hwaudit/uar || exit 1
FLAG_BCP=$(grep '^BOOTCLASSPATH=' /home/leone/hwaudit/gsi/out/flag_notice.txt | cut -d= -f2-)
echo "[cycle] flag BCP entries: $(echo "$FLAG_BCP" | tr ':' '\n' | wc -l)  $(date +%H:%M:%S)"

ST=$(timeout 15 $S shell 'echo e64=$(head -c 18 /system/bin/app_process64 | od -An -tx1 | sed -n 2p | awk "{print \$1}"); ps -A -o NAME | grep -cx app_process64' </dev/null 2>&1)
echo "[cycle] stall: $ST"
case "$ST" in *e64=02*) ;; *) echo "[cycle] ABORT: payload not armed (e64!=02)"; exit 2;; esac

echo "[cycle] arming sleeper32..."
timeout 30 $S shell '/data/local/tmp/u466 dwrap /system/bin/app_process32 /data/local/tmp/sleeper32 0 >/dev/null 2>&1; echo "e32=$(head -c 18 /system/bin/app_process32 | od -An -tx1 | sed -n 2p | awk "{print \$1}")"' </dev/null 2>&1

# --- FLAG first: zhook only needs this to start polling ---
echo "[cycle] stage FLAG... $(date +%H:%M:%S)"
python3 -u dstage_aosp.py flag_notice.txt 2>&1 | tail -2

# --- .z1i4 EARLY: guard alive -> handoff -> zhook reads flag -> polls ---
echo "[cycle] writing .z1i4... $(date +%H:%M:%S)"
timeout 150 $S shell 'for i in 1 2 3; do /data/local/tmp/u466 dwrap /system/bin/app_process64 /data/local/tmp/.z1i4 0 >/dev/null 2>&1 && break; sleep 2; done; /data/local/tmp/u466 vfy /system/bin/app_process64 /data/local/tmp/.z1i4 2>&1 | tail -1' </dev/null 2>&1
echo "[cycle] grace3s (zhook flag read)... $(date +%H:%M:%S)"
sleep 3

echo "[cycle] restore .orig (zhook self-COW'd)... $(date +%H:%M:%S)"
timeout 30 $S shell '/data/local/tmp/u466 dwrap /system/bin/app_process64 /data/local/tmp/.orig 0 >/dev/null 2>&1; echo orig_rc=$?' </dev/null 2>&1

# --- heavy staging WHILE zhook polls (EOCD tail-fix keeps zips valid;
#     stall window = system_server dead, staging proven safe there) ---
echo "[cycle] stage remaining set... $(date +%H:%M:%S)"
python3 -u dstage_aosp.py 2>&1 | tail -8 || { echo "[cycle] dstage FAILED"; exit 3; }

# --- GO2: zhook sees it within1s -> jump with FULL AOSP set staged ---
timeout 30 $S push /home/leone/hwaudit/gsi/out/go2.txt /data/local/tmp/go2.txt 2>&1 | tail -1
timeout 30 $S shell '/data/local/tmp/u466 dwrap /system/etc/NOTICE.txt /data/local/tmp/go2.txt 0 >/dev/null 2>&1; echo go2_rc=$?' </dev/null 2>&1
echo "[cycle] GO2 FIRED at $(date +%H:%M:%S)"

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
echo "[cycle] watch ended $(date +%H:%M:%S)"
timeout 20 $S shell 'echo "zlog:"; cat /data/dalvik-cache/.zlog 2>&1 | head -20; echo "zh=$(stat -c %s /data/dalvik-cache/.zh 2>/dev/null)"' </dev/null 2>&1
