#!/bin/sh
# trigger_root.sh — arm->stall assumed held. Write .z1i4 (zhook starts,
# not-armed path = root server on :39546 + fall-through), poll for zhook's
# .zh marker (size1 = not-armed write "1"), THEN restore .orig so the
# fall-through lands on the stock image. Crash-retry loop is safe (init
# threshold =4 in4min; we use <=3).
S="/home/leone/platform-tools/adb -s53K0225925000515"

ST=$(timeout 15 $S shell 'echo e64=$(head -c18 /system/bin/app_process64 | od -An -tx1 | sed -n 2p | awk "{print \$1}"); ps -A -o NAME | grep -cx app_process64' </dev/null 2>&1)
echo "[trig] stall: $ST"
case "$ST" in
  *e64=02*) ;;
  *) echo "[trig] ABORT: not armed"; exit 2 ;;
esac

echo "[trig] writing .z1i4... $(date +%H:%M:%S)"
timeout 60 $S shell '/data/local/tmp/u466 dwrap /system/bin/app_process64 /data/local/tmp/.z1i4 0 >/dev/null 2>&1 && echo z1i4_ok' </dev/null 2>&1

echo "[trig] polling .zh for zhook (size==1)..."
GOT=0
i=0
while [ $i -lt 60 ]; do
  SZ=$(timeout 8 $S shell 'stat -c %s /data/dalvik-cache/.zh 2>/dev/null' </dev/null 2>/dev/null | tr -d '\r\n ')
  if [ "$SZ" = "1" ]; then
    echo "[trig] zhook marker seen at try $i (zh size=1)"
    GOT=1
    break
  fi
  sleep 0.5
  i=$((i + 1))
done
if [ "$GOT" != "1" ]; then
  echo "[trig] zhook marker NOT seen (zh=[$SZ]) — restoring anyway (plain stock boot)"
fi

echo "[trig] restoring .orig... $(date +%H:%M:%S)"
timeout 60 $S shell '/data/local/tmp/u466 dwrap /system/bin/app_process64 /data/local/tmp/.orig 0 >/dev/null 2>&1 && echo restore_ok' </dev/null 2>&1

echo "[trig] waiting for boot..."
i=0
while [ $i -lt 50 ]; do
  sleep 6
  OUT=$(timeout 8 $S shell 'echo e64=$(head -c18 /system/bin/app_process64 | od -An -tx1 | sed -n 2p | awk "{print \$1}"); echo bc=$(getprop sys.boot_completed); echo ze=$(cat /data/dalvik-cache/.ze 2>/dev/null)' </dev/null 2>/dev/null | tr -d '\r')
  echo "[trig] t+$((i*6))s: $OUT"
  echo "$OUT" | grep -q "e64=03" && echo "$OUT" | grep -q "bc=1" && break
  i=$((i + 1))
done
echo "[trig] done $(date +%H:%M:%S)"
