#!/bin/bash
# persistent per-second watcher (keep OUT of /tmp: PC shutdown wipes it)
A="/home/leone/platform-tools/adb -s 53K0225925000515"
OUT=/tmp/opencode/tw.log
echo "armed $(date +%H:%M:%S)" > $OUT
for i in $(seq 1 900); do
  out=$(timeout 6 $A shell 'u0=$(ps -A -o UID,NAME | awk "\$1==\"0\" && \$2==\"app_process64\"" | wc -l); e=$(head -c 18 /system/bin/app_process64 | od -An -tx1 | sed -n 2p | awk "{print \$1}"); z=$(ps -A -o NAME | grep -c "zygote64"); s=$(ps -A -o NAME | grep -c "^system_server$"); echo "$u0 $e $z $s"' </dev/null 2>/dev/null)
  if [ -z "$out" ]; then
    echo "[$(date +%H:%M:%S)] ADB-DOWN" >> $OUT
  else
    echo "[$(date +%H:%M:%S)] $out" >> $OUT
  fi
  u0=$(echo "$out" | awk '{print $1}'); e=$(echo "$out" | awk '{print $2}'); s=$(echo "$out" | awk '{print $4}')
  if [ "$e" = "03" ] && [ "${u0:-0}" -ge 3 ] 2>/dev/null && [ "${s:-0}" -ge 1 ] 2>/dev/null; then
    echo "[$(date +%H:%M:%S)] SUCCESS-CONDITION" >> $OUT
    break
  fi
  sleep 1
done
echo "watcher done $(date +%H:%M:%S)" >> $OUT
