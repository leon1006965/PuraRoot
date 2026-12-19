#!/bin/sh
# Post-reboot: verify clean -> patch v8 -> arm catcher -> report READY.
A="/home/leone/platform-tools/adb -s YOUR_DEVICE_SERIAL"
D=/data/local/tmp
EXP=eefd372c4f0d387503cc04fb928225f6c4feda6a79b44b1f9186a6fe81481913

echo "waiting for device+shell..."
i=0
while [ $i -lt 180 ]; do
  if timeout 12 $A shell echo ok 2>/dev/null | grep -q ok; then break; fi
  i=$((i+1)); sleep 10
done
timeout 12 $A shell echo ok 2>/dev/null | grep -q ok || { echo "NO_SHELL_after30min (unlock?)"; exit 1; }
echo "shell up after ~$((i*10))s"

timeout 600 $A shell '
D=/data/local/tmp
echo "== verify clean boot state =="
echo "uptime: $(uptime)"
echo "app64: $(sha256sum /system/bin/app_process64 | cut -c1-8) (want stock0ca25e6a)"
echo "zygote: $(ps -A -o PID,NAME | grep zygote64 | awk "{print \$1}" | head -1)"
svc power stayon true
echo "== patch v8 =="
s=$(sha256sum /system/bin/app_process64 | cut -c1-8)
if [ "$s" = "0ca25e6a" ]; then
  n=0
  while [ $n -lt 12 ]; do
    n=$((n+1))
    $D/u466 dwrap /system/bin/app_process64 $D/.a64.pl 0 >/dev/null 2>&1
    s=$(sha256sum /system/bin/app_process64 | cut -d" " -f1)
    echo "try$n: ${s:0:16}"
    [ "$s" = "eefd372c4f0d387503cc04fb928225f6c4feda6a79b44b1f9186a6fe81481913" ] && { echo V8_PATCHED; break; }
  done
elif [ "$s" = "eefd372c" ] || [ "$s" = "eefd372c4f0d387503cc04fb928225f6c4feda6a79b44b1f9186a6fe81481913" ]; then
  echo "already patched"
else
  echo "UNEXPECTED STATE - not patching, inspect first"
  exit 2
fi
echo "== quick health: am works? =="
am start -W -n com.infinixfan01.systemcrasher/.MainActivity 2>&1 | grep -E "Status|Error" | head -2
echo "READY_FOR_TAP"
' </dev/null 2>&1

echo "== arm catcher =="
sh /home/leone/hwaudit/uar/host_poller.sh &
echo "catcher armed (pid $!)"
