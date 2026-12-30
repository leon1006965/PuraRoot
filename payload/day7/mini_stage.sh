#!/bin/bash
# mini_stage.sh — stage ONE patched framework jar during a stall, then
# restore app_process64. The restore kills the payload (day-5 discovery),
# init execs the pristine stock app_process64 -> normal EMUI boot with the
# patched jar live in page cache. Reboot always returns to stock.
# Requires: payload armed (e64=02) + stall held (crasher tapped), pin OFF.
set -u
ADB="/home/leone/platform-tools/adb"
S="$ADB -s53K0225925000515"
cd /home/leone/hwaudit/uar || exit 1

ST=$(timeout 15 $S shell 'echo e64=$(head -c18 /system/bin/app_process64 | od -An -tx1 | sed -n 2p | awk "{print \$1}"); ps -A -o NAME | grep -cx app_process64' </dev/null 2>&1)
echo "[mini] stall: $ST"
case "$ST" in
  *e64=02*) ;;
  *e64=03*) echo "[mini] NOTE: e64=03 (already restored) — staging over live host is UNSAFE, abort"; exit 2 ;;
  *) echo "[mini] ABORT: payload not armed"; exit 2 ;;
esac

echo "[mini] stage services_patched.jar... $(date +%H:%M:%S)"
python3 -u - <<'PY'
import sys
sys.path.insert(0, '/home/leone/hwaudit/uar')
import dstage
dstage.OUT = '/home/leone/hwaudit/emui'
dstage.TARGETS = {'services_patched.jar': '/system/framework/services.jar'}
ok = dstage.stage('services_patched.jar')
print('STAGE', 'OK' if ok else 'FAIL')
sys.exit(0 if ok else 1)
PY
RC=$?
if [ "$RC" -ne 0 ]; then
  echo "[mini] staging FAILED ($RC) — not restoring, stall stays"
  exit 3
fi
echo "[mini] staged OK — restoring app_process64 (payload dies -> stock zygote) $(date +%H:%M:%S)"
timeout 60 $S shell '/data/local/tmp/u466 dwrap /system/bin/app_process64 /data/local/tmp/.orig 0 >/dev/null 2>&1; echo orig_rc=$?' </dev/null 2>&1

echo "[mini] waiting for boot..."
for i in $(seq 1 40); do
  sleep 6
  BC=$(timeout 8 $S shell 'getprop sys.boot_completed; echo e64=$(head -c18 /system/bin/app_process64 | od -An -tx1 | sed -n 2p | awk "{print \$1}")' </dev/null 2>/dev/null | tr -d '\r')
  echo "[mini] t+$((i*6))s: $BC"
  echo "$BC" | grep -q "e64=03" && echo "$BC" | grep -q "1" && { echo "[mini] EMUI BOOTED with patched services"; break; }
done
timeout 15 $S shell 'logcat -d -t200 2>/dev/null | grep -iE "SurfaceAnimation|ExtremeAnimation|FATAL" | tail -5' </dev/null 2>&1
echo "[mini] done — test the close/tap animations now. Reboot = stock."
