#!/system/bin/sh
# gosh.sh v3 - NO RESTORE. The dwrap restore was proven to kill all
# payload processes (skip-restore experiment 18:04: stable 15s without,
# dead 2s after). The patch is page-cache only -> REBOOT returns stock.
# Parent v2.4 execs the real zygote from /data/local/tmp/.orig itself.
D=/data/local/tmp
P=/sdcard/Android/data/com.puraroot/files
log(){ echo "gosh: $1"; }
log start
P_SHA=2e1a27675cc10150df0e2cf1c67216bd504231bdafe13287b2ece7065d7de49d
psha=$(sha256sum $P/payload.bin 2>/dev/null | cut -d" " -f1)
[ "$psha" = "$P_SHA" ] || { log "ERR payload.bin wrong hash: $psha (app re-staged?)"; exit 1; }
cp $P/u466 $D/u466 || { log "ERR cp u466"; exit 1; }
chmod 755 $D/u466
cp $P/payload.bin $D/.pl || { log "ERR cp payload"; exit 1; }
cp $P/orig_app64.bin $D/.orig || { log "ERR cp orig"; exit 1; }
cp $P/orig_app64.bin $D/.a64
etype(){ head -c 18 /system/bin/app_process64 | od -An -tx1 | sed -n 2p | awk '{print $1}'; }
log "ensuring puraroot app alive (pre-patch)"
ps -A -o NAME 2>/dev/null | grep -q puraroot || \
  am start -n com.puraroot/.MainActivity >/dev/null 2>&1
sleep 2
ps -A -o NAME 2>/dev/null | grep -q puraroot || { log "ERR app not alive"; exit 1; }
n=0; e=
while [ $n -lt 12 ]; do
  n=$((n+1))
  $D/u466 dwrap /system/bin/app_process64 $D/.pl 0 >/dev/null 2>&1
  e=$(etype)
  [ "$e" = "02" ] && { log "patched on try $n"; break; }
done
[ "$e" = "02" ] || { log "ERR patch failed (e_type=$e)"; exit 1; }
log "notifying app"
am broadcast --include-stopped-packages -a com.puraroot.START \
  -p com.puraroot >/dev/null 2>&1
i=0; ok=0; c=0
while [ $i -lt 60 ]; do
  c=$(ps -A -o UID,NAME 2>/dev/null | awk '$1=="0" && $2=="app_process64"' | wc -l)
  if [ "$c" -ge 3 ]; then
    ok=$((ok+1))
    if [ $ok -ge 2 ]; then log "payload up ($c uid0 procs)"; break; fi
  else
    ok=0
  fi
  sleep 1; i=$((i+1))
done
if [ $ok -lt 2 ]; then log "ERR payload never started (last uid0 count=$c)"; exit 1; fi
log "NO RESTORE - file left PATCHED (page cache only; reboot=stock)"
log "processes:"
ps -A -o PID,UID,NAME | grep -E "app_process64|zygote64|system_server" | grep -v grep
log "corruption detector: fresh app start"
am start -n com.puraroot/.MainActivity >/dev/null 2>&1
sleep 3
if ps -A -o NAME 2>/dev/null | grep -q puraroot; then
  log "app healthy (clean patch roll)"
else
  log "APP CRASHED on fresh start (bad patch roll - REBOOT NEEDED)"
fi
log "DONE"
