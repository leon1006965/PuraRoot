#!/usr/bin/env python3
"""v9 recovery: root-sh kill -> zygote restart -> payload retries restore.
Repeat (max 3 kills, paced) until app64 = stock, then wait for boot."""
import socket, subprocess, time, sys

ADB = ["/home/leone/platform-tools/adb", "-s", "YOUR_DEVICE_SERIAL"]
STOCK = "0ca25e6a42e76c751e1a53b9fa7635ca1fccc3db7779a442282c21902ac8852a"
PORT = 39546

def sh(cmd, t=30):
    try:
        r = subprocess.run(ADB + ["shell", cmd], capture_output=True,
                           text=True, timeout=t)
        return (r.stdout or "") + (r.stderr or "")
    except Exception as e:
        return f"__ERR__ {e}"

def app64():
    out = sh("sha256sum /system/bin/app_process64").split()
    return out[0] if out else "??"

def payload_pid():
    out = sh('ps -A -o PID,STAT,NAME | grep app_process64 | grep -v " Z"')
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 3 and "Z" not in parts[1]:
            return parts[0]
    return None

def root_cmd(cmd, wait_banner=0.4, wait_out=2.0):
    try:
        s = socket.create_connection(("127.0.0.1", PORT), timeout=8)
        s.settimeout(6)
        time.sleep(wait_banner)
        try:
            s.recv(4096)
        except Exception:
            pass
        s.sendall(cmd.encode() + b"\n")
        time.sleep(wait_out)
        out = b""
        try:
            while True:
                d = s.recv(4096)
                if not d:
                    break
                out += d
        except Exception:
            pass
        s.close()
        return out.decode(errors="replace")
    except Exception as e:
        return f"__CONN__ {e}"

print("recovery start", time.strftime("%H:%M:%S"), flush=True)

for attempt in range(1, 4):
    sha = app64()
    print(f"[{time.strftime('%H:%M:%S')}] attempt {attempt}: app64={sha[:16]}",
          flush=True)
    if sha == STOCK:
        print("RESTORED (already)", flush=True)
        break

    pid = payload_pid()
    if not pid:
        print("no payload proc (restart in progress?)", flush=True)
        time.sleep(10)
        continue

    r = root_cmd(f"kill -9 {pid}; echo KILLED=$?", wait_out=1.5)
    print(f"kill {pid}: {r.strip()[:120]!r}", flush=True)

    # poll for restore: payload restarts within ~2s, dwrap a few seconds
    for i in range(24):
        time.sleep(5)
        sha = app64()
        if sha == STOCK:
            print(f"RESTORED after kill (poll {i+1}) "
                  f"{time.strftime('%H:%M:%S')}", flush=True)
            break
    if sha == STOCK:
        break

    print("restore not yet; waiting for new server...", flush=True)
    # wait for the next server bind before trying again
    for i in range(12):
        time.sleep(5)
        out = root_cmd("id; echo __END__", wait_out=1.5)
        if "uid=0" in out:
            print("new root server up", flush=True)
            break
    time.sleep(45)   # pace: keep under init's critical restart counter

sha = app64()
print(f"final app64={sha[:16]} stock={sha == STOCK}", flush=True)

if sha == STOCK:
    # wait for framework
    for i in range(36):
        b = sh("getprop sys.boot_completed").strip()
        ss = sh("pidof system_server").strip()
        if b == "1" and ss:
            print(f"BOOTED system_server={ss} "
                  f"{time.strftime('%H:%M:%S')}", flush=True)
            break
        time.sleep(5)
    # final root proof on the healthy phone
    out = root_cmd("id; echo __END__", wait_out=2.0)
    print("FINAL ROOT:", out.strip()[:300], flush=True)
    with open("/home/leone/hwaudit/uar/ROOT_PROOF_V9.txt", "w") as f:
        f.write("v9 root shell over adb forward, phone fully booted\n")
        f.write(out)
print("recovery done", time.strftime("%H:%M:%S"), flush=True)
