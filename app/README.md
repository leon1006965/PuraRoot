# PuraRoot app

EMUI 15 root manager: compatibility check → stage files → one adb command →
embedded SystemCrasher trigger → **Termux-style uid-0 terminal** (auto-opens
while a root session is live).

## Build

```sh
./build.sh          # needs Android SDK build-tools 36 + platform android-37
```

`assets/` must contain (generated, not committed):

| asset | source |
|---|---|
| `payload.bin` | build `../payload/payload.c` (see `../payload/BUILD.md`), strip |
| `u466` | build `../tools/u466.c` for aarch64, strip |
| `orig_app64.bin` | `adb pull /system/bin/app_process64` (must be stock) |

## Flow

1. App extracts assets → `/sdcard/Download/puraroot/` + generates `go.sh`
2. User runs `adb shell sh /sdcard/Download/puraroot/go.sh` (copy button)
3. go.sh: dwrap-patch `app_process64` (retry until sha matches) → broadcast
   → embedded crasher OOMs system_server → zygote re-execs patched binary →
   payload serves root (TCP `127.0.0.1:39546` + abstract `\0u466`)
4. go.sh restores `app_process64` → payload detects `e_type` flip →
   `execve()`s the real zygote **in-process** (no init service stop → the
   `setsid` server child survives) → homescreen returns
5. App reconnects → terminal opens with `uid=0`

Key lessons encoded here: socket connects/writes must never happen on the
Android main thread (`NetworkOnMainThreadException`), `term`-style shared
state crosses threads only via `volatile` + a writer queue, and package
visibility needs `QUERY_ALL_PACKAGES`.
