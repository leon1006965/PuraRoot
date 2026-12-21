# PuraRoot

Rooting a **Huawei Pura 80 Pro (LMR-L29, EMUI 15, kernel 5.10.43)** from the
`adb shell` (uid 2000) seat — bootloader **locked**, SELinux **enforcing**,
nothing flashed, `/system` never written to disk.

> **Disclaimer:** Research performed on a personal device. The write-up below
> documents a page-cache-only technique that leaves no persistent changes —
> a reboot returns the phone to 100% stock. Use on devices you own.

## Result

```
$ id   # captured over adb forward from the root server
uid=0(root) gid=0(root) groups=0(root),1065(reserved_disk),3009(readproc)
context=u:r:untrusted_app:s0
```

uid 0 was obtained **five times** across two payload generations (v8 + v9),
each time from a zygote restart, and each time the phone was returned to a
fully working, byte-identical-to-stock state.

---

## Target

| | |
|---|---|
| Device | Huawei Pura 80 Pro, LMR-L29 |
| OS | EMUI 15 (Android 15 base) |
| Kernel | 5.10.43 |
| Bootloader | **locked** (never touched) |
| SELinux | enforcing, no `setenforce` for any reachable domain |
| Starting point | `adb shell` → `u:r:shell:s0`, uid 2000 |
| `/system` | erofs (read-only) |

## Why not DirtyPipe?

CVE-2022-0847 is **patched** in this kernel — binary proof, in `push_pipe()`:

```asm
str  wzr, [x8, #24]      ; pipe_buffer.flags is zeroed → PIPE_BUF_FLAG_CAN_MERGE gone
```

## The chain

```
┌────────────────────────────────────────────────────────────────────┐
│ 1. DirtyWrap (CVE-2026-145930)                                     │
│    kTLS page-cache write: overwrite the first N bytes of           │
│    /system/bin/app_process64 IN MEMORY ONLY (erofs never sees it)  │
│                                                                    │
│ 2. Trigger                                                          │
│    SystemCrasher app → 7293×7293 splash → system_server OOM        │
│    → zygote restarts → init re-execs app_process64                 │
│                                                                    │
│ 3. Payload runs as uid 0 (domain zygote)                           │
│    setsid() + setcon(u:r:untrusted_app:s0) → root shell server     │
│    on abstract socket \0u466                                       │
│                                                                    │
│ 4. Shell out                                                        │
│    adb forward tcp:N localabstract:u466   ← adbd may connect,      │
│                                            shell may not           │
│                                                                    │
│ 5. Recovery                                                         │
│    restore app_process64 from plain adb shell (dwrap)              │
│    → root shell kills payload → init restarts REAL zygote          │
│    → system_server → homescreen, all files still stock             │
└────────────────────────────────────────────────────────────────────┘
```

---

## Stage 1 — the write primitive (DirtyWrap)

`/system` is read-only, so a normal `open(O_WRONLY)` on
`/system/bin/app_process64` fails with `EACCES`/`EROFS`. DirtyWrap
(CVE-2026-145930) writes the file's **page cache** through kTLS instead:

1. `socket(AF_INET)` → loopback **self-connect** (bind `127.0.0.1:0`,
   `getsockname`, `connect` to the same addr)
2. `setsockopt(SOL_TCP, TCP_ULP, "tls")` — attach kTLS
3. `setsockopt(SOL_TLS, TLS_TX, {version=0x0303, cipher=0x0033})` — dummy TX
   crypto state
4. Per page-chunk, the deterministic route:

```
lseek(tfd, off)
splice(file → pipe, n)          # pull the target's page-cache pages
splice(pipe → tls_sock, n, MORE)# TLS record header prepended in-place
write(spa[0], zeros, 16)        # socketpair padding dance
splice(spa[1] → pipe, 16)
splice(pipe → tls_sock, 16, MORE)
send(tls_sock, new_bytes, n, MSG_MORE)   # lands ON the page-cache page
```

5. `pread()` read-back verify; loop until the sha256 of the whole file
   matches the expected value.

The deterministic route fires on this 5.10 kernel; a race route
(15-byte chunks + a `clone(CLONE_VM)` sender thread) exists as fallback.
The primitive is **flaky** — always wrap it in a retry loop that checks the
final sha (we saw 1–12 attempts per success).

Because the target is erofs, dirty pages are **never written back**:
every reboot after a patched session booted back stock (`0ca25e6a…`),
verified three times.

### Why `app_process64`?

- read by shell (stage 1 can open it `O_RDONLY`)
- executed **by init as root** whenever zygote restarts
- tiny (20 408 bytes) — fits a payload + embedded original

## Stage 2 — trigger: kill system_server

`com.infinixfan01.systemcrasher` (own APK, source: github.com/leon1006965/SystemCrasher)
inflates a 7293×7293 splash view → `system_server` OOMs → Android restarts
zygote → init execs the (patched) `app_process64` → **payload = uid 0**.

The button is tapped manually; `am start` on the non-exported activity is a
`SecurityException` from uid 2000.

## Stage 3 — the payload

Freestanding aarch64 C, raw syscalls only (`-nostdlib -nostartfiles -static`),
replaces the first N bytes of `app_process64` (it is its own ELF, linked
ET_EXEC at `0x400000`, `-Wl,-n -Wl,-z,max-page-size=16` — the segment
alignment matters, a 64 K `max-page-size` pads the file past the 20 408-byte
budget).

```
uid != 0 (shell execs of patched app_process64: am/pm/uiautomator)
    → passthrough: linker64 /data/local/tmp/.a64  (real binary, [unrestricted]
      namespace, NO LD_LIBRARY_PATH) — shell tooling keeps working while patched

uid == 0 && /proc/self/attr/current contains "zygote"
    → takeover:
        setsid()                 ← escapes init's process-group kill on
                                    every subsequent zygote restart
        setcon u:r:untrusted_app:s0   ← the one domain that can exec sh
        listen abstract \0u466   ← root shell server (fork → dup3 → sh -i)
        (v8: hang in nanosleep — no restart churn, no watchdog)
```

### The SELinux walls (measured with a custom `qpolicy` tool)

| Action | Domain | Result |
|---|---|---|
| `connect` to `\0u466` | `shell` | ❌ `avc: denied { connectto } scontext=shell tcontext=untrusted_app` |
| `connect` to `\0u466` | **`adbd`** | ✅ → **`adb forward tcp:N localabstract:u466`** is the shell-out |
| exec `/data/local/tmp/u466` | `untrusted_app` (root sh) | ❌ `shell_data_file` exec denied |
| write `/sdcard`, `/data/local/tmp` | `untrusted_app` (root sh) | ❌ |
| signal zygote-domain procs | `shell` / `untrusted_app` | ❌ |
| `execmem` (anon RWX) | `zygote`, `untrusted_app` | ✅ (used by v9) |
| `tcp_socket` self (kTLS) | `untrusted_app` | ✅ full perms |
| `tcp_socket` | `zygote` | ❌ no rules — payload cannot kTLS from zygote domain |
| `setenforce` | any reachable domain | ❌ nobody has the permission |

So the root shell is real but **domain-locked**: it can run system binaries
and read anything, but it cannot exec our tools, write proof files, or signal
the hang process. All cleanup therefore runs from plain `adb shell` (which
*can* exec `/data/local/tmp/*` and *can* dwrap), or from reboot.

## Stage 4 — recovery (the important part)

The phone is sitting at the boot logo with `system_server` dead. To get it
back without a force-reboot:

```sh
# 1. restore app_process64 from plain shell — shell-domain dwrap works
#    even while the payload is hanging (proven repeatedly)
adb shell '/data/local/tmp/u466 dwrap /system/bin/app_process64 \
           /data/local/tmp/.a64 0'          # loop until sha = 0ca25e6a…

# 2. kill the payload from the root shell (same-domain signal = allowed)
adb forward tcp:39547 localabstract:u466
#    → kill -9 <payload pid>

# 3. init restarts zygote → REAL app_process64 → real zygote (~5 s)
#    → system_server → homescreen. Nothing on disk was ever changed.
```

---

## v9 — "homescreen + root at the same time" attempt

v8's hang keeps the root server alive but the phone on the logo
(no `system_server`). v9 tried to have both:

1. **Relocate** the whole payload image into fresh anon-RWX memory
   (`execmem` is allowed for both `zygote` and `untrusted_app`) via
   auxv `AT_PHDR` → `p_vaddr - p_offset` load-base math — so rewriting
   `app_process64` can't corrupt the code doing the rewriting
2. Decode the **embedded LZ4 of the original** `app_process64`
3. Fork a child: `setsid` + `setcon(untrusted_app)` + **dwrap-restore**
   (only `untrusted_app` has `tcp_socket` for kTLS) → signal the parent
   over a pipe
4. Parent exits on success → init restarts the *real* zygote → **homescreen**
5. Failure path: serve root + hang (v8 behavior)

**Outcome:** steps 1–2 worked, the child's single dwrap shot failed
systematically in the `untrusted_app` context (root cause not isolated —
the identical command from `shell` context succeeds every time), the
fallback did exactly its job: root shell served on `\0u466`, phone
calmly held the logo, no watchdog, no crash loop. We then recovered with
Stage 4 above — i.e. v9 degraded gracefully into v8.

## Artifacts

| File | Purpose |
|---|---|
| `payload.c` | v8/v9 payload source (raw syscalls) |
| `u466.c` | device tool: `dwrap` / `dread` / `sockprobe` / `ktlstest` |
| `qpolicy.c` | SELinux policy query tool (built against libsepol from `device_policy`) |
| `host_poller.sh`, `v9_watcher.sh`, `v9_recovery.py` | catchers / recovery |
| `ROOT_PROOF.txt`, `ROOT_PROOF_V9.txt` | captured `id` output, uid 0 |
| `SystemCrasher` | trigger app — github.com/leon1006965/SystemCrasher |

Device-side payload staging (all removed after the session):
`/data/local/tmp/{u466,.a64,.a64.pl9,.a64.rst,…}`.

## Evidence timeline

- `18:52 / 19:08 / 19:28` — `/data/dalvik-cache/u466.bin` written
  **root:root** by the payload (uid 2000 cannot create it)
- `20:57` — live root shell over `adb forward` (v8): `uid=0(root)`
- `22:16` — live root shell over `adb forward` (v9): `uid=0(root)`,
  followed by in-place recovery to a fully booted, stock system

## Lessons learned

- **Page-cache ≠ disk on erofs.** Patch freely; reboot always = stock.
  This makes experimentation safe: nothing is ever persistent.
- **`adb forward` is the root transport.** `shell` can't connect to app
  sockets, `adbd` can — never waste time on in-shell sockets.
- **`setsid()` is mandatory** for any helper that must survive zygote
  restarts (init kills the service's process group).
- **Hang, don't exit.** A payload that exits un-restored = restart churn =
  watchdog reboot. Hang = stable, indefinitely, until you fix it.
- **Domain-lock your expectations.** uid 0 in `untrusted_app` is not
  uid 0 in `init`: plan every cleanup step from a domain that can
  actually perform it (usually plain `shell`).
- **Retry the primitive** until the sha matches; treat every single-shot
  attempt as a coin flip.
- `pkill -f <pattern>` will match your own shell if the pattern appears
  in the command line — use the `[b]racket` trick.

## Final state

- `app_process64`, `dex2oat`, `sh`, `toybox`, `libVR.so` — all sha-verified
  stock
- bootloader locked and untouched, nothing flashed, no unlock
- `/data/local/tmp` cleaned; phone fully functional

---

# Part 2 — the PuraRoot app (day 2)

The exploit became an app: **PuraRoot** (`app/` in this repo) — compat
check (`LMR-LX9/LXR-L29` + `15.0.0.192`), on-screen logging, one-tap file
staging with a copy-able adb command, the SystemCrasher trigger embedded,
and a **full-screen Termux-style root terminal** that auto-opens whenever a
root session is alive (Enter-to-send, ↑ history, Clear, keep-screen-on).

## New walls discovered (day 2)

| Finding | Evidence | Consequence |
|---|---|---|
| **Abstract-unix `connectto` denied at runtime** despite an exact unconditional `allow untrusted_app unix_stream_socket untrusted_app { connectto }` in policy (no booleans exist; kernel source shows `unix_stream_connect` = AV-only) | `avc: denied { connectto } path="\0u466" app=com.puraroot` — unfixable from userspace, likely a Huawei kernel hook | **Switched the app↔server transport to TCP loopback** (`127.0.0.1:39546`), a fully-allowed path |
| **Per-app MLS categories** (`untrusted_app:s0:c210,c256,c512,c768`) | root sh (`:s0`, no cats) denied `search` on `/data`; another app can't traverse `app_data_file` labeled with *our* `c210` | root sh is blind below `/data`; cross-app file drops (the `su` idea) are impossible; explains the unix denial class too |
| **No `setcurrent` for `untrusted_app`** | `avc: denied { setcurrent }` + policy dump | can't re-label with categories → per-connection context matching impossible |
| **init gives zygote NO `PATH` env var** | `System.getenv("PATH") == null` in apps; bionic falls back to `/system/bin:/system/xbin` | the whole PATH-injection su design was built on my misreading of a shell's *default* PATH — abandoned |
| Apps can `execute+read` `dalvikcache_data_file` (plain `s0`), zygote can create there | policy + `/data/dalvik-cache/su` planted successfully | was the intended `su` location before the concept was dropped |
| `NetworkOnMainThreadException` hits socket **writes** too, not just connects | `[write failed: android.os.NetworkOnMainThreadException]` in-terminal | all terminal I/O on worker threads + a `BlockingQueue` writer |
| Package visibility: targetSdk30+ sees almost nothing | whitelist showed only 3 apps | `QUERY_ALL_PACKAGES` |

## Payload evolution (v8 → release)

- **v8**: `setsid` server + `setcon(untrusted_app)` + hang — proved root can be *held*
- **v9/v10**: pipe handoff, `X`-protocol — killed by init's **cgroup** kill (`setsid` escapes process *groups*, not cgroups)
- **v11/v12**: exit-file poll — blocked: zygote can't `search` `/data/local/tmp` (avc)
- **v12 final**: poll `app_process64`'s own `e_type` (`ET_EXEC`→`ET_DYN` on restore) — zero permission surface — then **`execve()` the real zygote in-process**: init never sees a service stop, so it kills nothing and the `setsid` server child **survives recovery → persistent root on a working phone**
- **release**: su/PATH experiments stripped back out — payload is just takeover + dual listener (unix+TCP) + e_type handoff (≈3 KB)

## Recovery runbook (still valid)

```sh
# stuck on logo? (payload hanging, server up)
adb shell '/data/local/tmp/u466 dwrap /system/bin/app_process64 /data/local/tmp/.a64 0'  # loop till sha=0ca25e6a
adb forward tcp:PORT tcp:39546   # root shell (adbd may connect, shell may not)
# from the root shell: kill -9 <payload pid>  -> real zygote -> homescreen
```

---

## Can SELinux be set permissive (temporarily)? — final answer: no

Investigated exhaustively (day 3). Every route is closed, with evidence:

| Route | Blocker | Evidence |
|---|---|---|
| `echo 0 > /sys/fs/selinux/enforce` | kernel's `sel_write_enforce()` internally calls `avc_has_perm(..., SECURITY__SETENFORCE)` — a hidden check beyond the file write | linux v5.10 `selinuxfs.c`; **no domain in the device policy holds `security { setenforce }`** (qpolicy) |
| Reload a policy that grants it | `sel_write_load()` requires `security { loadpolicy }` | **no domain holds it either** |
| `echo 1 > /sys/fs/selinux/disable` (the legacy runtime disable — **no avc check on the write**, payload can and did write it) | `enforcing_enabled()` returns only `state->enforcing`; `state->disabled` is never consulted by `avc_denied()` | `include/security.h` (v5.10) + empirical: payload v1.1 wrote it (zero avc denials for the write) and all previously-denied accesses **still** denied |
| `selinux=0` kernel cmdline | locked bootloader — nothing flashed (project rule) | — |
| Kernel memory write | no primitive exists — DirtyWrap only writes file page cache | — |

### AVC-internal levers (checked too)

| Lever | Result |
|---|---|
| Live AVC cache (`/sys/fs/selinux/avc/*`) | stats are read-only; only affects lookup speed, never decisions |
| `AVD_FLAGS_PERMISSIVE` (the `avc_denied` grant-anyway flag, fed by `policydb.permissive_map`) | **0 permissive types out of 3912** — new `qpolicy permissive` mode proves it |
| Bools / conditional rules | **0 bools, 0 conditional rules** (79 187 unconditional rules) — nothing toggleable |
| AVC cache poisoning | kernel memory — no write primitive (DirtyWrap = file page-cache only) |

The policy is maximally hardened: AOSP vendor policies usually leave a few
`permissive` HAL types behind; this one has none.

Consequence: the per-connection SELinux walls (unix-socket `connectto`,
MLS categories, `shell_data_file` exec) are permanent on this device. Every
one we needed was engineered around instead: **TCP loopback** transport,
**`e_type`-poll + in-process `execve` zygote handoff** (no service stop →
server survives recovery), **shell-side restore** (shell domain can dwrap),
and **adbd-forward** for host access.
