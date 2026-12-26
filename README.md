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

---

# Part 3 — over the SELinux wall by policy, not by permissive (day 4)

Day 3 closed the *permissive* routes. Day 4 changed the goal: instead of
flipping enforcing, **move into the privileged domains themselves**. This
part documents the payload v2 architecture, the runtime proof that the
domain transitions work, and the two operational discoveries that reshaped
the launch chain.

## The config.gz verdict (confirms day 3 at compile level)

`/proc/config.gz` is world-readable on this device:

```
# CONFIG_SECURITY_SELINUX_DEVELOP is not set    ← no `enforcing` field exists
# CONFIG_SECURITY_SELINUX_DISABLE  is not set    ← runtime-disable compiled out
```

- **DEVELOP off → `selinux_state` has no `enforcing` member** —
  `enforcing_enabled()` is literally `return true`. There is no byte to
  flip even with an arbitrary kernel write. Permissive is *design-dead*.
- **DISABLE off** explains why payload v1.1's `disable=1` write silently
  did nothing (stub handler) — the day-3 lesson "write primitive ≠ it
  landed" in the flesh.
- No `RANDSTRUCT` lines → struct offsets stable.
- **Kernel built Tue Nov 10 2026** → the CVE-hunt window for any future
  kwrite is *disclosures after 2026-11-10* (GhostLock already patched).
- `USER_NS=y, IO_URING=y, BPF_SYSCALL=y, NF_TABLES=y` — every classic
  LPE surface is compiled in (kwrite path still queued per the standing
  CVE rule; target remains AVC-cache poisoning → `loadpolicy` → crafted
  policy — but see below: we may not need it).

## The domain power map (all qpolicy-verified, then runtime-proven)

| From | Transition | Grants (verified in `device_policy`) |
|---|---|---|
| payload (uid 0, `zygote`) | `setresgid/setresuid(1000)` → `setcon system_server_startup` → `setcon system_server` | **`system_server`**: `property_service {ctl_start,ctl_stop,ctl_gsid,ctl_default}_prop` + `powerctl_prop` (OneOS-style service takeover), signal to `zygote/surfaceflinger/system_server/vold`, write `system_data_file` (packages.xml), `sock_file zygote_socket {write}` + `connectto zygote`, self-TCP `{create,bind,listen,accept}` |
| payload (uid 0, `zygote`) | `unshare(CLONE_NEWNS)` + `MS_REC\|MS_PRIVATE` + `mount tmpfs` + `pivot_root` | `capability zygote {sys_admin,setuid,dac_override,…}`; `dir {rootfs,system_data_file,tmpfs,…} {mounton,add_name}`; `filesystem tmpfs mount`; **no LSM hook on `pivot_root`** (checked in v5.10 `hooks.c`) → cap+DAC only |
| server child | `setcon untrusted_app` (dyntransition) | the proven root-shell domain; TCP `name_bind port_type` |

**The helper chain hit zero avc denials** — every step logged `OK`:

```
v2 helper start
uid0=0
setresgid1000=OK
setresuid1000=OK
uid1=1000
setcon_startup=OK
setcon_system_server=OK
helper ctx=u:r:system_server:s0
listen39547=OK
zygote_connect=ERR-111 after 30 tries     ← no real zygote existed yet (see open problems)
```

Container leg (per-step log streamed over pipe to its serve-child):

```
v2 container start
pipe2=OK
unshare_NEWNS=OK
make_rprivate=OK
child_setcon_untrusted=OK
child ctx=u:r:untrusted_app:s0
child_listen39548=OK
```

That is *practical* permissive for the two domains that matter: a
`system_server` process holding the takeover levers, and `zygote` holding
the mount primitives. `setenforce`/`loadpolicy` remain unreachable for
everyone — we no longer need them for the near-term goals.

## Payload v2 architecture (`payload.c`, three forks from the zygote stage)

```
payload (uid0, zygote domain) — crasher re-entry, as before
 ├─ FORK #1 "server":   setsid + setcon(untrusted_app) → root shell on
 │                       \0u466 + tcp39546 (v11-proven body, unchanged)
 ├─ FORK #2 "helper":   setsid → setresgid/setresuid(1000) → setcon
 │                       system_server_startup → setcon system_server →
 │                       listen tcp39547 (log channel) → guarded connect
 │                       /dev/socket/zygote (HARD GUARD: only when
 │                       getuid()==1000 — a wrong-uid connect throws
 │                       ZygoteSecurityException which zygote does NOT
 │                       catch) → serve step-log + /data/system/.v2helper
 └─ FORK #3 "container": setsid → pipe2 → unshare(NEWNS) → rprivate →
                         fork serve-child (stays on host root view:
                         setcon untrusted → listen tcp39548 → relay) →
                         tmpfs on /data/system → mkdir → bind /system/bin
                         + /proc → pivot_root → setcon → exit. Private
                         mount ns lives on with the serve-child; host
                         untouched (mounts gated on unshare+rprivate OK).
```

Every step is errno-logged (`sc()` returns `-errno` directly) — the
P40pro lesson: *policy-verified ≠ runtime-proven*.

## Discovery 1 — THE RESTORE KILLS THE PAYLOAD (skip-restore experiment)

The old chain restored `app_process64` right after launch. A controlled
experiment (gosh-nr.sh) showed:

| Time | State |
|---|---|
| t+0 … t+15 s, **no restore** | **all five processes stable**: parent, server, helper (uid 1000), container parent, container child |
| restore (`dwrap … .orig`) | — |
| t+2 s after restore | **everything dead**; parent never exec'd zygote (init had to start a fresh one) |

The restore's kTLS UAF write poisons the payload's *live instruction
pages* (they are MAP_PRIVATE file text — unmodified pages read through to
the page cache that the restore rewrites), or lands as random collateral.
v11 (3.1 KB, all code in file page 0) survived restores by luck of
roll size; v2 (8.5 KB, code crossing page 0x1000) does not.

**Consequence — the no-restore architecture:**
- The parent no longer waits for a restore. It execs the **real zygote
  from a saved copy** instead (v2.5: `/data/local/tmp/.orig` → copied to
  `/data/dalvik-cache/.zyg` → `execve`, see open problems).
- The file stays **patched** until reboot. The patch is page-cache only:
  **reboot = stock** (verified repeatedly: every reboot came back
  `e_type=03`, fresh pids, no residue).
- Restore remains available as a *session-ender* only (it kills children
  by design now).

## Discovery 2 — dwrap collateral is a dice roll

Every `dwrap` session (patch **and** restore) can poison *any* file's
cached page as UAF collateral. Observed rolls:

| Roll | Victim | Symptom |
|---|---|---|
| pre-reboot | hiview JNI lib | puraroot + magazine SIGSEGV in `linker64 soinfo_do_lookup` at **identical fault addr** (same poisoned .so) |
| run X | `libandroid_statslog` | app cold-start storm: `StatsLog.<clinit>` → `System.loadLibrary` → linker crash, same fault addr across apps |
| clean rolls | — | everything works (17:24 run) |

**Mitigations in `gosh.sh`:**
- **Corruption detector**: after the run, force a *fresh* app start —
  if it crashes, the roll was bad → `REBOOT NEEDED` (reboot clears page
  cache, guaranteed stock).
- **One dwrap per run** (patch only — restore eliminated above): halves
  the rolls.
- **Ensure the receiver app is alive *before* patching** so its libs are
  already loaded (one fewer fresh-load roll).

## Launch chain hardening (gosh.sh — the uniquely-named script)

Three separate failures were fixed here:

1. **False "payload up"**: the old `grep app_process64` matched `am`'s
   transient uid-2000 wrapper → restored stock *before* the real zygote
   restart → payload never ran. Now: **≥3 *uid 0* `app_process64`
   processes, stable across 2 consecutive samples** (parent + server +
   helper + container — also proves all forks are alive).
2. **The app re-stages its bundled assets on every start** — it overwrote
   our `payload.bin` (back to v11!) *and deleted our go.sh*. Fixes:
   - script renamed `gosh.sh` (the app only rewrites its known files),
   - `P_SHA` guard: refuse to deploy a payload whose sha ≠ the current
     build (the app's bundled script has no guard — that's how v11
     silently ran instead of v2),
   - push order: push payload *after* any app start; `gosh.sh` copies
     `.pl` before it ever starts the app.
3. **e_type detection** instead of maintained hashes: `02` = patched
   (`ET_EXEC` — our ELF's header), `03` = stock. dwrap self-verifies its
   bytes internally, so e_type is exact.

## Breadcrumb / IPC channel matrix (the constraint that shaped v2)

Who can write where, and who can read it back — measured, not assumed:

| Writer | `/data/local/tmp` (shell-readable) | `/data/system` (terminal-readable via `appdomain read`) | `/sdcard` (shell-readable) | TCP serve (adb forward) |
|---|---|---|---|---|
| `zygote` (parent, container) | avc ✗ (`shell_data_file` no write) | avc ✗ (file write no) | FUSE ✗ (root denied by MediaProvider) | name_connect ✗ |
| `system_server` (helper) | DAC ✗ (uid 1000, no `dac_override`, dir `0771 shell`) | **✓** (`create,write` + owner) | avc ✗ | **✓** |
| `untrusted_app` uid0 (server, container child) | DAC ✗ (no usable cap) | avc ✗ (read only) | DAC ✗ | **✓** (empirical: app→ephemeral TCP works) |
| `shell` (adb) | ✓ | avc ✗ | ✓ | ✓ |

Result: **helper logs → `/data/system/.v2helper` (read via terminal);
everything else → TCP**; container parent streams per-step into a pipe
(its end-of-run single write was lost when it died mid-mounts).
kmsg breadcrumbs are written but unreadable (`dmesg` = EPERM for shell,
`logcat -b kernel` empty).

## Open problems (as left at end of day 4)

1. **The exec vehicle (blocker #1)**: the parent must exec the *real*
   zygote after forking children.
   - direct `execve(/data/local/tmp/.orig)` → **avc-denied**: zygote has
     no `execute` on `shell_data_file` (falls into the e_type poll loop
     forever → no framework — this is why the last runs had no
     zygote/system_server and the helper saw `ECONNREFUSED`).
   - `linker64` handoff → zygote can't exec `linker64`/`system_file`
     either (its exec list: `zygote_exec, zygote_tmpfs,
     dalvikcache_data_file, dex2oat_exec, idmap_exec, …`).
   - **v2.5 attempt**: copy `.orig` → `/data/dalvik-cache/.zyg`
     (zygote holds *all* perms on `dalvikcache_data_file` incl. execute;
     no exec-transition → stays zygote) — build deployed, first run
     still showed parent stuck; diagnosis of *why* (file created? exec
     errno?) is the immediate next step.
2. **`zygote_connect=ERR-111`**: no listener on `/dev/socket/zygote`
   during the probe window — a *consequence* of (1): with no real
   zygote, only init's fd exists. Expected to resolve once the exec
   vehicle works; helper retries are the plan.
3. **Container parent's mount/pivot steps** never reached the log
   (died/exited before its first post-fork vstep or the pipe write) —
   per-step pipe writes are in v2.5, needs a clean run to confirm
   `tmpfs/mkdir/bind/pivot_root` results.
4. **Framework-down runs**: until (1) is fixed, each run leaves the
   phone without zygote/system_server (payload children fine, UI dead)
   → reboot recovers (stock).

## New lessons (day 4)

- **A restore can be more dangerous than the patch.** Page-cache writes
  are visible to *running* MAP_PRIVATE text mappings — an exploit that
  rewrites a binary's pages out from under live processes kills them.
  Verify with a skip-restore experiment before assuming restore is safe.
- **The exploit tool itself is an attack surface**: every dwrap run
  poisons random pages with some probability. Detect (fresh-app-start
  test), don't assume; budget a reboot per bad roll.
- **Scripts staged next to an app's assets are app-owned.** The app
  re-staged `payload.bin` *and* deleted our `gosh.sh` on start. Unique
  filenames + content-hash guards, or it will silently run its bundled
  (old) copy — which is exactly how "v2" launched v11 twice.
- **`grep`-based payload detection lies** (matched `am`'s transient).
  Detect the payload by a *signature only it can have*: uid 0 + ≥3
  processes.
- **Breadcrumb channels must be measured per-domain**: kmsg unreadable,
  sdcard FUSE denies root, `/data/local/tmp` is DAC- and avc-blocked for
  every payload domain. The terminal (via `appdomain read`) + TCP serve
  are the two channels that actually work.
- **`setsid()` + no-restore + reboot=stock** = the stable triangle:
  children survive init's group kills, nothing waits on a dangerous
  restore, and stock is always one reboot away.

---

# Part 4 — the reboot mystery solved + payload v2 campaign (day 4, evening)

## THE reboots: it was the power menu, not a guard

Every "tap crash → instant reboot" tonight was traced to a **literal click
on Huawei's power-menu Reboot button**:

```
21:33:25.006 HwGlobalActionsView.rebootActionClick(HwGlobalActionsView.java:2088)
              → HwGlobalActions.onRebootActionPressed → tryToRebootDevice
21:33:25.006 HwGlobalActions: callRebootInterface, huawei_reboot
21:33:25.006 PowerOnOff: PowerManagerService reboot ... reason:huawei_reboot, uid:1000
21:33:25.561 ActivityManager: ... system is shutting down
```

- The standalone **SystemCrasher APK is innocent** (pulled + strings-scanned:
  zero reboot code).
- `persist.sys.boot.reason.history` reasons `huawei_reboot` / `hwarmi_reboot`
  are all this same `HwGlobalActions` family (bootstat normalizes them).
- Corroborating: power-menu window (`HwGlobalActions`) animating at
  21:33:23, physical key events (power-button wake) in the same seconds,
  tap at :25 landing on Reboot.
- **Procedure fix:** wake with a SHORT power press, confirm SystemCrasher is
  foreground, then tap crash — never long-press power while aiming.

## dwrap collateral = page-cache poisoning (why apps crash between runs)

Every dwrap session (patch **and** restore) can poison an arbitrary cached
page as UAF collateral. Victims observed: `libandroid_statslog`, hiview JNI,
`m.huawei.iaware`/`hiview` (same fault addr across processes = one poisoned
page), googlequicksearchbox. Effects: receiver apps crash on start (broadcast
lost), MediaProvider death → app dir "Permission denied", app crash-storms.
**Reboot = clean page cache** (page-cache-only guarantee holds). Mitigations
built: corruption detector (fresh-app-start test), one patch per boot,
broadcast/trigger ordering, `am kill-all` grooming.

## Payload v2 line (status: launches proven earlier today, tonight unverified)

Working session proved at runtime (logs in `proofs/V2_DOMAIN_LOGS.txt`):
- helper: zygote → setresuid(1000) → setcon system_server_startup →
  **setcon system_server** → TCP listen — zero avc denials.
- container: unshare(NEWNS) + rprivate + child setcon + TCP listen.
- **skip-restore experiment**: children stable while patched; restore's UAF
  write kills live payload processes → two-stage design (fork AFTER restore)
  → later: **payload self-rescue** (restore the file itself via u466 as
  untrusted_app at N polls) so a manual crash never holds the framework
  hostage (hostage → Huawei rescue → eRecovery was real: eRecovery hit once).

Tonight's launches were all confounded by the power-menu reboots (the
crasher often never completed a real framework restart), so "payload never
appears on zygote restart" is **not yet a confirmed regression** — the repo
v2.5 payload (last proven launch, 18:38) is staged and ready for one clean
attempt tomorrow.

## Staged for tomorrow (device)

| Path | Content |
|---|---|
| `/data/local/tmp/stage/payload.bin` | repo v2.5 build, sha `2e1a2767…` |
| `/data/local/tmp/stage/{u466,orig_app64.bin}` | tools |
| `/data/local/tmp/gosh.sh` | two-stage launcher, `P=/data/local/tmp/stage` |
| `/data/local/tmp/.pl,.orig,.a64,u466` | runtime copies |
| PuraRoot app v9 (versionCode 9) | CrashActivity fix: null bg + 1.5 s starting-window hold |

App-dir (`/sdcard/Android/data/com.puraroot/files`) became permission-denied
after MediaProvider died — staging moved to shell-owned `/data/local/tmp`.

## Tomorrow's plan (one clean attempt)

1. Reboot (clear any poison) → confirm app healthy.
2. Re-arm: host logcat stream + per-second watcher (both die overnight).
3. Patch (stage payload → .pl → dwrap) → verify e=02.
4. **Procedure:** screen awake (short press), SystemCrasher foreground,
   tap crash system — no power-menu overlay.
5. Watch: breadcrumbs → children uid0≥3 → gosh restore → payload execs
   real zygote → verify root channels (tcp 39546/39547/39548).
6. If payload genuinely fails to appear on a real restart: bisect v2.5→v2.12
   (cow_own_pages, two-stage, self-rescue are the deltas).

## Lessons (part 4)

- **Believe the boot-reason history first** — it named the culprit
  (`huawei_reboot` via `rebootActionClick`) while we theorized about guards.
- **Pull and strings the trigger app** before blaming it — SystemCrasher was
  innocent all along.
- Watch your own automation for self-inflicted wounds: `pkill -f` matched my
  own shell three times; a driver's "aggressive recovery reboots" caused
  several of the very reboots we were debugging.
- Page-cache exploits poison *neighboring* pages: budget a reboot per bad
  roll and detect (fresh-app-start) instead of assuming.

---

# Part 5 — the plant saga + the cow bug (day 4, night)

## Why the payload must "plant" itself

The two-stage design needs the payload to **survive the restore** (the
restore's kTLS write rewrites `app_process64`'s page cache in place —
anything executing from those pages dies). The fix: copy the payload's own
image (`/proc/self/exe`) to a location it can **execute**, run from *those*
pages (unreachable by the restore), then poll → fork children (they inherit
the private image) → exec the real zygote.

## Every plant path, measured (all blocked — this device is TIGHT)

| Target | Result | Evidence |
|---|---|---|
| `/data/dalvik-cache/.zy` | **execve EACCES(13)** with *every* visible rule granted (`zygote file dalvikcache_data_file {…execute…}` ✓, labels ✓, no `noexec` ✓, no transition ✓) — path-blocked by a hidden/dontaudit rule | `.zy_fail` errno marker = `13` (both original +100ms retry) |
| `/dev/.zy` | create **avc-denied** — `/dev` is labeled `device`, zygote has no `add_name` on it | `.dev_fail` never created |
| `/mnt`, `/linkerconfig`, `/storage` | **`noexec` mounts** | `/proc/mounts` |
| private tmpfs over `/data/system` | unshare+rprivate+mount+mkdir all ✓ (stage1-3 passed), **stage4: file create/write denied** — fresh-inode label defaults to something zygote can't write (`.p_fail` = `4e`) | `.p_fail` stage marker |
| **memfd** (`memfd_create` + `fexecve`) | image written ✓ (`.m_ok`), **execveat failed** — memfd's sid is not `zygote_tmpfs` (or execute not granted on it) | `.m_ok` present, execveat returned |

Marker system that made this visible: `.m_ok`/`.m_fail`/`.p_fail`/
`.zy_fail` in `/data/dalvik-cache/` (fchmod'd to 0644 past umask0077 —
shell-readable after recovery). Also learned: **aarch64 has no `unlink`
syscall (=37 is `setxattr`!) — use `unlinkat` (=35)**; and zygote cannot
read `/dev/kmsg` (EACCES) or `/data/local/tmp` (the day-2 wall, reconfirmed).

## THE bug that killed v2.12 (and looked like a mystery for a day)

`cow_own_pages()` privatizes the payload's text with
`mprotect(text, PROT_READ|PROT_WRITE)` — **that strips PROT_EXEC from the
very page the CPU is executing from → the next instruction fetch is an NX
fault → instant silent SIGSEGV** (no libc = no tombstone = invisible).
That's why v2.8+ payloads "never appeared": they died within ~50 ms of
start, before any breadcrumb. v2.13 (cow removed) appeared every time —
confirming cow as the killer.

**Fix (v3.9): mprotect to RWX (prot=7) — keeps X during the window →
no fault; the write still triggers COW → private copy; then back to RX.**
zygote holds `process { execmem }` so RWX is avc-clean. Layout re-checked
per build (LOAD1 = 3 pages @0x400000, .data @0x412138 — the old hardcoded
addresses were stale, also fixed).

## Status at handoff (night of Dec 23)

- Phone: **stock (`e=03`), framework healthy, watchers stopped** — safe
  overnight state (no tap was in flight).
- Staged for tomorrow: `/data/local/tmp/stage/payload.bin` = **v3.9,
  sha `bb34e57e…`** (two-stage + fixed-RWX-cow + memfd attempt + markers),
  `gosh.sh`, u466, `.orig`/`.a64`.
- Protocol (proven): **user opens SystemCrasher FIRST → I patch → user
  taps crash system** (open-app-first makes the app immune to the patch
  roll's collateral; `CRASHER_SURVIVED` verified repeatedly).
- Expected v3.9 flow: logo stall (payload A polling on private text) →
  host restores → **parent survives** → children fork → exec real
  zygote → framework + persistent root children → verify tcp39546/7/8.
- If parent still dies at restore: next lever = the trampoline variant
  (run the mprotect dance from an anon RWX page) or accept retry-without-
  reboot loops (a failed cycle restores cleanly — no reboot needed).

## Lessons (part 5)

- **Never mprotect your own executing text to non-executable.** RWX or
  trampoline — never RW.
- **Build failure markers before you need them**: every blocked path
  left a shell-readable breadcrumb; that's the only way we got `EACCES`,
  stage codes, and the `.m_ok`/`.m_fail` split.
- **Policy hardness is real**: this device allows zygote to *write*
  almost nowhere executable — measure, don't assume (4 assumptions died
  today: dalvik-cache exec, /dev create, tmpfs labels, memfd sid).
- Incremental brace-surgery on C by pattern-match edits is error-prone —
  rewrite whole blocks (cost us three compile cycles).

---

# Part 6 — the kill-timing breakthrough (day 5, Christmas Eve)

## Instrumentation that finally pinned the death (v3.11/v3.12)

Added a **guard child** (forked after cow → inherits private text → rides
out the restore) heartbeating every 500 ms into `/data/dalvik-cache/.hb`
(`<parentstate><e_type>` per line), plus staged markers
`.d1`–`.d5` (restore-detected → fork server → helper → container →
exec zygote), `.glast` (why the guard stopped), `.pp` (own pid + ppid),
`.sig` (any catchable signal, written from a raw rt_sigaction handler —
**absent .sig after a death = SIGKILL**), and a self-cleaning `.cow`
(unlinkat first — its O_APPEND flag had been accumulating old runs).

## What the run proved (14:31 cycle)

- `.cow = |1x0|` → RWX+RX mprotects both fine, **all file-backed pages
  genuinely private** (PHDRs re-verified per build: LOAD1 3 pages
  @0x400000, .data always inside page 0x412000 which the cow write hits).
- **No `.d1`** → the parent never observed e=03; it died within ~1 s of
  the dwrap write completing. Guard's last beat = `S2` (died before it
  could record the flip). **Both killed at the restore, silently.**
- No `Fatal signal` anywhere (crash buffer covered by `logcat -b all`),
  no tombstone record, no lmkd/iAware/AppProcessKiller/AM line in the
  death seconds → **SIGKILL from somewhere with zero logging.**
- `dmesg`/kmsg locked down (dmesg_restrict), dropbox empty → kernel
  side unobservable from shell.

## The cascade explained (zygote rc)

`/system/etc/init/hw/init.zygote64_32.rc` has
`onrestart restart audioserver / media / netd / wificond / cameraserver
/ arkinit ...`. Timeline at the kill: payload A (init's zygote service
child — PPID theory, confirmed by our own payload comment "init never
sees a service stop") dies → init sees the zygote service stop →
**fires the onrestart chain** (audioserver died 14:31:30.8, netd fresh
14:31:31 — exactly matching) → restarts zygote (PPID=1, STIME at the
restore second) → forks system_server 1 s later → old-service cgroup
(`/uid_0/pid_*`, cgroup v2 per-pid groups) cleanup finishes off the
guard ~1 s after the parent. **Everything after the parent's death is
consequence, not cause.**

## Dead ends closed this session

- **DirtyPipe (`u466 dpipe`)**: kernel 5.10.43 has the fix
  (`push_pipe: str wzr,[x8,#24]` zeroes PIPE_BUF_FLAG_CAN_MERGE) —
  STATE.md already recorded it; re-confirmed. Also can't write page
  starts (offset % 4096 == 0), and stock vs payload differ at 4096/8192
  anyway.
- **/system is erofs (ro, dm-6)** → no remount, no plain-write restore;
  kTLS dwrap is the only write path.
- **Crasher APK** (pulled & strings-decoded): pure UI, "Bug discovered
  by @infinixfan01" — no exec/kill/property/recovery code. It is NOT
  the killer and NOT the zygote restarter.
- **No stale host pollers** (ps verified), `dwrap`/`cc_dwrap` source
  re-read: pure splice/kTLS, touches no processes.
- Top-level `__asm__` in payload.c made ld pad 53 KB of file gap
  (blew the 20408 budget) → restorer must be an inline-asm function
  (verified: first insn `mov x8,#139`, no prologue → safe rt_sigreturn).

## Next session's ready-to-run experiment (one tap, all data)

v3.12 staged at `/data/local/tmp/stage/payload.bin`
(sha `8c34fcc5…`, 11800 B) + `/data/local/tmp/.byte` (payload with
byte 5000 flipped). Protocol unchanged: open crasher → "open" → patch →
tap. Then during the stall:

1. `u466 dwrap /system/bin/app_process64 /data/local/tmp/.byte 0`
   → **1-byte content change, nothing else**:
   - parent dies → killer is **content-change-triggered** (integrity
     watcher on the file) → escape = exec a different path before
     restore (dwrap stock content into an expendable ≥20408-B
     system_file binary, exec that) or find/neutralize the watcher
   - parent lives → only the *full restore* (e_type flip / whole-file
     rewrite / kTLS action) triggers it → next discriminator is an
     e_type-only write
2. Then the normal restore → read `.pp` (PPID=1 confirms init's zygote
   service child), `.sig` (signal number, or absent = SIGKILL),
   `.d1`/`.hb`/`.glast`.

Also pending: `am start -n com.puraroot/.CrashActivity` as automated
trigger (never tested — crasher package name on device is
`com.infinixfan01.systemcrasher`).

## Status at handoff (Christmas Eve)

- Phone: **stock e=03, framework healthy, no payload, watchers
  stopped** — verified at 15:26 before USB drop (device disconnected
  after; state was already safe).
- Markers left on device (harmless, self-clean next run): `.cow`,
  `.hb`, `.pp` will be rewritten; `.pp` from v3.12 never ran (no tap).
- 4 local commits pending push (GitHub token still invalid).

# Part 7 — the killer model pinned + the escape gauntlet (day 5, Christmas, evening)

## THE killer model (final, fits every observation)

**Trigger:** the watcher fires ONLY when `/system/bin/app_process64`
content becomes **valid-zygote-class** (e_type 03 / byte-exact stock /
`.z1`). Proof: a payload→payload overwrite mid-stall (v3.21 → v3.22,
22:05) did **not** kill the running payload parent and did **not**
cause a re-exec (init only execs on service death). This also explains
why `.e1` (e_type flipped), `.byte`, and body-page writes were always
kill-free, and why the open-phase patch never kills the crasher.

**Scope:** at a trigger it reaps every process whose exe is in the
`app_process64`/`app_process32` **family** with content ≠ the new
content. Killed every time: payload64 parent+guard, payload32 loops
(v3.20), *stock* zygote32 (v3.20 cycle). Spared: toybox/shell/crasher
(not app_process*), and anything that execs *after* the scan (init's
`.z1` zygote, the lock-loser hang process).

**Not** comm-based (v3.19 `kworker01-03` renames died anyway — and
`prctl` was being called with syscall 156; the real aarch64 number is
**167**, confirmed from asm/unistd_64.h). **Not** opener-based (v3.15+,
children never opened the file post-write and still died). **Not**
mm-text-based (v3.9 privatized text didn't help) → it reads
`/proc/pid/exe` (path and/or the file behind it).

## `.z1` recovery = reliable framework restore

`.z1` = stock app_process64 with only byte 9 (EI_PAD) flipped →
readelf-valid zygote. After the kill reaps the payload, init restarts
the zygote64 service and execs `.z1` → framework back in 3–20 s,
repeatedly, no reboot needed. Never restore byte-exact stock mid-run
(both stock and `.z1` are trigger-class; `.z1` is the safe one).

## The escape gauntlet (what died, with errno)

| # | escape | result |
|---|--------|--------|
| 1 | comm rename (v3.19) | killed — killer ignores names |
| 2 | loops on `app_process32` (v3.20) | killed at `.z1` **and** hijacked the zygote32 slot → lock-loser hang → system_server crash mid-lockscreen → reboot → **eRecovery**. NEVER patch app_process32 again. |
| 3 | `setcon_untrusted` + exec pL (v3.21) | transition works, exec **EACCES** (untrusted cannot exec `shell_data_file`, cannot write dalvik-cache) |
| 4 | direct exec pL from zygote (v3.22) | **EACCES** (`d13` in `.xe`) — zygote exec whitelist |
| 5 | zygote-labeled memfd + `execveat` (v3.22) | **EACCES** (`m13`) — v3.8's "zygote_tmpfs has execute" audit claim is WRONG; pL is mode 0777 so it is not DAC |

**Infrastructure that works:** `.xe` stage markers; comm signaling
(`prctl(167, PR_SET_NAME, …)` then read `/proc/pid/comm` — `ps -o NAME`
shows *cmdline*, not comm!); `.z1` recovery; stall-time chaining is
limited (payload→payload writes don't re-exec — the running image is
frozen until the service dies).

## RescueParty (new risk, taken seriously)

After the v3.21 stall + repeated framework kills, system_server
crash-looped with **no user tap** → Android RescueParty force-rebooted
the phone: `bootreason=reboot,rescueparty:andcold` (~22:00). Higher
RescueParty levels can mean factory reset; Huawei's own layer already
tripped eRecovery once today. **Rules: keep stalls short, minimize
cycles, never linger on a broken framework. If the phone reboots on its
own again, STOP and reassess before another cycle.**

## Next session's ranked experiments

1. **`PR_SET_MM_EXE_FILE`** (`prctl(PR_SET_MM=35, PR_SET_MM_EXE_FILE=7,
   pL-fd)`): re-points `/proc/pid/exe` without exec → dodges both
   path-read and content-read-via-exe. Needs CAP_SYS_ADMIN — first
   probe zygote64's `CapEff` (`pidof zygote64` + `/proc/PID/status`;
   earlier probe failed on shell quoting only). Requires un-#ifdef-ing
   `loops_entry()` (keep its `pw_main` call under `LOOPS_ONLY`) so the
   in-image escape child can run the loops after prctl succeeds.
2. **`setcon` to `shell` / `system_server`(+`system_server_startup`,
   transition proven) → exec pL**: the remaining domains that might
   hold `shell_data_file` execute. Report results via comm only —
   marker writes fail after a successful setcon.
3. **Fallback: e_entry injection into `.z1`** (stock zygote + hook that
   forks the loops — they then hold `.z1` content = current content =
   outside the victim set by construction). Bounded failure: the patch
   lives in page cache only, so any reboot (even RescueParty/eRecovery)
   returns to stock; worst case is the already-seen eRecovery screen.

## Staged state at handoff (Dec 25, ~22:15)

- Device (was): `/data/local/tmp/stage/payload.bin` =
  `b274c0d6` (v3.22, 7384 B), `stage/pL` = `b4cbd95c` (LOOPS_ONLY,
  7240 B, mode 0777), `.z1` = `ccbb0db3`, `.orig` = `0ca25e6a`,
  `u466`; app_process64 = `.z1` content (e=03), framework was healthy
  at 22:12:45.
- **adb lost the device at 22:13** (only stale `emulator-5554`
  remains) — unknown whether USB dropped or the phone rebooted again;
  check screen / replug before the next cycle.
- Host: `hwaudit/uar/{payload.c,u466.c,tw.sh}` = source of truth;
  builds `payload`/`payload32` in the same dir. This repo now carries
  payload.c, builds, u466.c, tw.sh, watcher log, gzipped logcat.
- 7 local commits pending push (GitHub token still invalid).

# Part 8 — ROOT (day 6): the injection wins

## Proof (proofs/ROOT_PROOF_INJECTION.txt)

```
:/ # uid=0(root) gid=0(root) groups=0(root),1065(reserved_disk),3009(readproc) context=u:r:shell:s0
Linux version5.10.43 (os@localhost) ... clang15 ...
```
Interactive uid-0 shell on `127.0.0.1:39546`, framework healthy
alongside (zygote64 + system_server), stock bootloader untouched,
nothing flashed. Root lives in page cache → reboot = stock, by design.

## The killer — final single rule (fits every observation)

**At a write that makes `app_process64` valid-zygote-class content
(e_type03 / stock / `.z1*`), SIGKILL every process whose
`/proc/pid/exe` FILE does not currently hold valid-zygote-class
content.** Trigger is *not* any multi-page write: payload→payload
overwrites are invisible (v3.21→v3.22 chain-write killed nobody, no
re-exec). Evidence matrix:

| holder | exe-file content at write | fate |
|---|---|---|
| payload64 parent/guard | payload (ET_EXEC) | killed |
| pL loops (v3.24, shell uid0) | pL (ET_EXEC) | killed — **path irrelevant** |
| zygote32 with file32 patched (v3.20) | payload32 | killed |
| zygote32 with file32 stock | stock (ET_DYN) | survived |
| zygote64 across `.z1→.z1i→.z1i2` | clean ET_DYN each time | survived |
| adb shell / toybox / apps / init | clean system binaries | survived |
| anything exec'd after the scan | — | survived |

The comm-rename dodge (v3.19) failed because the killer reads exe
files, not names. It never checks mm text (v3.9 privatized text was
irrelevant).

## The escape gauntlet (all measured, with errno)

1. comm rename → killed anyway (and `prctl` is **167** on aarch64, not 156 — the v3.19 renames never even happened).
2. loops on `app_process32` → killed + zygote32-slot hijack → system_server crash → reboot → **eRecovery** (never patch app_process32).
3. `setcon untrusted` + exec shell_data_file → EACCES (and untrusted loses dalvik-cache writes).
4. direct exec of pL from zygote → EACCES (`.xe=d13`).
5. zygote-labeled memfd + execveat → EACCES (`m13`) — the v3.8 "zygote_tmpfs has execute" audit claim was wrong.
6. `PR_SET_MM_EXE_FILE` (needs only CAP_SYS_ADMIN, which zygote has) → EACCES: the kernel applies the same in-domain exec-permission check.
7. `setcon system_server_startup` works, but exec from there → EACCES, and the domain hop poisons later attempts.
8. **`setcon shell` works** (v3.24, first try) — shell can exec shell_data_file and bind TCP — but the loops' pL exe was still ET_EXEC → killed by the rule above.

Conclusion: from a payload lineage nothing survives; **the process
must exec the watched file itself after it becomes clean.**

## The winner: inject the root server INTO the zygote image

- Stock `app_process64` (sha `0ca25e6a`): PIE,11 PHDRs (no free
  slot), RX segment ends at `0x3250`, **file/VA `0x3250..0x4000` is
  section-free padding**, no GNU property note (BTI unenforced; entry
  begins `bti j` = BR-compatible).
- `zhook.c` + `zhook.ld` link a packed blob at `0x3250` (1118 B ≤
  3504): entry → write marker `.zh` → fork → **child** `setcon
  shell` (transition + bind both proven) → listen `127.0.0.1:39546`
  → accept → dup2 → `/system/bin/sh -i`; parent returns and `br`s to
  the original entry via `adr`-computed `load_base+0x2000`
  (sp untouched, AAPCS restores it).
- `inject.py`: grow the RX PHDR filesz/memsz `0x1250→0x2000`, splice
  the blob at file offset `0x3250`, retarget `e_entry→0x3250`.
  Section headers untouched → still parses. Result `.z1i2`
  (sha `13425a36`), still e_type03/ET_DYN.
- Validated with `qemu-aarch64-static` on the host (fork+bind proven;
  setcon reports `zhD22` without SELinux) before ever touching the
  device.

**On-device sequence (two taps total):**
1. Tap #1 wrote `.z1i`: framework recovered through the hook's
   jump-back (proving the handoff), but the server child died —
   zygote has no TCP perms (init owns its sockets).
2. Added child-only `setcon shell` + comm stages
   (`zh0/zhD/zhG/zhOK`) → `.z1i2` → Tap #2 → `.zh` marker +
   `zhOK` + port up + `id` over `adb forward` = **root**.

## Using the root shell

```
adb forward tcp:39549 tcp:39546
# then any TCP client on host:39549 -> interactive uid0 shell
```
(server also keeps the abstract unix socket `@u466`.)

## Re-root after a reboot (page cache is gone)

1. open SystemCrasher → "open"
2. patch: `u466 dwrap /system/bin/app_process64 stage/payload.bin` (v3.24, `99bb448f`) → `e=02`
3. tap crash → stall
4. `u466 dwrap /system/bin/app_process64 /data/local/tmp/.z1i2` (retry ×3, log output) → payload-era holders die (sacrificial), init execs `.z1i2`
5. `.zh` = Y, comm `zhOK`, port39546 → root; framework recovers from the same exec.

## Session incidents (documented, not repeated)

- RescueParty reboot (`reboot,rescueparty:andcold`) after accumulated
  system_server crash-loops; eRecovery twice (once from a stalled
  `.z1` dwrap failure — dwrap can silently give up: always log the
  full output and retry ×3). **Rules: keep stalls short, never linger
  without a recovery path, stop crashing once root is up.**

## Status at handoff (Dec26, root achieved)

- Device: root live (server `zhOK`, socket39546), framework healthy,
  `.z1i2` in page cache, stock on disk. adb forward rule `39549→39546` active.
- Reboot = stock; re-root procedure above (≈4 commands, one tap).
- Host: `hwaudit/uar/{payload.c,zhook.c,zhook.ld,inject.py,u466.c,tw.sh}`.
- Commits pending push (GitHub token still invalid): this one +7.
