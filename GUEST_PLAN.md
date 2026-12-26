# GUEST_PLAN — AOSP second userspace on the Pura 80 Pro (OneOS method)

Status: **setup complete, Phase0 probes next.** Written Dec 26,2026.
Root prerequisite: `.z1i2` injection (README Part 8) — re-root procedure
documented there; every experiment cycle starts from it.

##0. Goal ladder

- **M1 (first load):** a guest AOSP shows its UI on the panel, touch
  works, Settings opens. Nothing else required.
- **M2:** a repeatable switch/return cycle (guest up, back to EMUI,
  again).
- **M3:** feature work (audio, camera, guest apps, ...).

##1. Why this is feasible on THIS phone (evidence, not hope)

The user's warning is absorbed: no device trees, no GPU drivers, dead
modding community, hostile vendor. The OneOS method (open source:
`fahadalijaved/OneOS`, `WeWaffles/OneLineage`,
`crabcakes97/Samsung-GSI-Loader`) sidesteps ALL of that by design:

| Obstacle | Why it doesn't apply |
|---|---|
| No device tree | We never boot a different kernel. Host kernel5.10.43 keeps running; guest is userspace only. |
| No GPU driver for Maleoon | Guest renders through the HOST's vendor stack: `gralloc.kirin9020.so`, `hwcomposer.kirin9020.so`, `vulkan.hvgr_v300.so`, `libmaleoon_v200.so` — all mounted from host `/vendor`, already working. |
| Locked bootloader | Nothing is ever flashed. GSI lives as a file under `/data`; switch = mount namespace + pivot. Reboot = stock EMUI (page-cache rule from day one). |
| No community/roms | We don't need a rom: a stock AOSP GSI + host vendor. OneOS's scripts (saved locally) are the reference implementation. |
| Huawei restrictive | We hold uid-0 root with an exec hook inside init's own zygote path — something OneOS (Magisk-based) would love to have. |

Device facts verified live (Dec26 recon, root socket):

- `ro.build.version.release=12`, `sdk=31`, `ro.treble.enabled=true`,
  `ro.vndk.version=31` → **host is Android12 / VNDK31.**
- Separate `/vendor` + `/odm` (erofs, dm-verity), FCM matrices `.3`–`.6`
  present → formal Treble layout EXISTS (Huawei did implement it).
- `/dev/loop-control` + loop0-15 exist; `/data` has **417 GB free**;
  our shell already runs in **init's mount namespace**.
- toybox ships **losetup, unshare, nsenter, pivot_root, mount, umount,
  setsid, tar** — the core toolset needs no busybox. (No xz/debugfs on
  device → decompress/extract on the PC.)
- Guest target = **Android12 generation GSI** (phh v416 "squeak"
  arm64-ab-vanilla, downloading/staged in `hwaudit/gsi/`). Same
  generation ⇒ `ro.*` props, VINTF HAL versions, HIDL/AIDL interfaces
  mostly already match ⇒ the entire resetprop/overlay layer OneOS needs
  for cross-gen guests can be skipped at first.

##2. The hard parts (honest) and how each is handled

1. **Our root is `u:r:shell:s0` — a weak domain.** Measured Dec26:
   `unshare`=EPERM, `setenforce`=denied, `ctl.*` props=denied,
   property-area=denied, **even mkdir in /data/local/tmp=DENIED**
   (uid0 but no `dac_override` allow). OneOS leans on Magisk's
   near-permissive domain; we don't have one.
   → **Handling: run the takeover from the `zygote` domain**, where we
   have PROVEN evidence (proofs/V2_DOMAIN_LOGS.txt): full `CapEff`,
   **`unshare(CLONE_NEWNS)` + `make-rprivate` = OK**, and
   `zygote → system_server` transition = OK with zero avc denials.
   All file staging happens via `adb push` (adbd owns /data/local/tmp).
2. **No `ctl.stop`.** OneOS hammers `setprop ctl.stop zygote` to stop
   the host framework and keep it stopped.
   → **Handling: our zhook runs at EVERY init exec of app_process64.**
   Takeover flag set → zhook forks a guest-launcher child and the
   parent **sleeps forever in init's zygote service slot** — init sees
   the service alive, never restarts it, never re-execs → no bounce,
   no ctl props needed. The crasher tap (user-present anyway) is the
   trigger that kills host system_server → host zygote dies → init
   restarts it → zhook sees flag → takeover.
3. **SELinux labels for the guest's `/data`** — the biggest unknown.
   Guest system_server must be able to write its data tree; labels come
   from create-contexts we may not be allowed to set from zygote.
   → Phase0 probes chcon / `mount -o context=` from both candidate
   domains; fallbacks: tmpfs with explicit context, or pre-created
   trees pushed via adb with restorecon-equivalent.
4. **Host services vs guest services.** Same generation ⇒ try keeping
   the HOST SurfaceFlinger first (guest system_server → host SF over
   binder, both Android12). Only if display fails: guest SF + kill the
   composer (kill = init auto-restart, which works without ctl props).
   SIGSTOP stands in for ctl.stop where a service must be frozen.
5. **Watchdog/rescue exposure** (learned the hard way — Part8):
   sessions stay short, every path has a return, and the flag is
   **page-cache-only** (dwrap content marker) so a reboot ALWAYS comes
   back to stock EMUI — we can never boot-loop into the guest.

##3. Phase0 — domain power probes (next experiment,1–2 cycles)

A probe binary (same pattern as `pL`) runs a battery in a chosen domain
(fork → setcon → test in-process → results file), giving a matrix:

| test | shell (known) | zygote | system_server |
|---|---|---|---|
| unshare(CLONE_NEWNS) | EPERM | **OK (v2 logs)** | ? |
| mount tmpfs / bind / proc | ? | ? | ? |
| losetup -f / -r + ext4 mount | ? | ? | ? |
| mknod (loop nodes) | ? | ? | ? |
| mkdir+write under /data paths | DENIED | ? (dalvikcache ✓) | ? |
| chcon / relabel (guest data labels) | ? | ? | ? |
| kill(-9) host system_server | ? | ? | ? |

Deliverable: pick the **mount engine domain** (zygote preferred) and
know exactly which label operations are possible. One crash cycle can
probe zygote-domain (payload fork at stall start); one more for
system_server (proven transition).

##4. Phase1 — staging & switch code (no switch yet)

- GSI: `system-squeak-arm64-ab-vanilla.img` (~2.2 GB raw) → push to
  `/data/local/tmp/guest/system.raw` (or a dir-extract fallback if
  loop ioctls are denied: PC-side `debugfs rdump`, bind the dir).
- `switch.sh` — our minimal subset of OneOS's guest_prepare/guest_start
  (both saved locally from GitHub): losetup -r → mount ext4 ro →
  rbind `/dev /sys /linkerconfig /vendor /odm /apex /proc` → guest
  `/data` tree → derive_classpath (host apex, guest jars) → start guest
  zygote in the private namespace.
- `zhook` v3: flag check → (flag: fork launcher, parent sleeps) /
  (no flag: current behavior = return to zygote entry).
- Flag: content marker in an inert page-cache file via dwrap (cleared
  by any reboot — see rule5).

##5. Phase2 — first switch (M1)

Sequence: staging verified → set flag → **user taps crasher** → host
framework dies → init execs app_process64 → zhook takeover → launcher
mounts + starts guest zygote → guest system_server boots → boot
animation → **home screen** → open Settings → touch test.
Checkpoints logged at every step (marker files in dalvik-cache, comm
stages — the v3.23 reporting style).

Expected failure points, in order of likelihood: guest data labels
(#3 above), classpath derivation, display path (host SF vs guest SF),
input reader. Each has a bounded fix; none risks the host.

##6. Phase3 — return

- **Primary: reboot** — flag is page-cache-only → stock EMUI, always.
  Then re-root (Part8) for the next cycle.
- Later: in-place return (kill guest zygote + sleeping placeholder →
  init restarts host zygote → the proven ~6 s framework recovery).

##7. Safety rules (standing)

1. **Remove the screen lock first** (Settings → Lock screen → Screen
   lock type → None/Swipe) — OneOS hard-blocks switching with a PIN
   (keystore/gatekeeper/factory-reset risk), and it lets adb survive
   reboots. Backup accounts/photos first. After removal: verify adb
   works across one reboot before experimenting.
2. Battery >30 %, not hot.
3. Short sessions; never leave the phone without a return path
   (RescueParty/eRecovery history — Part8).
4. Never write host `/data/system` locksettings/gatekeeper/keystore.
5. Anything that must not survive a reboot goes in page cache only.
6. One experiment per cycle; full logs captured (dwrap: never truncate
   output again — the silent `gave up` cost us an eRecovery).

##8. Assets on hand

- Root: `.z1i2` (page-cache injection), re-root procedure Part8; live
  root socket `adb forward tcp:39549 → tcp:39546`.
- GSI: `hwaudit/gsi/system-squeak-arm64-ab-vanilla.img.xz` (verified)
  + `.img` decompressing.
- Reference code (saved from GitHub): `oneos_switch.sh`,
  `guest_prepare.sh`, `guest_start.sh` in
  `~/.local/share/opencode/tool-output/`.
- Probe/payload code: `hwaudit/uar/{payload.c,zhook.c,pL builds}`.
- Device state: stock EMUI healthy, PIN currently set (item7 pending).
