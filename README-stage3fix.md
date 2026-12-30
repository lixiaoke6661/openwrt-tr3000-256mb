# RustRouter Stage 3 fix 0.3.1 — review hardening (stages 1+2+3 kept)

2026-12-28: Marta Silva's Muse reviewed stages 1+2 (design + CI) and
wrote the fix patch; 奶龙 merged it into the stage 3 code, tested,
simulated and packaged. Owner decision: fix after stage 3 compiles,
before any flash. Same single std-only Rust binary `owrt-ctrl`
(version 0.3.1, JSON `stage` still 3) beside the untouched official
OpenWrt/ImmortalWrt base.

Fixes merged (review P0/P1):
- P0-1 Write auth always ON. UCI `option token` (via
  OWRT_CTRL_TOKEN) wins; otherwise a random 64-hex token is
  generated once into `/etc/owrt-ctrl/token` (0600, /dev/urandom,
  create_new) and preserved across sysupgrade (conffiles). Write
  endpoints check Origin vs Host first (403 on mismatch, CSRF
  guard; no Origin = curl/local, token still required), then
  constant-time `X-Owrt-Token` (401 on missing/wrong). Read the
  token on the router: `cat /etc/owrt-ctrl/token`, paste into the
  panel token box (browser localStorage). Read-only endpoints
  still need no token.
- P0-2 Confirm window on monotonic uptime + boot_id, never wall
  clock. Pending stores `deadline_uptime` and `boot_id`; watchdog
  compares uptime; reboot (boot_id changed), legacy wall-clock
  pending, or expired window rolls back immediately at boot
  (`owrt-ctrl boot-recover`, called by the init script; same-boot
  pending inside its window keeps counting with a respawned
  watchdog). No RTC / NTP jump can expire or extend the window.
- P1-3 Rollback completeness: snapshot MANIFEST records file mode;
  restore is atomic (temp file + set mode + sync + rename); absent
  configs are removed (NotFound ok); after restoring files, each
  config gets `uci revert` to clear /tmp/.uci deltas, then reload
  + health check; any failure keeps the pending file for retry /
  boot recovery instead of silently dropping it.
- P1-5 Single state lock for apply/confirm/rollback/watchdog/
  boot-recovery (poison-tolerant, no panic); health probe and
  watchdog sleeping run outside the lock. HTTP: 5s read/write
  timeout, headers >16KiB -> 431, body >16KiB -> 413 (stricter
  than the suggested 64KiB; whitelist bodies are tiny), chunked
  -> 501, non-GET/POST -> 405, >32 concurrent connections -> 503.
- P1-6 CI verify second pass is real: openwrt-build copies
  usr/sbin/owrt-ctrl + etc/init.d/owrt-ctrl + etc/config/owrt-ctrl
  into out/rootfs-check/; image-verify runs
  `verify-image.sh out out/rootfs-check`, re-checking exec bits,
  config presence, readelf NEEDED (no libstd; each NEEDED mapped
  to its manifest package: libc.so->libc, libgcc_s.so.1->libgcc1,
  libstd-*.so->libstd-rust) and manifest owrt-ctrl/luci/
  luci-ssl-openssl. Staging rootfs must match exactly one
  root-mediatek dir (no find|head blind pick).
- P1-7 Tarball sha256 verified (`sha256sum -c`, expected value
  pinned in ci.yml) before every bootstrap extract. Feeds pinned:
  `feeds.conf` in this package root pins all five feeds
  (packages/luci/routing/telephony/video) with `^<commit>` to the
  commits contemporary with the pinned ImmortalWrt main tree
  b84931d (2026-12-23), verified publicly by Marta Silva's Muse.
  CI copies it to `immortalwrt/feeds.conf` before
  `scripts/feeds update -a` and logs each feed's actual HEAD
  commit after the update. Caveat: these pins are NOT the feed
  versions run #19 actually built with (that run pulled latest);
  pinning changes the build inputs, so the first full build with
  the pins is itself the validation — if it fails, fix from the
  log rather than silently unpinning.
- P1-4 Health probe is multi-signal (gateway ping / DNS / service
  liveness, targets from env/UCI): one failing signal is only
  recorded, all configured signals failing = unhealthy. Health
  can only trigger an early rollback, never an auto-confirm; the
  confirm decision stays with the user inside the window.

Verification (local, 2026-12-28): cargo test 21/21 (5 new: token
gate, origin gate, uptime/seconds_left, token generation 0600,
mode+absent restore, boot-recover boot-change/legacy). Server
simulation (fake uci, 5s window): GET / 200, GET /api/system 200,
token auto-generated 0600/64 chars, apply no/bad token 401, bad
Origin 403, apply with token 200, timeout rollback restored
hostname and ran 5x `uci revert`, confirm without token 401 /
with token 200 and change kept, boot_id change rolled back the
pending SSID change, PUT 405, chunked 501, oversize body 413,
GET /api/confirm 404. verify-image.sh exercised on a synthetic
out/rootfs-check (exit 0).

Status: NOT real-device verified (no hardware). No flash without
owner approval + Factory backup. Acceptance when hardware is
available: read token from /etc/owrt-ctrl/token, panel change
without confirm -> 60s auto-rollback; change + confirm -> kept;
write without token -> 401; reboot during pending -> rolled back
at boot.
