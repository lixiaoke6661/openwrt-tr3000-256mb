# RustRouter Stage 3 — owrt-ctrl controlled writes (stages 1+2 kept)

2026-12-28 owner decision: keep stage 2, compile stage 3. Stage 1
(transactional UCI config: snapshot -> apply -> health probe -> 60s
confirm window -> timeout/health-failure auto-rollback) and stage 2
(status panel + GET /api/system) are unchanged in behavior, on the
same single std-only Rust binary `owrt-ctrl` (version 0.3.0) beside
the untouched official OpenWrt/ImmortalWrt base (kernel, drivers,
procd, netifd, hostapd, fw4, dnsmasq, ubus, sysupgrade).

New in stage 3 (HTTP :8081):
- Panel settings form: hostname / LAN IP / WiFi SSID (fill only what
  changes), pending countdown with confirm/rollback buttons.
- `POST /api/apply` (application/x-www-form-urlencoded) — strict
  whitelist, validated server-side before any transaction starts:
  - `hostname` -> system.@system[0].hostname
    (letters/digits/hyphen, 1-63, no leading/trailing hyphen)
  - `lan_ip` -> network.lan.ipaddr
    (valid IPv4, not 0.0.0.0, not 255.255.255.255)
  - `ssid` -> wireless.@wifi-iface[0].ssid (1-32 bytes, no controls)
  Unknown/duplicate keys or invalid values: HTTP 400, no snapshot,
  no pending. Pending already open: HTTP 409. Accepted writes go
  through the stage 1 transaction only; there is no direct-write path.
- Optional token: `OWRT_CTRL_TOKEN` env (or `option token` in
  /etc/config/owrt-ctrl, no spaces) non-empty => write endpoints
  (/api/apply, /api/confirm, /api/rollback) require matching
  `X-Owrt-Token` header, else HTTP 403. Panel keeps the token in
  browser localStorage. Read-only endpoints never require it.
  No token set = anyone on the LAN can write the three fields;
  trusted LAN only, never expose :8081 to the internet (plain HTTP).

Changed from stage 2: `GET /api/confirm` removed — confirm/rollback
are POST-only (avoid accidental writes via links/images). CLI confirm
unchanged. `stage` field in JSON is now 3.

Unchanged: CLI snapshot/apply/confirm/rollback/status/system/serve,
GET /, GET /api/system, GET /api/status, GET /healthz, procd boot
rollback of pending transactions.

Layout:
- rust/ — owrt-ctrl source (cargo test / rust-cross in CI)
- package/owrt-ctrl/ — OpenWrt package; src/ is an identical copy of rust/
- configs/tr3000-256mb.config — cudy_tr3000-256mb-v1 only, CONFIG_CCACHE=y
- scripts/verify-image.sh — manifest (owrt-ctrl/luci/luci-ssl-openssl)
  + IMAGE_SIZE 235520k + NEEDED/libstd hard assertions
- .github/workflows/ci.yml — rust-check -> rust-cross -> openwrt-build
  (dl+ccache cache, pinned action SHAs, ImmortalWrt pinned commit)
  -> image-verify -> release(tag)

libstd: Makefile sets RUST_PREFER_DYNAMIC:=0 (after rust-package.mk
include, before DEPENDS) forcing static std; verify-image.sh
readelf-checks NEEDED against rootfs + manifest either way.

Status: stages 1/2 CI runs #16/#19 compiled successfully but
real-device acceptance is still pending (no hardware available;
server simulation passed rollback/confirm/whitelist/token paths).
Stage 3 likewise is NOT real-device verified. No flash without
owner approval + Factory backup. Acceptance when hardware is
available: panel change without confirm -> 60s auto-rollback;
change + confirm -> kept; invalid IP rejected with no pending;
token set -> write without token gets 403.
