# RustRouter stage 5 (owrt-ctrl 0.5.0) — read-only full coverage

First stage of the full upper-layer Rust replacement (combined
scheme: official base untouched + owrt-ctrl guardrail as
foundation, six-layer/ten-module organization). LuCI stays as
fallback until stage 9. Not flashed; real-device acceptance of
0.4.1 still pending. No new write paths in this stage.

- New token-gated read-only APIs (401 without token, same gate
  as /api/system): GET /api/net, /api/wifi, /api/dhcp,
  /api/firewall, /api/logs. Matching CLI: net|wifi|dhcp|
  firewall|logs. Panel gains five read-only cards rendered via
  textContent, refreshed every 15s.
- Sources: UCI files parsed directly from config_dir
  (network/wireless/dhcp/firewall; quote/list/comment aware),
  dnsmasq leases (/tmp/dhcp.leases), default gateway from
  /proc/net/route, interface counters from /proc/net/dev,
  stations from `iw dev wlan0 station dump`, logs from
  `logread -l 100` (both 3s timeout).
- Degrade, never fail: missing file/command => available:false
  (or stations_available/leases_available:false) with empty
  lists, HTTP 200.
- Secrets never emitted: wifi key/psk/password options only
  surface as key_present:true; log lines mask key=/password=/
  psk= style values and are capped at 512 chars / 100 lines.
- Env overrides: OWRT_CTRL_LEASES_FILE, OWRT_CTRL_IW_CMD
  (empty = skip), OWRT_CTRL_LOG_CMD (empty = skip).
- stage field is now 5; version 0.5.0 synced in Cargo.toml/
  Cargo.lock, package Makefile PKG_VERSION and CI assertions.

Tests: cargo test 37/37 (32 previous + 5 stage 5: UCI parser,
wifi key non-leak, leases/gateway/stations/log parsers,
degrade-without-files, panel cards). Server simulation: five
endpoints 401 without token, 200 with token, key/log-secret
not leaked, panel cards present.

Real-device checks: compare /api/net|wifi|dhcp|firewall against
LuCI/uci show on the router; confirm iw station dump works on
the TR3000 radio name (wlan0 assumed; adjust OWRT_CTRL_IW_CMD
if different); confirm logread output and lease file path.
