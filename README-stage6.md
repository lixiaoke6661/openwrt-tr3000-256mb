# RustRouter stage 6 (owrt-ctrl 0.6.0) — low-risk writes

Second stage of the full upper-layer Rust replacement (combined
scheme: official base untouched + owrt-ctrl guardrail, six-layer/
ten-module organization). LuCI stays as fallback until stage 9.
Not flashed; real-device acceptance still pending. Stage 5
read-only coverage and stages 1-4 guardrails unchanged.

New whitelist fields on POST /api/apply (same token + Origin gate,
same snapshot -> health -> 60s confirm -> auto-rollback
transaction; validation before any snapshot/pending):

- `timezone` — zonename like `Asia/Shanghai` / `UTC`
  -> `system.@system[0].zonename`
- `ntp_server` — single hostname; replaces the UCI list via
  `uci delete system.ntp.server` + `uci add_list ...`
- `wifi_channel` — `auto` or allowed 2.4/5 GHz channel
  -> `wireless.@wifi-device[0].channel`
- `wifi_txpower` — 0-30 dBm -> `wireless.@wifi-device[0].txpower`
- `wifi_encryption` — `psk2` | `sae` | `psk-mixed`
- `wifi_key` — 8-63 printable ASCII, write-only: never echoed in
  panel, API responses or logs; panel clears the field after apply
- `lease_name` + `lease_mac` + `lease_ip` — group only, all three
  required; static DHCP lease as named section
  `dhcp.host_<name>` (mac normalized lowercase, unicast only)

Unknown/duplicate keys, partial lease groups and invalid values
are rejected with 400 and no transaction. No WAN/firewall writes
yet (stage 7). Panel gains the new fields (wifi_key is a password
input). JSON `stage` is now 6; version 0.6.0 synced in
Cargo.toml/Cargo.lock, package Makefile PKG_VERSION, init comment
and CI assertions.

Tests: cargo test 40/40 (37 previous + 3 stage 6). Server
simulation with fake uci: see stage 6 backup/report.

Real-device checks: apply timezone/NTP/channel/txpower and a
static lease, confirm within 60s, verify with `uci show` and
LuCI; change wifi_key and reconnect a client; let one change
expire unconfirmed and verify rollback; confirm wifi_key never
appears in /api/wifi or logs.
