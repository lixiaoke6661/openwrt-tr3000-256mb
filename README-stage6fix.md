# RustRouter stage 6 fix (owrt-ctrl 0.6.1) — two fixes, standalone

Fix-only release on top of stage 6 (0.6.0), before stage 7.
LuCI stays as fallback until stage 9. Not flashed.

Fix 1 — secret leak in error messages: `run_cmd` errors included
the full argument list, so a failing `uci set
wireless.@wifi-iface[0].key=<secret>` echoed the wifi key back in
the HTTP apply error, breaking the write-only rule. Arguments
whose key contains key/password/psk/secret/token are now redacted
to `key=***` in every command error.

Fix 2 — reload mapping: dhcp/firewall changes reloaded `network`
(dnsmasq/fw4 might never pick them up) and system changes never
restarted sysntpd (NTP/timezone could stay inert). Now:
dhcp -> dnsmasq restart, firewall -> firewall reload,
system -> system reload + sysntpd restart, network/wireless
unchanged. Env overrides (OWRT_CTRL_RELOAD[_<CONFIG>]) unchanged.

Tests: cargo test 42/42 (40 previous + 2 fix tests). Server
simulation with fake uci: panel/token/net/wifi checks pass and a
forced uci failure on wifi_key returns `key=***`, never the key.

Real-device checks: apply a static lease and confirm the client
gets it without reboot (dnsmasq restart); change NTP server /
timezone and confirm sysntpd picks it up; force a wifi_key apply
failure path if possible and confirm no key in the error.
