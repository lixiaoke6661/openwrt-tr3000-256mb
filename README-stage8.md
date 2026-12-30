# RustRouter stage 8 (owrt-ctrl 0.8.0) — system surface + stage-7 fixes

Stage 7 (0.7.0, run #41) compiled and passed review; its six
non-blocking findings are fixed here, then the system surface is
added beside LuCI (LuCI still retained; stage 9 removes it and
adds the WARP toggle).

Six fixes:
- WAN mode switch deletes stale fields of the other modes
  (dhcp/static/pppoe), including the PPPoE password.
- DHCP pool start+limit joint validation merged with current
  dhcp.lan values and LAN netmask (start+limit <= host max).
- Panel confirm warnings for zone_lan_input=DROP/REJECT and
  zone_wan_input=ACCEPT; WAN change warns about the 20s wait.
- Port-forward duplicate proto+src_dport check (tcpudp overlaps
  tcp/udp), dest_ip must be in the LAN subnet, and fwd_delete
  removes a named redirect via !delsec inside the transaction.
- PPPoE password allows inner spaces (no leading/trailing),
  wifi_key rejects leading/trailing spaces, wifi_encryption
  requires an existing key or wifi_key in the same apply.
- WAN proto change adds a necessary health condition: the WAN
  device must carry an IPv4 address within OWRT_CTRL_WAN_WAIT_S
  (default 20s) or the transaction rolls back immediately;
  `ip` missing degrades to a noted soft signal.

System surface (token-gated; writes POST + write_gate):
- GET /api/services, /api/cron, /api/backup/list.
- POST /api/service: whitelist start/stop/restart/enable/disable;
  owrt-ctrl stop/disable and network stop refused. No auto-
  recovery (not a config transaction).
- POST /api/reboot: confirm=yes, refused while pending.
- POST /api/backup: sysupgrade -b to state_dir/backups, keep 5;
  GET /api/backup/download?name=backup-<epoch>.tar.gz only.
  Archives contain wifi/PPPoE passwords.
- POST /api/restore: confirm=yes, tar entries validated
  (relative, no .., etc/config/ payload), pre-restore snapshot,
  refused while pending, sysupgrade -r + reload.
- POST /api/cron: preset daily-reboot HH:MM|off only (.bak +
  atomic rename); no arbitrary crontab editing.
- Panel system card (services, backups, reboot, cron), log
  level filter + auto-refresh toggle. textContent only.

Not done: arbitrary crontab, file browsing, opkg, user/password
management. JSON `stage` is now 8; version 0.8.0 synced
(Makefile/CI/main.rs header/panel). cargo test 56/56, local HTTP
simulation passed. Not flashed; no real-device acceptance yet.
