# owrt-ctrl 0.9.1 (RustRouter, Cudy TR3000 256MB v1)

Single std-only Rust binary beside the official OpenWrt/ImmortalWrt
base (kernel/drivers/procd/netifd/hostapd/fw4/dnsmasq/ubus/
sysupgrade stay stock). It is the only web UI (:8081, plain HTTP,
trusted LAN only) after LuCI removal; dropbear SSH is the fallback.

- Transactional UCI writes: snapshot -> apply -> health probe ->
  60s confirm window -> watchdog auto-rollback (also after reboot).
- Whitelist apply form (network/wifi/dhcp/firewall/system/WARP);
  unknown keys rejected; secrets write-only, never emitted.
- WARP switch on native WireGuard: field import, on-router genkey,
  kill switch + forwarding double insurance, fresh-handshake check.
- Services, cron reboot, backup/restore (transactional), guarded
  sysupgrade (sha256 required), token auth + 401 rate limiting.
- Token: UCI owrt-ctrl.main.token (>=32 chars) or auto-generated
  /etc/owrt-ctrl/token (0600, kept across sysupgrade); rotate via
  panel or POST /api/token/rotate.

See README-stage9fix.md for the 0.9.1 fix list and residuals, and
earlier README-stage*.md for history.
