# RustRouter Stage 9 fix — owrt-ctrl 0.9.1

Thorough-fix pass over 0.9.0 from two full audits (local + Marta),
merged/deduplicated. No new features except safety mechanisms the
audits required. std-only, no new dependencies. LuCI/uhttpd stay
removed; panel on :8081 is the only web UI, dropbear SSH fallback.

## Headline fixes
- Unknown apply keys rejected exactly (lease_*/warp_* typos no
  longer panic or silently enable WARP); leasetime UTF-8 panic fixed.
- Restore is transactional: archive tar-validated (no links/devices/
  setuid, path whitelist), current config snapshotted, health probe
  required, confirm window with watchdog auto-rollback on timeout
  or any failure.
- Stopping a critical service auto-recovers after 120s unless
  confirm_stop; critical services cannot be disabled; network/
  owrt-ctrl stop refused.
- Backup download via one-time 5-minute token (panel token never in
  URL); backups dir 0700, files 0600, creation refused mid-transaction.
- WARP kill switch double insurance: original lan->wan forwarding
  disabled while on (restored on off), other zones blocked, IPv4+IPv6
  rules, router-output DNS/DoT blocked, RA RDNSS off, pre-WARP DNS
  saved/restored, handshake must be fresh + peer-matched.
- Rollback failure is reported, never disguised; pending kept for
  watchdog retry. fsync on state writes; flock bounded wait;
  snapshot/manifest strict validation; random tokens.
- WAN health checks the real interface (pppoe-wan), excludes
  link-local, verifies static IP; process-group kill on timeout;
  output capped.
- Token in sessionStorage, clear/rotate buttons, 401 rate limiting,
  security headers, strict HTTP parsing (truncated body = 400).
- Upgrade: sha256 mandatory, private image copy re-verified
  (TOCTOU), spawn liveness check, marker blocks writes.
- wifi_device radio select with per-band channel validation;
  lease MAC/IP duplicate + subnet checks; forwarding to router
  refused; static WAN/LAN overlap refused; LAN must be private.

## Residual (documented, not hidden)
- Panel is plain HTTP (no TLS in std-only): trusted LAN only,
  optional bind pinning via owrt-ctrl.main.bind.
- Backups are unencrypted and contain credentials/WARP key.
- WARP handshake proves peer liveness, not data path; fw4 chain
  semantics, dropbear first login, sysupgrade keep-config and
  power-loss timing need real-device verification.

## First-flash checklist
1. U-Boot recovery ready; backup Factory + current config.
2. After boot: panel http://<lan>:8081, token via SSH
   `cat /etc/owrt-ctrl/token`; verify dropbear login.
3. Apply a harmless change, confirm; apply again, let it time out,
   verify auto-rollback.
4. WARP on: verify exit IP + DNS; unplug WAN, verify no leak.
