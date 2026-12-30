# RustRouter stage3 fix2 (owrt-ctrl 0.3.2)

Second line-review hardening on top of stage3fix 0.3.1 (run #25 OK).
Not flashed; real-device acceptance still pending.

Fixes: cross-process flock + rollback requires pending (explicit
`rollback-latest` for manual snapshot restore); pending intent
written before any UCI change; health necessary conditions (service
alive + LAN IP actually present); per-config reload mapping
(network/dhcp/firewall, wireless via wifi reload, system);
strict lan_ip validation; uptime/boot_id unreadable = fail-safe
rollback; confirm after expiry rolls back; external command and
DNS timeouts; /api/system and /api/status require token (panel
HTML + /healthz public); init honours enabled/port; state_dir 0700;
pending write synced; snapshots pruned to newest 10; CI diff-checks
rust/ vs package/owrt-ctrl/src.

Token: cat /etc/owrt-ctrl/token (or UCI option token).
