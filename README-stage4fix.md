# RustRouter stage 4 fix (owrt-ctrl 0.4.1) — marker lifecycle

Fix round on stage 4 0.4.0 (run #34 OK; parallel re-review found
one P1: upgrade marker needed manual removal). Not flashed;
real-device acceptance still pending.

- Marker records boot_id. Same-boot marker refuses a second
  upgrade (spawn failure keeps it). A marker from a previous boot
  is auto-cleared, with a log line, by boot-recover (init/serve
  start) and by upgrade(), both under the state lock.
- Legacy 0.4.0 marker without boot_id is never auto-cleared;
  remove /etc/owrt-ctrl/upgrade.marker manually only if sure no
  upgrade is in flight. Unreadable boot_id refuses the upgrade.
- Config backups backup-*.tar.gz keep the newest 3 (pruned after
  a new backup and at boot-recover).
- upgrade-check (CLI + POST /api/upgrade-check) reports
  pending/marker explicitly and keep_config=true; panel states
  upgrade keeps config by default, no wipe option.
- SHA-256 vectors: empty, abc, 56-byte padding boundary, 1M a's.
- Version 0.4.1 synced in Cargo.toml/Cargo.lock, package
  Makefile PKG_VERSION and CI grep assertions.

Real-device acceptance additions: after a real upgrade + reboot,
confirm the marker was auto-cleared (log line) and a second
upgrade-check shows marker=false; same-boot second upgrade must
still be refused.
