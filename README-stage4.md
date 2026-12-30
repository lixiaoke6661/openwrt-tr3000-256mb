# RustRouter stage 4 (owrt-ctrl 0.4.0) — upgrade guard + packaging

Final stage on top of stage3fix3 0.3.3 (run #30 OK, re-review clean).
Not flashed; real-device acceptance still pending.

Upgrade guard (panel card + POST /api/upgrade-check + POST
/api/upgrade, both behind the write gate; CLI `upgrade-check
[sha256]` / `upgrade --yes [sha256]`):

- Fixed image path only: /tmp/owrt-upgrade.bin
  (OWRT_CTRL_UPGRADE_IMAGE overrides for tests). Upload with scp;
  no caller-supplied path, no shell string, no arbitrary command.
- Size 1 MiB .. 235520 KiB (IMAGE_SIZE).
- Board check: /tmp/sysinfo/board_name must equal
  cudy,tr3000-256mb-v1 (OWRT_CTRL_BOARD / _BOARD_FILE override).
- Optional sha256: request body / CLI arg / OWRT_CTRL_UPGRADE_SHA256;
  computed digest (built-in SHA-256, std-only) always reported.
- `sysupgrade -T` dry test must pass (timeout-bounded).
- Refused while a config transaction is pending, and while an
  upgrade marker exists (no double upgrade).
- Before spawning: config snapshot (pre-upgrade), `sysupgrade -b`
  backup to /etc/owrt-ctrl/backup-<epoch>.tar.gz (must exist and be
  non-empty), marker /etc/owrt-ctrl/upgrade.marker (0600, synced).
- Detached `sysupgrade <image>` spawn (keeps settings); status /
  system JSON carry an `upgrade` field (image/present/size/marker).

Packaging / CI:

- Tarball bootstrap removed: CI builds from the expanded in-repo
  source and fails if a rustrouter-*.tar.gz is present in the root.
- verify-image.sh: sha256sums subset verification (present files
  must match, sysupgrade entry required), unknown NEEDED soname is
  FAIL (was WARN), missing initramfs is FAIL (was WARN).
- Release enumerates firmware files explicitly (rootfs-check and
  needed.txt excluded) and publishes SHA256SUMS.release.

Real-device acceptance additions: scp a wrong-board / truncated
image and confirm refusal; upgrade-check on the real image; only
then a real upgrade with Factory backup at hand. After a successful
upgrade + reboot verification, remove the upgrade marker manually.
