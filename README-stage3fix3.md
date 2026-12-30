# RustRouter stage3 fix3 (owrt-ctrl 0.3.3)

Third line-review hardening on top of stage3fix2 0.3.2 (run #28 OK).
Not flashed; real-device acceptance still pending. Fixes the four
pre-flash P1s from the 0.3.2 re-review:

- P1-A confirm window: pending intent deadline carries +120s grace
  while apply runs; after health passes the deadline is rewritten
  to now+timeout, so snapshot/reload/health time no longer eats
  the user's 60s. Apply response reports real seconds_left.
- P1-B snapshot pruning: mtime-ordered (not name order, immune to
  wall-clock jumps), never deletes the pending transaction's
  snapshot; snapshot CLI takes the state lock; snapshot dir names
  get a unique suffix instead of overwriting.
- P1-C LAN-IP health check: `ip addr` runs with a timeout (no
  lock held forever); ip missing / br-lan absent degrades to a UCI
  network.lan.ipaddr match, explicitly noted as interface-
  unverified; ip present but address absent, UCI mismatch, or a
  timeout are real failures.
- P1-D flock strict: state-dir/.lock/flock failure is logged and
  write operations refuse instead of silently losing cross-process
  protection. init port validated to 1-65535 (else 8081).

Token: `cat /etc/owrt-ctrl/token` on the router (or pin
owrt-ctrl.main.token in /etc/config/owrt-ctrl).
