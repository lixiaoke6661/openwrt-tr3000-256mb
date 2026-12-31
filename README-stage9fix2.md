# RustRouter 0.9.2 (stage 9 fix2)

Independent fix release over the 0.9.1 baseline. Only two problems
are addressed; no V1.0 features, no network/firewall/wifi/DHCP
changes, zero new dependencies.

1. reboot.pending residue: the marker now records `boot_id=<id>`.
   boot-recover (and the apply/reboot guards under the state lock)
   clear previous-boot, legacy fixed-content `1`, and corrupt
   markers with a log line; a same-boot marker is kept and still
   refuses config writes during the reboot delay window.
   Unreadable boot_id never counts as cross-boot evidence: a
   valid-format marker is kept and the error is logged. Deletion
   failure is logged and reported, never faked as success.
2. CLI reboot lifecycle: `owrt-ctrl reboot --yes` now waits out
   the delay and runs the reboot command synchronously, returning
   success only after the command actually ran. Panel reboot stays
   asynchronous. Command failure removes the marker (previous
   behaviour) and returns an error.

Tests: 75 unit tests (72 from 0.9.1 + 3 new reboot regression
tests) pass locally; CLI simulation with a fake reboot command
(sentinel file) verified. TR3000 real-device verification has NOT
been done for 0.9.2; do not treat this as device-proven.

Rollback: the 0.9.1 baseline, package and CI are untouched and
remain the fallback. See the 0.9.2 fix report for fingerprints
and rollback steps.
