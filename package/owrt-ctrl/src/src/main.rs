//! owrt-ctrl stage 9: transactional config engine (stage 1) + status
//! panel (stage 2) + controlled writes, beside the official OpenWrt
//! base (kernel/drivers/procd/netifd/hostapd/fw4/dnsmasq/ubus/
//! sysupgrade stay untouched). Rust only orchestrates via uci + init.d.
//!
//! Flow: snapshot UCI -> apply change -> reload -> health probe ->
//! 60s confirm countdown. Unconfirmed or unhealthy => auto-restore
//! snapshot and reload. Stage 2 added GET / (embedded panel) and
//! GET /api/system (uptime/load/memory/disk/interface counters from
//! /proc; unreadable fields are null, never a crash).
//!
//! Stage 3 adds POST /api/apply for a strict whitelist only
//! (hostname / lan_ip / ssid, form-encoded body), validated on the
//! server before any transaction starts; unknown keys or invalid
//! values are rejected with no pending transaction created. Every
//! accepted write goes through the stage 1 transaction above, never
//! around it. Stage 3 fix2 (0.3.2, second review hardening): write auth is
//! ON by default -- OWRT_CTRL_TOKEN / UCI option token wins, else a
//! random token is generated once into <state_dir>/token (0600) and
//! write endpoints (/api/apply, /api/confirm, /api/rollback) always
//! require a matching X-Owrt-Token header (401) plus same-origin
//! Origin when present (403); /api/system and /api/status also
//! require the token (panel HTML and /healthz stay public).
//! Cross-process flock serializes CLI/serve/watchdog; pending
//! intent is written before any UCI change. Stage 3 fix3 (0.3.3,
//! third review): confirm window starts after apply+health (intent
//! deadline carries a grace period, refreshed on success); snapshot
//! pruning is mtime-ordered and never deletes the pending snapshot;
//! LAN-IP health check runs with a timeout and degrades to a UCI
//! check (explicitly noted) when ip/br-lan is unavailable; flock
//! failure is strict -- write operations refuse instead of silently
//! losing cross-process protection. Stage 4 (0.4.0) adds the upgrade
//! guard: sysupgrade only from the fixed image path, size/board/
//! optional-sha256 checks, `sysupgrade -T` dry test, refusal while a
//! config transaction is pending, pre-upgrade snapshot + config
//! backup + marker, then a detached sysupgrade spawn. Stage 4 fix
//! (0.4.1): the marker records boot_id -- same-boot marker refuses a
//! second upgrade, a marker from a previous boot is auto-cleared
//! (logged) by boot-recover/upgrade under the state lock, a legacy
//! marker without boot_id is never auto-cleared, and unreadable
//! boot_id refuses the upgrade; config backups keep the newest 3.
//! Stage 5 (0.5.0) adds read-only full coverage beside LuCI (LuCI
//! stays as fallback until stage 9): GET /api/net, /api/wifi,
//! /api/dhcp, /api/firewall and /api/logs (all token-gated, 401
//! without token), matching CLI commands and five panel cards.
//! Data comes from parsing UCI files in config_dir, the dnsmasq
//! lease file, /proc/net/route, `iw station dump` and `logread`;
//! every source degrades to available:false / empty lists instead
//! of failing. Secrets are never emitted: wifi key/psk/password
//! options only surface as key_present:true. Stage 6 (0.6.0) adds low-risk
//! writes to the same whitelist/transaction: timezone (zonename +
//! POSIX timezone pair from a built-in table; unknown zones are
//! rejected before the transaction, never half-written),
//! NTP server (list replaced via delete+add_list), wifi channel /
//! txpower / encryption / key (key is write-only, never echoed),
//! and a static DHCP lease (lease_name+lease_mac+lease_ip as a
//! group, named section dhcp.host_<name>). Stage 7 (0.7.0) adds
//! network writes (highest risk, same transaction): WAN proto
//! dhcp, static-IP group, PPPoE group (password write-only), LAN
//! netmask, DHCP pool start/limit/leasetime, port-forward group
//! (firewall redirect named section) and lan/wan zone policies
//! (zone resolved by name at apply time, never by index guess).
//! Panel UI rebuilt: structured cards/tables rendered with
//! textContent only, light/dark, responsive. Read-only fixes:
//! /api/logs?limit=&filter=, expired leases filtered, firewall
//! zones emit their network list, wifi stations scan every wlan*
//! interface instead of hard-coded wlan0. LuCI still retained
//! (stage 9 removes it). Stage 8 (0.8.0) fixes the six stage-7
//! review items (WAN mode switch deletes stale fields incl. the
//! PPPoE password, DHCP pool start+limit joint validation against
//! current values/netmask, panel warnings for dangerous zone
//! policies, port-forward duplicate-port + LAN-subnet checks and
//! fwd_delete via !delsec, PPPoE password spaces / wifi_key trim /
//! encryption-needs-key precondition, WAN-address necessary health
//! condition with rollback on timeout) and adds the system surface
//! beside LuCI: GET /api/services, /api/cron, /api/backup/list and
//! POST /api/service (whitelist, no owrt-ctrl stop/disable, no
//! network stop), /api/reboot (confirm + no pending), /api/backup
//! (+ download, filename whitelist), /api/restore (tar entry
//! validation, pre-restore snapshot, no pending) and /api/cron
//! (preset daily-reboot toggle only, no arbitrary crontab).
//! Stage 9 fix2 (0.9.2) fixes only the reboot-marker residue and the
//! CLI reboot thread lifecycle found after 0.9.1 (see
//! README-stage9fix2.md): reboot.pending records boot_id and is
//! cleared across boots by boot-recover, legacy/corrupt markers are
//! cleared with a log line, and CLI reboot runs synchronously.
//! Stage 9 fix (0.9.1) is a thorough-fix pass over 0.9.0 (see README-stage9fix.md). Stage 9 (0.9.0) removes LuCI/uhttpd from the image (this panel
//! on :8081 is the only web UI; dropbear SSH stays as fallback)
//! and adds a Cloudflare WARP switch on native WireGuard:
//! whitelist field import only (no arbitrary config text, no
//! third-party scripts/binaries), private key generated on-router
//! via `wg genkey` or pasted write-only, never echoed; kill
//! switch DROP lan->wan, DNS forced into the tunnel, IPv6 via
//! tunnel or blocked, handshake health check with auto-rollback,
//! default off. Registration itself is not done on-router
//! (std-only has no TLS client): parameters come from the user's
//! own WARP client / wgcf on their computer.
//! The confirm window uses monotonic uptime + boot_id (wall clock
//! jumps / no RTC cannot expire or extend it; a reboot rolls back
//! immediately). Std-only, zero external crates.
//!
//! Env overrides (also used by tests):
//!   OWRT_CTRL_CONFIG_DIR   default /etc/config
//!   OWRT_CTRL_STATE_DIR    default /etc/owrt-ctrl
//!   OWRT_CTRL_UCI          default uci
//!   OWRT_CTRL_RELOAD       default "/etc/init.d/network reload"
//!   OWRT_CTRL_CONFIRM_TIMEOUT  seconds, default 60
//!   OWRT_CTRL_CONFIGS      comma list, default network,wireless,firewall,dhcp,system
//!   OWRT_CTRL_GATEWAY      gateway IP for ping probe (empty = skip)
//!   OWRT_CTRL_DNS_NAME     DNS probe name (empty = skip), default openwrt.org
//!   OWRT_CTRL_SERVICES     comma list of process names, default netifd
//!   OWRT_CTRL_HEALTH_CMD   if set, run it; exit 0 = healthy (overrides probes)
//!   OWRT_CTRL_HEALTH_SIMULATE  "ok" | "fail" (tests / dry runs)
//!   OWRT_CTRL_ADDR         HTTP bind, default 0.0.0.0:8081
//!   OWRT_CTRL_NO_WATCHDOG  "1" = apply does not spawn watchdog (tests)
//!   OWRT_CTRL_PROC_DIR     default /proc (stage 2 system stats / tests)
//!   OWRT_CTRL_DF_CMD       default "df -k /" (stage 2 disk stats)
//!   OWRT_CTRL_TOKEN        configured write token (UCI option token);
//!                          empty => auto-generated <state_dir>/token
//!   OWRT_CTRL_UPTIME_FILE  default /proc/uptime (monotonic clock)
//!   OWRT_CTRL_BOOT_ID_FILE default /proc/sys/kernel/random/boot_id
//!   OWRT_CTRL_UPGRADE_IMAGE default /tmp/owrt-upgrade.bin (fixed path)
//!   OWRT_CTRL_SYSUPGRADE   default sysupgrade
//!   OWRT_CTRL_BOARD_FILE   default /tmp/sysinfo/board_name
//!   OWRT_CTRL_BOARD        default cudy,tr3000-256mb-v1
//!   OWRT_CTRL_UPGRADE_SHA256 optional expected image sha256 (hex)
//!   OWRT_CTRL_LEASES_FILE  default /tmp/dhcp.leases (stage 5)
//!   OWRT_CTRL_IW_CMD       default: iw per wlan* iface in /proc/net/dev;
//!                          empty = skip station list (stage 5)
//!   OWRT_CTRL_LOG_CMD      default "logread -l <limit>"; empty = skip
//!   OWRT_CTRL_WAN_WAIT_S   WAN address health wait, default 20 (stage 8)
//!   OWRT_CTRL_WAN_IFACE    WAN device override (default UCI/eth1)
//!   OWRT_CTRL_WAN_ADDR_CMD default "ip -4 addr show <wan device>"
//!   OWRT_CTRL_INIT_DIR     default /etc/init.d (stage 8 services)
//!   OWRT_CTRL_RC_DIR       default /etc/rc.d (stage 8 enabled check)
//!   OWRT_CTRL_CRONTAB      default /etc/crontabs/root (stage 8)
//!   OWRT_CTRL_TAR          default tar (stage 8 restore validation)
//!   OWRT_CTRL_REBOOT_CMD   default reboot (stage 8)
//!   OWRT_CTRL_REBOOT_DELAY_S default 2 (stage 8)
//!   OWRT_CTRL_WG_CMD       default wg (stage 9 WARP genkey/handshake)
//!   OWRT_CTRL_WARP_WAIT_S  handshake health wait, default 30 (stage 9)

use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::os::unix::io::AsRawFd;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// ---------- settings ----------
#[derive(Clone, Debug)]
struct Settings {
    config_dir: PathBuf,
    state_dir: PathBuf,
    uci: String,
    reload: Option<String>,
    timeout_s: u64,
    configs: Vec<String>,
    token: Option<String>,
}
impl Settings {
    fn from_env() -> Self {
        let get = |k: &str, d: &str| env::var(k).unwrap_or_else(|_| d.to_string());
        Settings {
            config_dir: PathBuf::from(get("OWRT_CTRL_CONFIG_DIR", "/etc/config")),
            state_dir: PathBuf::from(get("OWRT_CTRL_STATE_DIR", "/etc/owrt-ctrl")),
            uci: { let v = get("OWRT_CTRL_UCI", "uci");
                   if v.trim().is_empty() { "uci".into() } else { v } },
            reload: env::var("OWRT_CTRL_RELOAD").ok(),
            timeout_s: get("OWRT_CTRL_CONFIRM_TIMEOUT", "60").parse::<u64>()
                .unwrap_or(60).clamp(10, 600),
            configs: {
                let v: Vec<String> = get("OWRT_CTRL_CONFIGS",
                    "network,wireless,firewall,dhcp,system")
                    .split(',').map(|s| s.trim().to_string())
                    .filter(|s| valid_config_name(s)).collect();
                if v.is_empty() { vec!["network".into(), "wireless".into(),
                    "firewall".into(), "dhcp".into(), "system".into()] } else { v }
            },
            token: env::var("OWRT_CTRL_TOKEN").ok().filter(|t| !t.is_empty()),
        }
    }
    fn snapshots_dir(&self) -> PathBuf { self.state_dir.join("snapshots") }
    fn pending_file(&self) -> PathBuf { self.state_dir.join("pending") }
}

fn now_epoch() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}
fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

// Cross-process lock: in-process Mutex plus flock(2) on
// <state_dir>/.lock, so CLI, serve and the watchdog child serialize
// against each other. Poison-tolerant; flock releases on close.
static STATE_LOCK: Mutex<()> = Mutex::new(());
extern "C" { fn flock(fd: i32, operation: i32) -> i32; }
struct StateGuard { _mutex: MutexGuard<'static, ()>, _file: fs::File }
fn valid_config_name(v: &str) -> bool {
    !v.is_empty() && v.len() <= 32
        && v.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}
fn sync_dir(dir: &Path) -> Result<(), String> {
    fs::File::open(dir).and_then(|d| d.sync_all())
        .map_err(|e| format!("sync {}: {e}", dir.display()))
}
fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    if fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf)).is_err() {
        // Fallback only if urandom is unavailable (never on Linux):
        // mix time+pid so callers still get distinct values.
        let seed = now_epoch() ^ ((std::process::id() as u64) << 32);
        for (i, b) in buf.iter_mut().enumerate() {
            *b = (seed >> ((i % 8) * 8)) as u8 ^ (i as u8).wrapping_mul(0x9e);
        }
    }
    buf.iter().map(|b| format!("{b:02x}")).collect()
}
/// Atomic write via create_new random temp (0600 from open, no
/// symlink following), fsync file, rename, fsync parent dir.
fn atomic_write(path: &Path, data: &[u8], mode: u32) -> Result<(), String> {
    let parent = path.parent().ok_or("no parent dir")?;
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    for _ in 0..16 {
        let tmp = parent.join(format!(".{name}.owrt-tmp-{}", random_hex(8)));
        match fs::OpenOptions::new().write(true).create_new(true)
            .mode(0o600).open(&tmp) {
            Ok(mut f) => {
                let r = (|| -> Result<(), String> {
                    f.write_all(data).map_err(|e| e.to_string())?;
                    f.set_permissions(fs::Permissions::from_mode(mode))
                        .map_err(|e| e.to_string())?;
                    f.sync_all().map_err(|e| e.to_string())?;
                    drop(f);
                    fs::rename(&tmp, path).map_err(|e| e.to_string())?;
                    sync_dir(parent)
                })();
                if r.is_err() { let _ = fs::remove_file(&tmp); }
                return r;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.to_string()),
        }
    }
    Err("could not create temp file".into())
}
fn ensure_state_dir(s: &Settings) -> Result<(), String> {
    fs::create_dir_all(&s.state_dir).map_err(|e| e.to_string())?;
    // Snapshots may contain WiFi passwords: owner-only. Failure to
    // tighten permissions refuses the write (0.9.1 A10).
    fs::set_permissions(&s.state_dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod state dir 0700: {e}"))?;
    Ok(())
}
/// Strict state lock for every write path. Any failure (state dir
/// unusable, .lock unopenable, flock error) is logged and returned:
/// writes refuse rather than silently losing cross-process
/// protection. Read-only paths do not take this lock at all.
fn lock_state(s: &Settings) -> Result<StateGuard, String> {
    let mutex = STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fail = |what: &str, e: &dyn std::fmt::Display| -> String {
        let msg = format!("state lock failed ({what}): {e}; refusing write");
        eprintln!("owrt-ctrl: {msg}");
        msg
    };
    ensure_state_dir(s).map_err(|e| fail("state dir", &e))?;
    let file = fs::OpenOptions::new().create(true).write(true)
        .mode(0o600).open(s.state_dir.join(".lock"))
        .map_err(|e| fail("open .lock", &e))?;
    // LOCK_EX|LOCK_NB with a bounded retry (0.9.1 B1): a wedged
    // holder must not queue confirm/rollback/watchdog forever.
    let lock_wait_s: u64 = env::var("OWRT_CTRL_LOCK_WAIT_S").ok()
        .and_then(|v| v.parse().ok()).unwrap_or(30).clamp(1, 300);
    let start = std::time::Instant::now();
    loop {
        if unsafe { flock(file.as_raw_fd(), 2 | 4) } == 0 { break; }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::WouldBlock {
            return Err(fail("flock", &e));
        }
        if start.elapsed() >= Duration::from_secs(lock_wait_s) {
            return Err(fail("flock timeout",
                &format!("held by another process >{lock_wait_s}s")));
        }
        thread::sleep(Duration::from_millis(50));
    }
    Ok(StateGuard { _mutex: mutex, _file: file })
}

/// Monotonic seconds since boot; None = unreadable (fail-safe:
/// callers treat pending as expired, never as never-expiring).
fn uptime_now() -> Option<f64> {
    let path = env::var("OWRT_CTRL_UPTIME_FILE")
        .unwrap_or_else(|_| "/proc/uptime".into());
    fs::read_to_string(path).ok().and_then(|t| parse_uptime(&t))
}
fn boot_id() -> Option<String> {
    let path = env::var("OWRT_CTRL_BOOT_ID_FILE")
        .unwrap_or_else(|_| "/proc/sys/kernel/random/boot_id".into());
    fs::read_to_string(path).ok()
        .map(|t| t.trim().to_string()).filter(|v| !v.is_empty())
}
fn seconds_left(deadline_uptime: f64, now_uptime: f64) -> u64 {
    let left = deadline_uptime - now_uptime;
    if left <= 0.0 { 0 } else { left.ceil() as u64 }
}
fn pending_expired(p: &Pending) -> bool {
    if p.legacy { return true; }
    match (uptime_now(), boot_id()) {
        (Some(now), Some(boot)) => boot != p.boot_id || now >= p.deadline_uptime,
        _ => true, // clock/boot unreadable: fail safe, roll back
    }
}

// ---------- snapshot / restore ----------
// Snapshot dir: one file per config present at snapshot time, plus
// MANIFEST listing "present <name>" / "absent <name>" lines so restore
// also removes configs that did not exist before the change.
/// Caller must hold the state lock (apply path already does; the
/// snapshot CLI takes it) so pruning cannot race a transaction.
fn snapshot(s: &Settings, label: &str) -> Result<PathBuf, String> {
    ensure_state_dir(s)?;
    // Label is caller/CLI supplied: whitelist chars only (A9).
    let label: String = label.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(32).collect();
    let label = if label.is_empty() { "snap".to_string() } else { label };
    fs::create_dir_all(s.snapshots_dir()).map_err(|e| e.to_string())?;
    fs::set_permissions(s.snapshots_dir(), fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod snapshots 0700: {e}"))?;
    let stamp = format!("{}-{}-{}", now_epoch(), std::process::id(), random_hex(4));
    let base = s.snapshots_dir().join(format!("{stamp}-{label}"));
    let mut dir = base.clone();
    let mut n = 1;
    loop {
        // create_dir (not _all): never adopt a pre-planted dir (A12).
        match fs::create_dir(&dir) {
            Ok(()) => break,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                n += 1;
                dir = PathBuf::from(format!("{}-{n}", base.display()));
            }
            Err(e) => return Err(format!("mkdir {}: {e}", dir.display())),
        }
    }
    let build = |dir: &Path| -> Result<(), String> {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| e.to_string())?;
        let mut manifest = String::new();
        for name in &s.configs {
            if !valid_config_name(name) {
                return Err(format!("invalid config name {name:?}"));
            }
            let src = s.config_dir.join(name);
            // symlink_metadata: a symlinked config is not followed.
            match fs::symlink_metadata(&src) {
                Ok(md) if md.file_type().is_file() => {
                    let data = fs::read(&src)
                        .map_err(|e| format!("read {}: {e}", src.display()))?;
                    // Snapshot copies are 0600 regardless of source
                    // mode (they may hold secrets); restore mode is
                    // recorded clamped to 0o777 (A2/A6/A10).
                    atomic_write(&dir.join(name), &data, 0o600)?;
                    let mode = md.permissions().mode() & 0o777;
                    manifest.push_str(&format!("present {name} {mode:o}
"));
                }
                Ok(_) => return Err(format!("config {name} is not a regular file")),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    manifest.push_str(&format!("absent {name}
"));
                }
                Err(e) => return Err(format!("stat {}: {e}", src.display())),
            }
        }
        atomic_write(&dir.join("MANIFEST"), manifest.as_bytes(), 0o600)?;
        sync_dir(dir)?;
        sync_dir(&s.snapshots_dir())
    };
    if let Err(e) = build(&dir) {
        // No half-built snapshot left to poison latest/prune (A4).
        let _ = fs::remove_dir_all(&dir);
        return Err(e);
    }
    prune_snapshots_protect(s, 10, Some(&dir));
    Ok(dir)
}

fn restore(s: &Settings, dir: &Path) -> Result<(), String> {
    let manifest = fs::read_to_string(dir.join("MANIFEST"))
        .map_err(|e| format!("read manifest {}: {e}", dir.display()))?;
    // Validate the whole MANIFEST before touching anything: it must
    // cover exactly s.configs, no duplicates, no unknown lines,
    // names whitelisted, modes clamped (A3/A6). A torn/tampered
    // manifest is an error, never a silent partial restore.
    let mut entries: Vec<(bool, String, u32)> = Vec::new();
    for line in manifest.lines() {
        if line.trim().is_empty() { continue; }
        let parts: Vec<&str> = line.split_whitespace().collect();
        let (present, name, mode) = match parts.as_slice() {
            ["present", name, mode] => (true, *name,
                u32::from_str_radix(mode, 8)
                    .map_err(|_| format!("bad mode in MANIFEST: {line}"))? & 0o777),
            ["present", name] => (true, *name, 0o644),
            ["absent", name] => (false, *name, 0),
            _ => return Err(format!("bad MANIFEST line: {line:?}")),
        };
        if !valid_config_name(name) || !s.configs.iter().any(|c| c == name) {
            return Err(format!("MANIFEST names unknown config {name:?}"));
        }
        if entries.iter().any(|(_, n, _)| n == name) {
            return Err(format!("MANIFEST duplicates {name}"));
        }
        entries.push((present, name.to_string(), mode));
    }
    if entries.len() != s.configs.len() {
        return Err(format!(
            "MANIFEST covers {} of {} configs; refusing partial restore",
            entries.len(), s.configs.len()));
    }
    fs::create_dir_all(&s.config_dir).map_err(|e| e.to_string())?;
    for (present, name, mode) in &entries {
        if *present {
            let src = dir.join(name);
            let md = fs::symlink_metadata(&src)
                .map_err(|e| format!("restore {name}: {e}"))?;
            if !md.file_type().is_file() {
                return Err(format!("restore {name}: snapshot entry not a file"));
            }
            let data = fs::read(&src)
                .map_err(|e| format!("restore {name}: {e}"))?;
            atomic_write(&s.config_dir.join(name), &data, *mode)?;
        } else {
            match fs::remove_file(s.config_dir.join(name)) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("restore absent {name}: {e}")),
            }
        }
    }
    sync_dir(&s.config_dir)
}

/// Snapshot dirs oldest-first by mtime (name as tiebreak). Name
/// order alone is unsafe: a wall-clock jump backwards would make a
/// fresh snapshot sort oldest and get pruned first.
fn snapshots_by_mtime(s: &Settings) -> Vec<PathBuf> {
    let mut dirs: Vec<(SystemTime, PathBuf)> = match fs::read_dir(s.snapshots_dir()) {
        Ok(rd) => rd.flatten().map(|e| e.path()).filter(|p| p.is_dir())
            .map(|p| {
                let m = fs::metadata(&p).and_then(|md| md.modified())
                    .unwrap_or(UNIX_EPOCH);
                (m, p)
            }).collect(),
        Err(_) => Vec::new(),
    };
    dirs.sort();
    dirs.into_iter().map(|(_, p)| p).collect()
}
#[allow(dead_code)]
fn prune_snapshots(s: &Settings, keep: usize) {
    prune_snapshots_protect(s, keep, None)
}
fn prune_snapshots_protect(s: &Settings, keep: usize, protect: Option<&Path>) {
    let dirs = snapshots_by_mtime(s);
    if dirs.len() <= keep { return; }
    let pending_snap = read_pending(s).map(|p| p.snapshot);
    let is_protected = |d: &Path| {
        let hit = |p: &Path| d == p
            || (d.file_name().is_some() && d.file_name() == p.file_name());
        pending_snap.as_deref().map(hit).unwrap_or(false)
            || protect.map(hit).unwrap_or(false)
    };
    let mut excess = dirs.len() - keep;
    for old in &dirs {
        if excess == 0 { break; }
        if is_protected(old) { continue; }
        match fs::remove_dir_all(old) {
            Ok(()) => excess -= 1,
            // Stop on failure: never delete newer snapshots to make
            // up the count (A4); log instead of swallowing (C3).
            Err(e) => {
                eprintln!("owrt-ctrl: prune snapshot {}: {e}", old.display());
                break;
            }
        }
    }
}
fn latest_snapshot(s: &Settings) -> Option<PathBuf> {
    // Only complete snapshots (MANIFEST present); fall back to the
    // next newest instead of failing on a half-built dir (A4).
    snapshots_by_mtime(s).into_iter().rev()
        .find(|d| d.join("MANIFEST").is_file())
}

// ---------- external commands ----------
fn cmd_timeout() -> Duration {
    Duration::from_secs(env::var("OWRT_CTRL_CMD_TIMEOUT")
        .ok().and_then(|v| v.parse::<u64>().ok()).unwrap_or(10).clamp(1, 120))
}
fn long_cmd_timeout() -> Duration {
    // sysupgrade -b/-r/-T and tar on slow flash (B6/F3).
    Duration::from_secs(env::var("OWRT_CTRL_LONG_CMD_TIMEOUT")
        .ok().and_then(|v| v.parse::<u64>().ok()).unwrap_or(120).clamp(10, 600))
}
extern "C" { fn setsid() -> i32; fn kill(pid: i32, sig: i32) -> i32; }
/// Spawn in its own session/process group so a timeout can kill
/// grandchildren (init.d forks) that inherit pipes (B1).
fn spawn_grouped(cmd: &mut Command) -> io::Result<std::process::Child> {
    use std::os::unix::process::CommandExt;
    unsafe {
        cmd.pre_exec(|| { setsid(); Ok(()) });
    }
    cmd.spawn()
}
fn kill_group(child: &mut std::process::Child) {
    let pid = child.id() as i32;
    unsafe { kill(-pid, 9); }
    let _ = child.kill();
    let _ = child.wait();
}
/// Redact secret option values (wifi key, PPPoE password, token)
/// from an argument before it can reach an error message / HTTP
/// response / log. Stage 6 fix (0.6.1): `uci set ...key=<secret>`
/// failures used to echo the secret back to the caller.
fn redact_arg(arg: &str) -> String {
    if let Some((k, _)) = arg.split_once('=') {
        let lk = k.to_ascii_lowercase();
        if ["key", "password", "passwd", "passphrase", "psk", "secret",
            "token", "auth", "credential"]
            .iter().any(|w| lk.contains(w)) {
            return format!("{k}=***");
        }
    }
    arg.to_string()
}
fn run_cmd(prog: &str, args: &[&str]) -> Result<(), String> {
    run_cmd_timeout(prog, args, cmd_timeout())
}
fn run_cmd_timeout(prog: &str, args: &[&str], timeout: Duration) -> Result<(), String> {
    let mut child = spawn_grouped(Command::new(prog).args(args)
        .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()))
        .map_err(|e| format!("run {prog}: {e}"))?;
    let start = std::time::Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(st)) => {
                return if st.success() { Ok(()) }
                    else { Err(format!("{prog} {} exit {st}",
                        args.iter().map(|a| redact_arg(a))
                            .collect::<Vec<_>>().join(" "))) };
            }
            Ok(None) => {
                if start.elapsed() >= timeout {
                    kill_group(&mut child);
                    return Err(format!("{prog} timed out after {}s", timeout.as_secs()));
                }
                thread::sleep(Duration::from_millis(50));
            }
            Err(e) => return Err(format!("run {prog}: {e}")),
        }
    }
}
struct Captured { success: bool, stdout: String, stderr: String }
/// Run capturing stdout/stderr with a hard timeout (kill on expiry).
/// Spawn errors keep their io kind so callers can tell "binary
/// missing" (NotFound) from a real failure.
fn run_capture_timeout(prog: &str, args: &[&str], timeout: Duration)
    -> Result<Captured, io::Error>
{
    run_capture_inner(prog, args, None, timeout)
}
fn run_capture_inner(prog: &str, args: &[&str], input: Option<&str>,
    timeout: Duration) -> Result<Captured, io::Error>
{
    const CAP: usize = 1024 * 1024;
    let mut cmd = Command::new(prog);
    cmd.args(args)
        .stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = spawn_grouped(&mut cmd)?;
    if let (Some(text), Some(mut stdin)) = (input, child.stdin.take()) {
        let data = format!("{text}
").into_bytes();
        thread::spawn(move || { let _ = stdin.write_all(&data); });
    }
    // Readers report via channel: join can never block forever on a
    // grandchild holding the pipe; output capped at 1 MiB (B1/B5).
    let (tx, rx) = std::sync::mpsc::channel::<(bool, Vec<u8>)>();
    for is_out in [true, false] {
        let tx = tx.clone();
        let mut pipe: Option<Box<dyn Read + Send>> = if is_out {
            child.stdout.take().map(|p| Box::new(p) as Box<dyn Read + Send>)
        } else {
            child.stderr.take().map(|p| Box::new(p) as Box<dyn Read + Send>)
        };
        thread::spawn(move || {
            let mut v = Vec::new();
            if let Some(p) = pipe.as_mut() {
                let mut buf = [0u8; 8192];
                loop {
                    match p.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if v.len() < CAP {
                                let take = (CAP - v.len()).min(n);
                                v.extend_from_slice(&buf[..take]);
                            }
                        }
                    }
                }
            }
            let _ = tx.send((is_out, v));
        });
    }
    drop(tx);
    let start = std::time::Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if start.elapsed() >= timeout {
                    kill_group(&mut child);
                    return Err(io::Error::new(io::ErrorKind::TimedOut,
                        format!("{prog} timed out after {}s", timeout.as_secs())));
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(e) => return Err(e),
        }
    };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    for _ in 0..2 {
        match rx.recv_timeout(Duration::from_secs(2)) {
            Ok((true, v)) => out = v,
            Ok((false, v)) => err = v,
            Err(_) => break, // grandchild holds pipe: detach, don't hang
        }
    }
    Ok(Captured {
        success: status.success(),
        stdout: String::from_utf8_lossy(&out).into_owned(),
        stderr: String::from_utf8_lossy(&err).into_owned(),
    })
}
/// Capture variant feeding `input` on stdin (wg pubkey).
fn run_capture_stdin(prog: &str, args: &[&str], input: &str)
    -> Result<Captured, io::Error>
{
    run_capture_inner(prog, args, Some(input), cmd_timeout())
}
fn run_shell(cmd: &str) -> Result<(), String> {
    let parts: Vec<&str> = cmd.split_whitespace().collect();
    if parts.is_empty() {
        return Err("empty reload command configured".into());
    }
    run_cmd(parts[0], &parts[1..])
}
/// Reload only services for touched configs. OWRT_CTRL_RELOAD (all)
/// or OWRT_CTRL_RELOAD_<CONFIG> (per config) override the defaults;
/// an empty override means no reload.
/// Default reload commands per touched config. Stage 6 fix
/// (0.6.1): dhcp/firewall previously reloaded network (dnsmasq /
/// fw4 never picked the change up reliably) and system never
/// restarted sysntpd (NTP/timezone changes could stay inert).
fn reload_cmds(cfg: &str) -> Option<Vec<String>> {
    Some(match cfg {
        "network" => vec!["/etc/init.d/network reload".into()],
        "dhcp" => vec!["/etc/init.d/dnsmasq restart".into()],
        "firewall" => vec!["/etc/init.d/firewall reload".into()],
        "wireless" => vec!["/sbin/wifi reload".into()],
        "system" => vec!["/etc/init.d/system reload".into(),
                         "/etc/init.d/sysntpd restart".into()],
        _ => return None,
    })
}
fn reload_for(s: &Settings, touched: &[String]) -> Result<(), String> {
    if let Some(all) = &s.reload {
        if all.trim().is_empty() {
            return Err("OWRT_CTRL_RELOAD is empty; refusing to fake reload".into());
        }
        return run_shell(all);
    }
    // Dependency order: network before firewall/dhcp/wireless (B6).
    let order = ["network", "firewall", "dhcp", "wireless", "system"];
    let mut cfgs: Vec<&String> = touched.iter().collect();
    cfgs.sort_by_key(|c| order.iter().position(|o| o == &c.as_str())
        .unwrap_or(order.len()));
    let mut done: Vec<String> = Vec::new();
    for cfg in cfgs {
        if !s.configs.iter().any(|c| c == cfg) {
            return Err(format!("touched config {cfg} not in snapshot list"));
        }
        let key = format!("OWRT_CTRL_RELOAD_{}", cfg.to_ascii_uppercase());
        let cmds = match env::var(&key).or_else(|_| {
            if matches!(cfg.as_str(), "dhcp" | "firewall") {
                env::var("OWRT_CTRL_RELOAD_NETWORK")
            } else { Err(env::VarError::NotPresent) }
        }) {
            Ok(v) => {
                if v.trim().is_empty() {
                    return Err(format!("{key} is empty; refusing to fake reload"));
                }
                vec![v]
            }
            Err(_) => match reload_cmds(cfg) {
                Some(cmds) => cmds,
                None => return Err(format!("no reload mapping for config {cfg}")),
            },
        };
        for cmd in cmds {
            if !done.contains(&cmd) {
                done.push(cmd.clone());
                run_shell(&cmd)?;
            }
        }
    }
    Ok(())
}
fn reload_services(s: &Settings) -> Result<(), String> {
    reload_for(s, &s.configs.clone())
}

// ---------- health probe ----------
fn service_alive(name: &str) -> bool {
    // /proc/<pid>/comm scan; no pidof dependency.
    let proc_dir = env::var("OWRT_CTRL_PROC_DIR").unwrap_or_else(|_| "/proc".into());
    if let Ok(rd) = fs::read_dir(&proc_dir) {
        for e in rd.flatten() {
            if e.file_name().to_string_lossy().chars().all(|c| c.is_ascii_digit()) {
                if let Ok(comm) = fs::read_to_string(e.path().join("comm")) {
                    if comm.trim() == name { return true; }
                }
            }
        }
    }
    false
}

fn health_ok() -> (bool, String) { health_ok_expected(None) }
fn health_ok_expected(expected_lan_ip: Option<&str>) -> (bool, String) {
    if let Ok(sim) = env::var("OWRT_CTRL_HEALTH_SIMULATE") {
        return match sim.as_str() {
            "ok" => (true, "simulated ok".into()),
            _ => (false, "simulated fail".into()),
        };
    }
    if let Ok(cmd) = env::var("OWRT_CTRL_HEALTH_CMD") {
        if !cmd.trim().is_empty() {
            let parts: Vec<&str> = cmd.split_whitespace().collect();
            return match run_cmd(parts[0], &parts[1..]) {
                Ok(()) => (true, "health cmd ok".into()),
                Err(e) => (false, e),
            };
        }
    }
    // Multi-signal probe: gateway ping / DNS / service liveness are
    // independent signals (targets come from env/UCI, never hard-
    // coded). A single failing signal is only recorded; health is
    // bad only when EVERY configured signal fails. Health may only
    // trigger an early rollback, never an auto-confirm.
    let mut signals: Vec<(bool, String)> = Vec::new();
    if let Ok(gw) = env::var("OWRT_CTRL_GATEWAY") {
        if !gw.trim().is_empty() {
            match run_cmd("ping", &["-c", "1", "-W", "2", gw.trim()]) {
                Ok(()) => signals.push((true, "gateway ok".into())),
                Err(e) => signals.push((false, format!("gateway ping failed: {e}"))),
            }
        }
    }
    let dns = env::var("OWRT_CTRL_DNS_NAME").unwrap_or_else(|_| "openwrt.org".into());
    static DNS_INFLIGHT: AtomicUsize = AtomicUsize::new(0);
    if !dns.trim().is_empty() && DNS_INFLIGHT.load(Ordering::SeqCst) < 4 {
        DNS_INFLIGHT.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = std::sync::mpsc::channel();
        let target = format!("{}:80", dns.trim());
        thread::spawn(move || {
            let _ = tx.send(target.to_socket_addrs()
                .map(|mut it| it.next().is_some()));
            DNS_INFLIGHT.fetch_sub(1, Ordering::SeqCst);
        });
        match rx.recv_timeout(Duration::from_secs(3)) {
            Ok(Ok(true)) => signals.push((true, "dns ok".into())),
            Ok(Ok(false)) => signals.push((false, "dns empty answer".into())),
            Ok(Err(e)) => signals.push((false, format!("dns failed: {e}"))),
            Err(_) => signals.push((false, "dns timed out".into())),
        }
    }
    let services = env::var("OWRT_CTRL_SERVICES").unwrap_or_else(|_| "netifd".into());
    let svc_list: Vec<&str> = services.split(',')
        .map(|x| x.trim()).filter(|x| !x.is_empty()).collect();
    if !svc_list.is_empty() {
        let dead: Vec<&str> = svc_list.iter()
            .filter(|svc| !service_alive(svc)).cloned().collect();
        if dead.is_empty() {
            signals.push((true, format!("{} alive", svc_list.join("+"))));
        } else {
            signals.push((false, format!("service {} not running", dead.join(","))));
        }
    }
    // Necessary conditions: configured services must be alive, and
    // (when an expected LAN IP is known) the LAN interface must
    // actually carry it. Gateway/DNS remain soft signals.
    let mut notes: Vec<String> = signals.iter().map(|(_, n)| n.clone()).collect();
    let mut necessary_ok = true;
    for (ok, note) in &signals {
        if note.contains("not running") && !ok { necessary_ok = false; }
    }
    if let Some(ip) = expected_lan_ip {
        if env::var("OWRT_CTRL_SKIP_LAN_CHECK").as_deref() != Ok("1") {
            let iface = env::var("OWRT_CTRL_LAN_IFACE")
                .unwrap_or_else(|_| "br-lan".into());
            let cmd = env::var("OWRT_CTRL_LAN_ADDR_CMD")
                .unwrap_or_else(|_| format!("ip -4 addr show {iface}"));
            let parts: Vec<&str> = cmd.split_whitespace().collect();
            // Timeout-bounded: a hung `ip` must not hold the state
            // lock forever. ip missing / iface absent degrades to a
            // UCI check, explicitly noted as unverified on the
            // interface; ip present but address absent is a real
            // failure, and a timeout is a failure too.
            enum Lan { Present, Absent, Unavailable(String), Failed(String) }
            let lan = if parts.is_empty() {
                Lan::Unavailable("empty LAN addr command".into())
            } else {
                match run_capture_timeout(parts[0], &parts[1..], cmd_timeout()) {
                    Ok(cap) if cap.success => {
                        let has = cap.stdout
                            .split(|c: char| !(c.is_ascii_digit() || c == '.'))
                            .any(|tok| tok == ip);
                        if has { Lan::Present } else { Lan::Absent }
                    }
                    Ok(cap) => {
                        let err = cap.stderr.to_ascii_lowercase();
                        if err.contains("does not exist")
                            || err.contains("cannot find device")
                            || err.contains("no such device") {
                            Lan::Unavailable(format!("interface {iface} not found"))
                        } else {
                            Lan::Failed(format!("lan addr command failed: {}",
                                cap.stderr.trim()))
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound =>
                        Lan::Unavailable(format!("{} not installed", parts[0])),
                    Err(e) => Lan::Failed(e.to_string()),
                }
            };
            match lan {
                Lan::Present => notes.push(format!("lan {ip} present")),
                Lan::Absent => {
                    necessary_ok = false;
                    notes.push(format!("lan {ip} NOT present"));
                }
                Lan::Failed(e) => {
                    necessary_ok = false;
                    notes.push(format!("lan {ip} check failed: {e}"));
                }
                Lan::Unavailable(why) => {
                    // Degraded: UCI must at least agree with the
                    // expected address. This does NOT prove the
                    // interface carries it; the note says so.
                    let uci = env::var("OWRT_CTRL_UCI")
                        .unwrap_or_else(|_| "uci".into());
                    let uci_ip = run_capture_timeout(
                        &uci, &["-q", "get", "network.lan.ipaddr"], cmd_timeout())
                        .ok().filter(|c| c.success)
                        .map(|c| c.stdout.trim().to_string());
                    if uci_ip.as_deref() == Some(ip) {
                        notes.push(format!(
                            "lan {ip} degraded check ({why}): UCI matches, interface unverified"));
                    } else {
                        necessary_ok = false;
                        notes.push(format!(
                            "lan {ip} degraded check ({why}): UCI has {:?}, mismatch",
                            uci_ip));
                    }
                }
            }
        }
    }
    if signals.is_empty() && expected_lan_ip.is_none() {
        return (true, "no probes configured".into());
    }
    // B3: netifd-alive must not mask gateway+DNS both failing.
    // When gateway/DNS probes are configured, at least one of those
    // network signals must pass; service liveness alone is not soft-ok.
    let net_signals: Vec<&(bool, String)> = signals.iter()
        .filter(|(_, n)| n.starts_with("gateway") || n.starts_with("dns"))
        .collect();
    let soft_ok = if net_signals.is_empty() {
        signals.is_empty() || signals.iter().any(|(ok, _)| *ok)
    } else {
        net_signals.iter().any(|(ok, _)| *ok)
    };
    (necessary_ok && soft_ok, notes.join(", "))
}

/// Stage 8 WAN necessary condition: after a WAN proto change the
/// WAN device must actually carry an IPv4 address within
/// OWRT_CTRL_WAN_WAIT_S (default 20s; PPPoE dialing can be slow,
/// the panel says so). Timeout => health failure => immediate
/// rollback, never the confirm window. `ip` missing/unusable
/// degrades to a soft signal, explicitly noted.
fn wan_address_check(s: &Settings) -> (bool, String) {
    let wait_s: u64 = env::var("OWRT_CTRL_WAN_WAIT_S").ok()
        .and_then(|v| v.parse::<u64>().ok()).unwrap_or(20).clamp(0, 120);
    let wan_sec = uci_file(s, "network").and_then(|secs| secs.into_iter()
        .find(|x| x.typ == "interface" && x.name.as_deref() == Some("wan")));
    let proto = wan_sec.as_ref().and_then(|x| x.get("proto")).unwrap_or("")
        .to_string();
    let static_ip = if proto == "static" {
        wan_sec.as_ref().and_then(|x| x.get("ipaddr")).map(|v| v.to_string())
    } else { None };
    // PPPoE address lives on pppoe-wan, not the physical device (B2).
    let device = env::var("OWRT_CTRL_WAN_IFACE").ok()
        .filter(|v| !v.trim().is_empty())
        .or_else(|| if proto == "pppoe" { Some("pppoe-wan".into()) } else { None })
        .or_else(|| wan_sec.as_ref().and_then(|x| x.get("device"))
            .map(|v| v.to_string()))
        .unwrap_or_else(|| "eth1".into());
    let cmd = env::var("OWRT_CTRL_WAN_ADDR_CMD")
        .unwrap_or_else(|_| format!("ip -4 addr show {device}"));
    let parts: Vec<&str> = cmd.split_whitespace().collect();
    if parts.is_empty() {
        return (false, "wan address check failed (empty command)".into());
    }
    let start = std::time::Instant::now();
    loop {
        match run_capture_timeout(parts[0], &parts[1..], cmd_timeout()) {
            Ok(cap) if cap.success => {
                let addrs: Vec<&str> = cap.stdout.lines()
                    .filter_map(|l| l.trim().strip_prefix("inet "))
                    .filter_map(|r| r.split_whitespace().next())
                    .filter_map(|a| a.split('/').next())
                    .filter(|a| *a != "127.0.0.1" && !a.starts_with("169.254."))
                    .collect();
                let ok = match &static_ip {
                    Some(ip) => addrs.contains(&ip.as_str()),
                    None => !addrs.is_empty(),
                };
                if ok {
                    return (true, format!("wan {device} has IPv4 address"));
                }
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return (true, format!(
                    "wan address check degraded ({} not installed): unverified",
                    parts[0]));
            }
            Err(_) => {}
        }
        if start.elapsed() >= Duration::from_secs(wait_s) {
            return (false, format!(
                "wan {device} has no IPv4 address after {wait_s}s"));
        }
        thread::sleep(Duration::from_millis(500));
    }
}

/// Extra seconds on the pending-intent deadline while apply is
/// still running (snapshot/reload/health); replaced by the real
/// confirm deadline before apply returns.
const APPLY_GRACE_S: f64 = 120.0;

// ---------- transaction engine ----------
#[derive(Debug, Clone)]
struct Pending {
    snapshot: PathBuf,
    /// Monotonic deadline (uptime seconds); wall clock never used.
    deadline_uptime: f64,
    boot_id: String,
    /// Legacy pending (wall-clock `deadline=` only, pre-0.3.1):
    /// treated as expired and rolled back immediately.
    legacy: bool,
    /// Configs touched by the transaction (rollback reloads only
    /// these); empty = unknown/legacy, reload all.
    touched: Vec<String>,
    token: String,
}
fn write_pending(s: &Settings, p: &Pending) -> Result<(), String> {
    ensure_state_dir(s)?;
    if !p.deadline_uptime.is_finite() || p.deadline_uptime < 0.0 {
        return Err("invalid pending deadline".into());
    }
    let body = format!(
        "snapshot={}
deadline_uptime={}
boot_id={}
token={}
touched={}
",
        p.snapshot.display(), p.deadline_uptime, p.boot_id, p.token,
        p.touched.join(","));
    atomic_write(&s.pending_file(), body.as_bytes(), 0o600)
}
/// Strict pending read: Ok(None) only when the file is absent.
/// A present-but-corrupt pending is an error, never "no
/// transaction" (A3). read_pending() below is the lenient wrapper
/// for status/prune paths.
fn read_pending_strict(s: &Settings) -> Result<Option<Pending>, String> {
    let text = match fs::read_to_string(s.pending_file()) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("read pending: {e}")),
    };
    let (mut snapshot, mut deadline_uptime, mut boot, mut legacy,
         mut token, mut touched) = (None, None, String::new(), false,
         None, Vec::new());
    for line in text.lines() {
        if line.trim().is_empty() { continue; }
        let (k, v) = line.split_once('=')
            .ok_or_else(|| format!("corrupt pending line: {line:?}"))?;
        match k {
            "snapshot" => snapshot = Some(PathBuf::from(v)),
            "deadline_uptime" => {
                let d: f64 = v.parse()
                    .map_err(|_| "corrupt pending deadline".to_string())?;
                if !d.is_finite() || d < 0.0 {
                    return Err("corrupt pending deadline".into());
                }
                deadline_uptime = Some(d);
            }
            "boot_id" => boot = v.to_string(),
            "deadline" => legacy = true,
            "token" => token = Some(v.to_string()),
            "touched" => touched = v.split(',')
                .filter(|x| valid_config_name(x)).map(|x| x.to_string()).collect(),
            _ => return Err(format!("corrupt pending key: {k}")),
        }
    }
    let snapshot = snapshot.ok_or("corrupt pending: no snapshot")?;
    let token = token.filter(|t| !t.is_empty())
        .ok_or("corrupt pending: no token")?;
    if deadline_uptime.is_none() && !legacy {
        return Err("corrupt pending: no deadline".into());
    }
    Ok(Some(Pending {
        snapshot,
        deadline_uptime: deadline_uptime.unwrap_or(0.0),
        boot_id: boot,
        legacy: legacy && deadline_uptime.is_none(),
        touched,
        token,
    }))
}
fn read_pending(s: &Settings) -> Option<Pending> {
    match read_pending_strict(s) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("owrt-ctrl: {e}");
            // Corrupt pending still counts as pending for lenient
            // callers (prune/status): synthesize an expired marker
            // pointing nowhere so applies stay blocked via strict
            // checks in apply/confirm/rollback.
            Some(Pending {
                snapshot: s.state_dir.join("CORRUPT-PENDING"),
                deadline_uptime: 0.0,
                boot_id: String::new(),
                legacy: true,
                touched: Vec::new(),
                token: "corrupt".into(),
            })
        }
    }
}

/// uci delete tolerating only "not found"; other failures (uci
/// missing, timeout, permission) are real errors (A7).
fn uci_delete_tolerant(s: &Settings, target: &str) -> Result<(), String> {
    match run_capture_timeout(&s.uci, &["delete", target], cmd_timeout()) {
        Ok(cap) if cap.success => Ok(()),
        Ok(cap) => {
            let err = format!("{} {}", cap.stderr, cap.stdout).to_ascii_lowercase();
            if err.contains("not found") || err.contains("entry not found")
                || err.contains("invalid argument") && err.contains("delete") {
                Ok(())
            } else {
                Err(format!("uci delete {target}: {}",
                    cap.stderr.trim()))
            }
        }
        Err(e) => Err(format!("uci delete {target}: {e}")),
    }
}
/// Rollback helper for apply failure paths: never claim "rolled
/// back" when rollback itself failed (A1). On rollback failure the
/// pending stays and the caller must spawn the watchdog to retry.
fn apply_fail(s: &Settings, what: String) -> String {
    match rollback_locked(s) {
        Ok(_) => format!("{what}, rolled back"),
        Err(e) => format!(
            "{what}; ROLLBACK FAILED ({e}); pending kept, watchdog will retry"),
    }
}
/// Apply `key=value` UCI changes transactionally.
/// Returns the pending transaction the caller must confirm in time.
fn apply(s: &Settings, changes: &[String]) -> Result<Pending, String> {
    let _guard = lock_state(s)?;
    apply_locked(s, changes)
}
fn apply_locked(s: &Settings, changes: &[String]) -> Result<Pending, String> {
    if changes.is_empty() { return Err("apply needs at least one key=value".into()); }
    if read_pending_strict(s)?.is_some() {
        return Err("a transaction is already pending; confirm or rollback first".into());
    }
    if !matches!(marker_state(s), MarkerState::Absent) {
        return Err("upgrade in progress (marker present); config writes refused".into());
    }
    // 0.9.2: a reboot marker from a previous boot (or a legacy /
    // corrupt one) must not refuse writes forever; clear it under
    // the state lock. A same-boot marker (delay window) stays and
    // still refuses. Clear failure is logged, never hidden: the
    // existence check below then refuses as before.
    if let Err(e) = clear_stale_reboot_marker(s) {
        eprintln!("owrt-ctrl: reboot marker check before apply: {e}");
    }
    if reboot_marker(s).exists() {
        return Err("reboot in progress; config writes refused".into());
    }
    // Validate every change targets a snapshotted config (A7).
    let mut touched_pre: Vec<String> = Vec::new();
    for ch in changes {
        let body = ch.strip_prefix("!delsec? ").or_else(|| ch.strip_prefix("!delsec "))
            .or_else(|| ch.strip_prefix("!del "))
            .or_else(|| ch.strip_prefix("!addlist "))
            .unwrap_or(ch);
        let cfg = if body.starts_with("!zone ") { "firewall" }
            else { body.split('.').next().unwrap_or("") };
        if !s.configs.iter().any(|c| c == cfg) {
            return Err(format!("change targets unsnapshotted config {cfg:?}"));
        }
        if !touched_pre.iter().any(|c| c == cfg) {
            touched_pre.push(cfg.to_string());
        }
    }
    // Fail safe before touching anything if the monotonic clock or
    // boot id is unreadable: no window can be enforced.
    let now = uptime_now().ok_or("uptime unreadable; refusing to apply")?;
    let boot = boot_id().ok_or("boot_id unreadable; refusing to apply")?;
    let snap = snapshot(s, "apply")?;
    // Intent deadline carries a grace period so snapshot/reload/
    // health time does not eat the user's confirm window; it is
    // refreshed to now+timeout once health passes (below). Power
    // loss mid-apply still rolls back via boot_id change.
    let mut pending = Pending {
        snapshot: snap,
        deadline_uptime: now + s.timeout_s as f64 + APPLY_GRACE_S,
        boot_id: boot,
        legacy: false,
        touched: touched_pre.clone(),
        token: random_hex(16),
    };
    // Intent first: pending on disk BEFORE any UCI change, so power
    // loss mid-apply still rolls back at boot.
    write_pending(s, &pending)?;
    let apply_start_epoch = now_epoch();
    let mut touched: Vec<String> = Vec::new();
    let mut expected_lan_ip: Option<String> = None;
    let wan_changed = changes.iter().any(|c| {
        c.starts_with("network.wan.") || c.starts_with("!del network.wan.")
    });
    let warp_enabling = changes.iter()
        .any(|c| c == "network.warp.disabled=0");
    let mut do_apply = || -> Result<(), String> {
        for ch in changes {
            // Stage 6 list ops (internal, whitelist-generated only):
            // "!del cfg.sec.key" (tolerate missing) and
            // "!addlist cfg.sec.key=value" for UCI list options
            // such as system.ntp.server. Plain changes stay set.
            if let Some(target) = ch.strip_prefix("!delsec? ") {
                uci_delete_tolerant(s, target)?;
                let cfg = target.split('.').next().unwrap_or("").to_string();
                if !cfg.is_empty() && !touched.contains(&cfg) { touched.push(cfg); }
                continue;
            }
            if let Some(target) = ch.strip_prefix("!delsec ") {
                // Stage 8: delete a whole named section (fwd_delete).
                // Whitelist-generated only; missing section is an
                // error here (parse already verified it exists).
                run_cmd(&s.uci, &["delete", target])?;
                let cfg = target.split('.').next().unwrap_or("").to_string();
                if !cfg.is_empty() && !touched.contains(&cfg) { touched.push(cfg); }
                continue;
            }
            if let Some(target) = ch.strip_prefix("!del ") {
                uci_delete_tolerant(s, target)?;
                let cfg = target.split('.').next().unwrap_or("").to_string();
                if !cfg.is_empty() && !touched.contains(&cfg) { touched.push(cfg); }
                continue;
            }
            if let Some(rest) = ch.strip_prefix("!zone ") {
                // "!zone <zonename> <option>=<value>" (stage 7,
                // whitelist-generated only): resolve the zone
                // section index by its name option in the firewall
                // UCI file; never guess @zone[0]/[1].
                let (zone, kv) = rest.split_once(' ')
                    .ok_or_else(|| "bad change".to_string())?;
                let (opt, val) = kv.split_once('=')
                    .ok_or_else(|| "bad change".to_string())?;
                let secs = uci_file(s, "firewall")
                    .ok_or("firewall config unreadable; refusing zone change")?;
                let idx = secs.iter().filter(|x| x.typ == "zone")
                    .position(|x| x.get("name") == Some(zone))
                    .ok_or_else(|| format!("firewall zone {zone:?} not found"))?;
                run_cmd(&s.uci, &["set", &format!("firewall.@zone[{idx}].{opt}={val}")])?;
                if !touched.contains(&"firewall".to_string()) {
                    touched.push("firewall".into());
                }
                continue;
            }
            if let Some(rest) = ch.strip_prefix("!addlist ") {
                let (key, _) = rest.split_once('=')
                    .ok_or_else(|| "bad change, want key=value".to_string())?;
                run_cmd(&s.uci, &["add_list", rest])?;
                let cfg = key.split('.').next().unwrap_or("").to_string();
                if !cfg.is_empty() && !touched.contains(&cfg) { touched.push(cfg); }
                continue;
            }
            let (key, val) = ch.split_once('=')
                .ok_or_else(|| "bad change, want key=value".to_string())?;
            if key == "network.lan.ipaddr" { expected_lan_ip = Some(val.to_string()); }
            run_cmd(&s.uci, &["set", ch])?;
            let cfg = key.split('.').next().unwrap_or("").to_string();
            if !cfg.is_empty() && !touched.contains(&cfg) { touched.push(cfg); }
        }
        for cfg in &touched { run_cmd(&s.uci, &["commit", cfg])?; }
        // Configs that may hold secrets are owner-only (D9).
        for cfg in ["network", "wireless"] {
            if touched.iter().any(|c| c == cfg) {
                let path = s.config_dir.join(cfg);
                if path.exists() {
                    fs::set_permissions(&path,
                        fs::Permissions::from_mode(0o600))
                        .map_err(|e| format!("chmod {cfg} 0600: {e}"))?;
                }
            }
        }
        reload_for(s, &touched)
    };
    if let Err(e) = do_apply() {
        return Err(apply_fail(s, format!("apply failed: {e}")));
    }
    let (mut ok, mut why) = health_ok_expected(expected_lan_ip.as_deref());
    if ok && touched.iter().any(|c| c == "wireless")
        && env::var("OWRT_CTRL_HEALTH_SIMULATE").is_err()
        && env::var("OWRT_CTRL_HEALTH_CMD").is_err() {
        if service_alive("hostapd") {
            why = format!("{why}; hostapd alive");
        } else {
            ok = false;
            why = format!("{why}; hostapd NOT running after wireless change");
        }
    }
    if ok && wan_changed {
        let (wan_ok, wan_why) = wan_address_check(s);
        why = format!("{why}; {wan_why}");
        ok = wan_ok;
    }
    if ok && warp_enabling {
        let peer = changes.iter()
            .find_map(|c| c.strip_prefix("network.warp_peer.public_key="));
        let (warp_ok, warp_why) = warp_handshake_check(apply_start_epoch, peer);
        why = format!("{why}; {warp_why}");
        ok = warp_ok;
    }
    if !ok {
        return Err(apply_fail(s,
            format!("health probe failed after apply ({why})")));
    }
    // Confirm window starts now, with the full timeout available.
    match uptime_now() {
        Some(now) => {
            pending.deadline_uptime = now + s.timeout_s as f64;
            pending.touched = touched.clone();
            if let Err(e) = write_pending(s, &pending) {
                return Err(apply_fail(s,
                    format!("refresh confirm window failed ({e})")));
            }
        }
        None => {
            return Err(apply_fail(s, "uptime unreadable after apply".into()));
        }
    }
    Ok(pending)
}

fn confirm(s: &Settings) -> Result<(), String> {
    let _guard = lock_state(s)?;
    let p = read_pending_strict(s)?.ok_or("no pending transaction")?;
    if pending_expired(&p) {
        return Err(apply_fail(s, "confirm window expired".into()));
    }
    fs::remove_file(s.pending_file()).map_err(|e| e.to_string())?;
    sync_dir(&s.state_dir)
}

fn rollback(s: &Settings) -> Result<PathBuf, String> {
    let _guard = lock_state(s)?;
    if read_pending_strict(s)?.is_none() {
        return Err("no pending transaction; use rollback-latest for explicit snapshot restore".into());
    }
    rollback_locked(s)
}
/// Explicit manual restore of the newest snapshot (no pending
/// required). Never used by watchdog/boot paths.
fn rollback_latest(s: &Settings) -> Result<PathBuf, String> {
    let _guard = lock_state(s)?;
    if read_pending_strict(s)?.is_some() { return rollback_locked(s); }
    let dir = latest_snapshot(s).ok_or("no snapshot")?;
    restore(s, &dir)?;
    for cfg in &s.configs { run_cmd(&s.uci, &["revert", cfg])?; }
    reload_services(s)?;
    Ok(dir)
}
/// Restore the pending snapshot, clear UCI deltas, reload, verify.
/// Requires pending: without one it errors instead of falling back
/// to the latest snapshot (which could undo a confirmed change).
/// On failure the pending file is kept for boot/manual retry.
/// Caller holds the state lock.
fn rollback_locked(s: &Settings) -> Result<PathBuf, String> {
    let p = read_pending_strict(s)?.ok_or("no pending transaction")?;
    let dir = p.snapshot.clone();
    restore(s, &dir)?;
    let mut errors = Vec::new();
    for cfg in &s.configs {
        if let Err(e) = run_cmd(&s.uci, &["revert", cfg]) {
            errors.push(format!("uci revert {cfg}: {e}"));
        }
    }
    // Reload only touched configs when known (B6): rolling back a
    // hostname change must not bounce WiFi.
    let reload_r = if p.touched.is_empty() {
        reload_services(s)
    } else {
        reload_for(s, &p.touched)
    };
    if let Err(e) = reload_r { errors.push(e); }
    let _ = health_ok();
    if !errors.is_empty() {
        return Err(format!(
            "rollback incomplete (pending kept): {}", errors.join("; ")));
    }
    fs::remove_file(s.pending_file())
        .map_err(|e| format!("remove pending after rollback: {e}"))?;
    sync_dir(&s.state_dir)?;
    Ok(dir)
}

/// Boot / service-start recovery. Pending from a previous boot
/// (boot_id changed), a legacy wall-clock pending, or an already
/// expired window rolls back immediately; a same-boot pending
/// still inside its window is left for the watchdog (caller may
/// respawn it with the returned token).
fn boot_recover(s: &Settings) -> Result<Option<String>, String> {
    let _guard = lock_state(s)?;
    // 0.4.1: clear a previous-boot upgrade marker first (same lock).
    // Failure here must not block pending rollback: log and continue.
    if let Err(e) = clear_stale_marker(s) {
        eprintln!("owrt-ctrl: upgrade marker check at boot: {e}");
    }
    // 0.9.2: same for the reboot marker. Failure (e.g. boot_id
    // unreadable, delete failed) is logged and must not block
    // pending rollback; the marker then keeps refusing writes.
    if let Err(e) = clear_stale_reboot_marker(s) {
        eprintln!("owrt-ctrl: reboot marker check at boot: {e}");
    }
    prune_backups(s, 3, None);
    let p = match read_pending_strict(s) {
        Ok(Some(p)) => p,
        Ok(None) => return Ok(None),
        Err(e) => return Err(format!("{e}; manual intervention needed")),
    };
    if pending_expired(&p) {
        rollback_locked(s)?;
        return Ok(None);
    }
    Ok(Some(p.token))
}

/// Watchdog body: wait until deadline; if the same token is still
/// pending (nobody confirmed), or health has gone bad, roll back.
/// Split out with an injectable clock step for tests: `wait` is called
/// with the seconds remaining; production sleeps, tests return at once
/// with an already-expired deadline.
fn watchdog<F: FnMut(u64)>(s: &Settings, token: &str, mut wait: F) -> Result<String, String> {
    // Single-instance guard per token (A8): a second watchdog for
    // the same transaction exits instead of double-rolling-back.
    let _wd_lock = {
        let _ = ensure_state_dir(s);
        let f = fs::OpenOptions::new().create(true).write(true).mode(0o600)
            .open(s.state_dir.join(".watchdog.lock")).ok();
        match f {
            Some(f) if unsafe { flock(f.as_raw_fd(), 2 | 4) } == 0 => Some(f),
            Some(_) => return Ok("another watchdog already running; exits".into()),
            None => None,
        }
    };
    let rollback_if_still_pending = |s: &Settings| -> Result<Option<PathBuf>, String> {
        // Retry with backoff (A1): a transient reload/uci failure
        // must not leave pending wedged with nobody retrying.
        let mut last_err = String::new();
        for attempt in 0..5 {
            if attempt > 0 { thread::sleep(Duration::from_secs(2 << attempt)); }
            let r = (|| -> Result<Option<PathBuf>, String> {
                let _guard = lock_state(s)?;
                match read_pending_strict(s)? {
                    Some(p) if p.token == token => {
                        // Re-check deadline under lock (A8): if the
                        // window was refreshed, do not roll back.
                        if !pending_expired(&p) && !p.legacy
                            && boot_id().map(|b| b == p.boot_id).unwrap_or(false) {
                            return Ok(None);
                        }
                        Ok(Some(rollback_locked(s)?))
                    }
                    _ => Ok(None),
                }
            })();
            match r {
                Ok(v) => return Ok(v),
                Err(e) => {
                    last_err = e;
                    eprintln!("owrt-ctrl: watchdog rollback attempt {}: {last_err}",
                        attempt + 1);
                }
            }
        }
        Err(format!("watchdog rollback failed after retries: {last_err}"))
    };
    loop {
        let p = match read_pending_strict(s) {
            Ok(Some(p)) if p.token == token => p,
            Ok(_) => return Ok("confirmed or superseded; watchdog exits".into()),
            Err(e) => return Err(e),
        };
        if pending_expired(&p) && (p.legacy || boot_id().map(|b| b != p.boot_id).unwrap_or(true)) {
            return match rollback_if_still_pending(s)? {
                Some(dir) => Ok(format!(
                    "reboot/legacy pending: rolled back to {}", dir.display())),
                None => Ok("confirmed or superseded; watchdog exits".into()),
            };
        }
        let now = uptime_now().unwrap_or(f64::MAX);
        if now >= p.deadline_uptime {
            return match rollback_if_still_pending(s)? {
                Some(dir) => Ok(format!("timeout: rolled back to {}", dir.display())),
                None => Ok("confirmed or superseded; watchdog exits".into()),
            };
        }
        let (ok, why) = health_ok();
        if !ok {
            // Health-triggered rollback bypasses the deadline
            // re-check by expiring the pending first is wrong; use
            // direct locked rollback for this branch.
            let r = (|| -> Result<Option<PathBuf>, String> {
                let _guard = lock_state(s)?;
                match read_pending_strict(s)? {
                    Some(p) if p.token == token => Ok(Some(rollback_locked(s)?)),
                    _ => Ok(None),
                }
            })();
            return match r? {
                Some(dir) => Ok(format!(
                    "health failed ({why}): rolled back to {}", dir.display())),
                None => Ok("confirmed or superseded; watchdog exits".into()),
            };
        }
        wait(seconds_left(p.deadline_uptime, now).min(5).max(1));
    }
}

fn spawn_watchdog(token: &str) -> Result<(), String> {
    if env::var("OWRT_CTRL_NO_WATCHDOG").as_deref() == Ok("1") { return Ok(()); }
    let exe = env::current_exe().map_err(|e| e.to_string())?;
    // Token via env, not argv (/proc cmdline visible) (A9).
    Command::new(exe).arg("watchdog")
        .env("OWRT_CTRL_WATCHDOG_TOKEN", token)
        .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
        .spawn().map_err(|e| format!("spawn watchdog: {e}"))?;
    Ok(())
}

fn health_ok_cached() -> (bool, String) {
    static CACHE: Mutex<Option<(std::time::Instant, bool, String)>> =
        Mutex::new(None);
    {
        let cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((at, ok, why)) = &*cache {
            if at.elapsed() < Duration::from_secs(2) {
                return (*ok, why.clone());
            }
        }
    }
    let r = health_ok();
    let mut cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    *cache = Some((std::time::Instant::now(), r.0, r.1.clone()));
    r
}
fn status_json(s: &Settings) -> String {
    let (ok, why) = health_ok_cached();
    let pending = match read_pending(s) {
        Some(p) => format!(
            "{{\"snapshot\":\"{}\",\"deadline_uptime\":{},\"seconds_left\":{}}}",
            esc(&p.snapshot.display().to_string()), p.deadline_uptime,
            uptime_now().map(|n| seconds_left(p.deadline_uptime, n)).unwrap_or(0)),
        None => "null".to_string(),
    };
    let boot_error = BOOT_ERROR.lock().ok()
        .and_then(|g| g.clone());
    format!("{{\"service\":\"owrt-ctrl\",\"stage\":9,\"version\":\"0.9.2\",\"healthy\":{},\"health\":\"{}\",\"pending\":{},\"boot_error\":{},\"upgrade\":{}}}",
        ok, esc(&why), pending, jstr(boot_error.as_deref()),
        upgrade_json(s))
}

// ---------- stage 2: read-only system stats (/proc + df) ----------
// Parsers take text so unit tests use fixed samples, not real files.
// Anything unreadable/unparseable becomes null in JSON, never a panic.
fn parse_uptime(text: &str) -> Option<f64> {
    let v: f64 = text.split_whitespace().next()?.parse().ok()?;
    if v.is_finite() && v >= 0.0 { Some(v) } else { None }
}
fn parse_loadavg(text: &str) -> Option<[f64; 3]> {
    let mut it = text.split_whitespace();
    let v = [it.next()?.parse().ok()?, it.next()?.parse().ok()?,
             it.next()?.parse().ok()?];
    if v.iter().all(|x: &f64| x.is_finite() && *x >= 0.0) { Some(v) }
    else { None }
}
/// Returns (MemTotal, MemFree, MemAvailable) in kB; each may be None.
fn parse_meminfo(text: &str) -> (Option<u64>, Option<u64>, Option<u64>) {
    let (mut total, mut free, mut avail) = (None, None, None);
    for line in text.lines() {
        let mut it = line.split_whitespace();
        let (key, val) = (it.next().unwrap_or(""), it.next().and_then(|v| v.parse().ok()));
        match key {
            "MemTotal:" => total = val,
            "MemFree:" => free = val,
            "MemAvailable:" => avail = val,
            _ => {}
        }
    }
    (total, free, avail)
}
/// /proc/net/dev rows: (interface, rx_bytes, tx_bytes). Header lines and
/// malformed rows are skipped.
fn parse_net_dev(text: &str) -> Vec<(String, u64, u64)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let Some((name, rest)) = line.split_once(':') else { continue };
        let name = name.trim();
        if name.is_empty() || name.contains(char::is_whitespace) { continue; }
        let f: Vec<&str> = rest.split_whitespace().collect();
        // Columns: rx bytes packets errs drop fifo frame compressed multicast,
        // then tx bytes as column 9 (index 8).
        if f.len() < 9 { continue; }
        if let (Ok(rx), Ok(tx)) = (f[0].parse(), f[8].parse()) {
            out.push((name.to_string(), rx, tx));
        }
    }
    out
}
/// `df -k /` last data line -> (total_kb, used_kb, available_kb, mount).
fn parse_df(text: &str) -> Option<(u64, u64, u64, String)> {
    let line = text.lines().filter(|l| !l.trim().is_empty()).last()?;
    let f: Vec<&str> = line.split_whitespace().collect();
    if f.len() < 6 { return None; }
    // Mount point may contain spaces: take the remainder (H4).
    Some((f[1].parse().ok()?, f[2].parse().ok()?, f[3].parse().ok()?,
          f[5..].join(" ")))
}

fn proc_text(name: &str) -> Option<String> {
    let dir = env::var("OWRT_CTRL_PROC_DIR").unwrap_or_else(|_| "/proc".into());
    fs::read_to_string(Path::new(&dir).join(name)).ok()
}
fn disk_stats() -> Option<(u64, u64, u64, String)> {
    let cmd = env::var("OWRT_CTRL_DF_CMD").unwrap_or_else(|_| "df -k /".into());
    let parts: Vec<&str> = cmd.split_whitespace().collect();
    if parts.is_empty() { return None; }
    let cap = run_capture_timeout(parts[0], &parts[1..],
        Duration::from_secs(3)).ok()?;
    if !cap.success { return None; }
    parse_df(&cap.stdout)
}
fn jnum<T: std::fmt::Display>(v: Option<T>) -> String {
    v.map(|x| x.to_string()).unwrap_or_else(|| "null".into())
}

fn system_json(s: &Settings) -> String {
    let uptime = proc_text("uptime").and_then(|t| parse_uptime(&t));
    let load = proc_text("loadavg").and_then(|t| parse_loadavg(&t));
    let load_json = match load {
        Some([a, b, c]) => format!("[{a},{b},{c}]"),
        None => "null".into(),
    };
    let (mt, mf, ma) = proc_text("meminfo")
        .map(|t| parse_meminfo(&t)).unwrap_or((None, None, None));
    let disk_json = match disk_stats() {
        Some((t, u, a, mount)) => format!(
            "{{\"mount\":\"{}\",\"total_kb\":{t},\"used_kb\":{u},\"available_kb\":{a}}}",
            esc(&mount)),
        None => "null".into(),
    };
    let ifaces = proc_text("net/dev").map(|t| parse_net_dev(&t)).unwrap_or_default();
    let ifaces_json = ifaces.iter()
        .map(|(n, rx, tx)| format!(
            "{{\"name\":\"{}\",\"rx_bytes\":{rx},\"tx_bytes\":{tx}}}", esc(n)))
        .collect::<Vec<_>>().join(",");
    let (ok, why) = health_ok_cached();
    let pending = match read_pending(s) {
        Some(p) => format!(
            "{{\"snapshot\":\"{}\",\"deadline_uptime\":{},\"seconds_left\":{}}}",
            esc(&p.snapshot.display().to_string()), p.deadline_uptime,
            uptime_now().map(|n| seconds_left(p.deadline_uptime, n)).unwrap_or(0)),
        None => "null".to_string(),
    };
    format!(
        "{{\"service\":\"owrt-ctrl\",\"stage\":9,\"version\":\"0.9.2\",\"uptime_seconds\":{},\
         \"loadavg\":{load_json},\
         \"memory\":{{\"total_kb\":{},\"free_kb\":{},\"available_kb\":{}}},\
         \"disk\":{disk_json},\"interfaces\":[{ifaces_json}],\
         \"healthy\":{ok},\"health\":\"{}\",\"pending\":{pending},\
         \"upgrade\":{}}}",
        jnum(uptime), jnum(mt), jnum(mf), jnum(ma), esc(&why), upgrade_json(s))
}


// ---------- stage 5: read-only full coverage ----------
// Parsers take text (unit-testable); file/command sources degrade
// to available:false / empty instead of erroring. UCI stays the
// only config source; nothing here writes. Secret options
// (key/psk/password/...) are never emitted, only key_present.
#[derive(Debug, Clone, PartialEq)]
struct UciSection {
    typ: String,
    name: Option<String>,
    options: Vec<(String, String)>,
    lists: Vec<(String, String)>,
}
impl UciSection {
    fn get(&self, key: &str) -> Option<&str> {
        // libuci: last duplicate option wins (H1).
        self.options.iter().rev().find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
    fn list(&self, key: &str) -> Vec<&str> {
        // Merge list entries and a plain option form (H1): firewall
        // zone network / wan dns may be either.
        let mut v: Vec<&str> = self.lists.iter()
            .filter(|(k, _)| k == key).map(|(_, v)| v.as_str()).collect();
        if v.is_empty() {
            if let Some(o) = self.get(key) {
                v = o.split_whitespace().collect();
            }
        }
        v
    }
    fn has_secret(&self) -> bool {
        self.options.iter().any(|(k, v)| is_secret_key(k) && !v.is_empty())
    }
}
fn is_secret_key(k: &str) -> bool {
    let lk = k.to_ascii_lowercase();
    ["key", "psk", "password", "passwd", "passphrase", "secret",
     "token", "auth", "credential", "pin"]
        .iter().any(|w| lk.contains(w))
}
/// Tokenize one UCI line honoring single/double quotes and escapes.
fn uci_tokens(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut chars = line.chars().peekable();
    let mut started = false;
    while let Some(c) = chars.next() {
        match quote {
            Some(q) => {
                if c == '\\' {
                    if let Some(n) = chars.next() { cur.push(n); }
                } else if c == q { quote = None; } else { cur.push(c); }
            }
            None => match c {
                '\'' | '"' => { quote = Some(c); started = true; }
                '#' if !started => break,
                c if c.is_whitespace() => {
                    if started || !cur.is_empty() { out.push(std::mem::take(&mut cur)); started = false; }
                }
                '\\' => { if let Some(n) = chars.next() { cur.push(n); started = true; } }
                c => { cur.push(c); started = true; }
            },
        }
    }
    if started || !cur.is_empty() { out.push(cur); }
    out
}
fn parse_uci(text: &str) -> Vec<UciSection> {
    let mut out: Vec<UciSection> = Vec::new();
    for line in text.lines() {
        let t = uci_tokens(line.trim());
        if t.is_empty() { continue; }
        match t[0].as_str() {
            "config" if t.len() >= 2 => out.push(UciSection {
                typ: t[1].clone(),
                name: t.get(2).cloned(),
                options: Vec::new(), lists: Vec::new(),
            }),
            "option" if t.len() >= 3 => {
                if let Some(sec) = out.last_mut() {
                    sec.options.push((t[1].clone(), t[2..].join(" ")));
                }
            }
            "list" if t.len() >= 3 => {
                if let Some(sec) = out.last_mut() {
                    sec.lists.push((t[1].clone(), t[2..].join(" ")));
                }
            }
            _ => {}
        }
    }
    out
}
fn uci_file(s: &Settings, config: &str) -> Option<Vec<UciSection>> {
    fs::read_to_string(s.config_dir.join(config)).ok().map(|t| parse_uci(&t))
}
fn jstr(v: Option<&str>) -> String {
    v.map(|x| format!("\"{}\"", esc(x))).unwrap_or_else(|| "null".into())
}
fn jbool_opt(v: Option<&str>) -> String {
    match v { Some("1") | Some("true") | Some("yes") | Some("on") => "true".into(),
              Some(_) => "false".into(), None => "null".into() }
}
fn jlist(vals: Vec<&str>) -> String {
    format!("[{}]", vals.iter().map(|v| format!("\"{}\"", esc(v)))
        .collect::<Vec<_>>().join(","))
}
/// Whitelisted options of a section as JSON fields (secrets excluded).
fn fields_json(sec: &UciSection, keys: &[&str]) -> String {
    keys.iter().filter(|k| !is_secret_key(k))
        .map(|k| format!("\"{k}\":{}", jstr(sec.get(k))))
        .collect::<Vec<_>>().join(",")
}

#[derive(Debug, Clone, PartialEq)]
struct Lease { expiry: u64, mac: String, ip: String, hostname: String }
fn parse_leases(text: &str) -> Vec<Lease> {
    text.lines().filter_map(|line| {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 4 { return None; }
        Some(Lease { expiry: f[0].parse().ok()?, mac: f[1].into(),
                     ip: f[2].into(),
                     hostname: if f[3] == "*" { String::new() } else { f[3].into() } })
    }).collect()
}

/// Default gateway from `ip route` text or /proc/net/route text.
fn parse_default_gateway(text: &str) -> Option<String> {
    let mut best: Option<(u32, String)> = None;
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.first() == Some(&"default") {
            if let Some(pos) = f.iter().position(|x| *x == "via") {
                if let Some(gw) = f.get(pos + 1) {
                    let metric = f.iter().position(|x| *x == "metric")
                        .and_then(|i| f.get(i + 1))
                        .and_then(|v| v.parse().ok()).unwrap_or(0);
                    if best.as_ref().map(|(m, _)| metric < *m).unwrap_or(true) {
                        best = Some((metric, gw.to_string()));
                    }
                }
            }
        }
        if f.len() >= 3 && f[1] == "00000000" && f[2] != "00000000" {
            if let Ok(v) = u32::from_str_radix(f[2], 16) {
                let b = v.to_le_bytes();
                let metric: u32 = f.get(6).and_then(|x| x.parse().ok())
                    .unwrap_or(0);
                let gw = format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]);
                if best.as_ref().map(|(m, _)| metric < *m).unwrap_or(true) {
                    best = Some((metric, gw));
                }
            }
        }
    }
    best.map(|(_, gw)| gw)
}

#[derive(Debug, Clone, PartialEq)]
struct Station { mac: String, signal_dbm: Option<i64>,
                 rx_mbit: Option<f64>, tx_mbit: Option<f64>,
                 connected_seconds: Option<u64> }
fn parse_stations(text: &str) -> Vec<Station> {
    let mut out: Vec<Station> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("Station ") {
            if let Some(mac) = rest.split_whitespace().next() {
                out.push(Station { mac: mac.into(), signal_dbm: None,
                    rx_mbit: None, tx_mbit: None, connected_seconds: None });
            }
            continue;
        }
        let Some(st) = out.last_mut() else { continue };
        if let Some((k, v)) = line.split_once(':') {
            let v = v.trim();
            match k.trim() {
                "signal" => st.signal_dbm =
                    v.split_whitespace().next().and_then(|x| x.parse().ok()),
                "rx bitrate" => st.rx_mbit = v.split_whitespace().next()
                    .and_then(|x| x.parse::<f64>().ok())
                    .filter(|x| x.is_finite()),
                "tx bitrate" => st.tx_mbit = v.split_whitespace().next()
                    .and_then(|x| x.parse::<f64>().ok())
                    .filter(|x| x.is_finite()),
                "connected time" => st.connected_seconds =
                    v.split_whitespace().next().and_then(|x| x.parse().ok()),
                _ => {}
            }
        }
    }
    out
}

fn redact_log_line(line: &str) -> String {
    // Mask key=value, key: value, "key":"value", Bearer tokens and
    // long base64 key material (H5). Values with spaces: mask to
    // end of line for password-style keys.
    let lower = line.to_ascii_lowercase();
    for pat in ["password", "passwd", "passphrase", "private_key",
                "preshared_key", "secret", "token", "psk", "api_key",
                "auth_secret", "key"] {
        if let Some(pos) = lower.find(pat) {
            let rest = &line[pos + pat.len()..];
            let sep = rest.len() - rest.trim_start_matches(
                ['"', '\'', ' ', '=', ':', '\t']).len();
            if sep > 0 || rest.starts_with(['=', ':']) {
                return format!("{}{}***", &line[..pos + pat.len()],
                    &rest[..sep]).chars().take(512).collect();
            }
        }
    }
    if let Some(pos) = lower.find("bearer ") {
        return format!("{}Bearer ***", &line[..pos])
            .chars().take(512).collect();
    }
    if let Some(pos) = lower.find("authorization") {
        return format!("{}***", &line[..pos + "authorization".len()])
            .chars().take(512).collect();
    }
    // Bare 44-char base64 WireGuard key material.
    let mut out = String::with_capacity(line.len());
    for tok in line.split_inclusive(char::is_whitespace) {
        let t = tok.trim();
        if t.len() == 44 && t.ends_with('=')
            && t.bytes().all(|b| b.is_ascii_alphanumeric()
                || matches!(b, b'+' | b'/' | b'=')) {
            out.push_str("***");
            if tok.ends_with(char::is_whitespace) { out.push(' '); }
        } else { out.push_str(tok); }
    }
    out.chars().take(512).collect()
}
fn parse_logs(text: &str, limit: usize) -> Vec<String> {
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    let start = lines.len().saturating_sub(limit);
    lines[start..].iter().map(|l| redact_log_line(l)).collect()
}

fn run_env_cmd(var: &str, default: &str) -> Option<String> {
    let cmd = env::var(var).unwrap_or_else(|_| default.into());
    let parts: Vec<&str> = cmd.split_whitespace().collect();
    if parts.is_empty() { return None; }
    let cap = run_capture_timeout(parts[0], &parts[1..], Duration::from_secs(3)).ok()?;
    if cap.success { Some(cap.stdout) } else { None }
}

fn stale_flag(s: &Settings) -> bool {
    // Read-only views during a pending transaction may show a mix;
    // label them stale instead of pretending consistency (C2/H2).
    read_pending(s).is_some()
}
fn net_json(s: &Settings) -> String {
    let secs = uci_file(s, "network");
    let ifaces = secs.as_ref().map(|all| all.iter()
        .filter(|x| x.typ == "interface")
        .map(|x| format!(
            "{{\"name\":{},\"proto\":{},\"device\":{},\"ipaddr\":{},\"netmask\":{},\"gateway\":{},\"dns\":{},\"disabled\":{},\"private_key_present\":{}}}",
            jstr(x.name.as_deref()), jstr(x.get("proto")), jstr(x.get("device")),
            jstr(x.get("ipaddr")), jstr(x.get("netmask")), jstr(x.get("gateway")),
            jlist(x.list("dns")), jbool_opt(x.get("disabled")), x.has_secret()))
        .collect::<Vec<_>>().join(",")).unwrap_or_default();
    let gateway = proc_text("net/route").and_then(|t| parse_default_gateway(&t));
    let counters = proc_text("net/dev").map(|t| parse_net_dev(&t)).unwrap_or_default();
    let counters_json = counters.iter()
        .map(|(n, rx, tx)| format!(
            "{{\"name\":\"{}\",\"rx_bytes\":{rx},\"tx_bytes\":{tx}}}", esc(n)))
        .collect::<Vec<_>>().join(",");
    format!("{{\"service\":\"owrt-ctrl\",\"stage\":9,\"available\":{},\"stale\":{},\"interfaces\":[{ifaces}],\"default_gateway\":{},\"counters\":[{counters_json}]}}",
        secs.is_some(), stale_flag(s), jstr(gateway.as_deref()))
}

fn wifi_json(s: &Settings) -> String {
    let secs = uci_file(s, "wireless");
    let devices = secs.as_ref().map(|all| all.iter()
        .filter(|x| x.typ == "wifi-device")
        .map(|x| format!("{{\"name\":{},\"type\":{},\"channel\":{},\"htmode\":{},\"txpower\":{},\"country\":{},\"disabled\":{}}}",
            jstr(x.name.as_deref()), jstr(x.get("type")), jstr(x.get("channel")),
            jstr(x.get("htmode")), jstr(x.get("txpower")), jstr(x.get("country")),
            jbool_opt(x.get("disabled"))))
        .collect::<Vec<_>>().join(",")).unwrap_or_default();
    let ifaces = secs.as_ref().map(|all| all.iter()
        .filter(|x| x.typ == "wifi-iface")
        .map(|x| format!("{{\"device\":{},\"network\":{},\"mode\":{},\"ssid\":{},\"encryption\":{},\"key_present\":{},\"disabled\":{},\"hidden\":{}}}",
            jstr(x.get("device")), jstr(x.get("network")), jstr(x.get("mode")),
            jstr(x.get("ssid")), jstr(x.get("encryption")), x.has_secret(),
            jbool_opt(x.get("disabled")), jbool_opt(x.get("hidden"))))
        .collect::<Vec<_>>().join(",")).unwrap_or_default();
    // Stage 7 fix: scan every wlan* interface (TR3000 has two
    // radios), not just wlan0. OWRT_CTRL_IW_CMD overrides with a
    // single command (tests); empty value skips stations.
    let mut stations: Vec<(String, Station)> = Vec::new();
    let mut stations_available = false;
    if let Ok(cmd) = env::var("OWRT_CTRL_IW_CMD") {
        if let Some(text) = run_env_cmd("OWRT_CTRL_IW_CMD", "") {
            stations_available = true;
            stations = parse_stations(&text).into_iter()
                .map(|st| ("wlan0".to_string(), st)).collect();
        }
        let _ = cmd;
    } else {
        let ifaces: Vec<String> = proc_text("net/dev")
            .map(|t| parse_net_dev(&t)).unwrap_or_default()
            .into_iter().map(|(n, _, _)| n)
            .filter(|n| n.starts_with("wlan")).collect();
        for iface in ifaces {
            let cmd = format!("iw dev {iface} station dump");
            let parts: Vec<&str> = cmd.split_whitespace().collect();
            if let Ok(cap) = run_capture_timeout(parts[0], &parts[1..],
                    Duration::from_secs(3)) {
                if cap.success {
                    stations_available = true;
                    stations.extend(parse_stations(&cap.stdout)
                        .into_iter().map(|st| (iface.clone(), st)));
                }
            }
        }
    }
    let stations_json = stations.iter().map(|(iface, st)| format!(
        "{{\"mac\":\"{}\",\"iface\":\"{}\",\"signal_dbm\":{},\"rx_mbit\":{},\"tx_mbit\":{},\"connected_seconds\":{}}}",
        esc(&st.mac), esc(iface), jnum(st.signal_dbm), jnum(st.rx_mbit),
        jnum(st.tx_mbit), jnum(st.connected_seconds)))
        .collect::<Vec<_>>().join(",");
    format!("{{\"service\":\"owrt-ctrl\",\"stage\":9,\"available\":{},\"stale\":{},\"devices\":[{devices}],\"interfaces\":[{ifaces}],\"stations_available\":{},\"stations\":[{stations_json}]}}",
        secs.is_some(), stale_flag(s), stations_available)
}

fn dhcp_json(s: &Settings) -> String {
    let secs = uci_file(s, "dhcp");
    let pools = secs.as_ref().map(|all| all.iter()
        .filter(|x| x.typ == "dhcp")
        .map(|x| format!("{{\"name\":{},\"interface\":{},\"start\":{},\"limit\":{},\"leasetime\":{},\"ignore\":{}}}",
            jstr(x.name.as_deref()), jstr(x.get("interface")), jstr(x.get("start")),
            jstr(x.get("limit")), jstr(x.get("leasetime")), jbool_opt(x.get("ignore"))))
        .collect::<Vec<_>>().join(",")).unwrap_or_default();
    let hosts = secs.as_ref().map(|all| all.iter()
        .filter(|x| x.typ == "host")
        .map(|x| format!("{{\"name\":{},\"mac\":{},\"ip\":{}}}",
            jstr(x.get("name").or(x.name.as_deref())), jstr(x.get("mac")),
            jstr(x.get("ip"))))
        .collect::<Vec<_>>().join(",")).unwrap_or_default();
    let leases_path = env::var("OWRT_CTRL_LEASES_FILE")
        .unwrap_or_else(|_| "/tmp/dhcp.leases".into());
    let leases_text = fs::read_to_string(&leases_path).ok();
    // Stage 7 fix: drop expired leases (expiry 0 = infinite).
    let now = now_epoch();
    let leases: Vec<Lease> = leases_text.as_deref().map(parse_leases)
        .unwrap_or_default().into_iter()
        .filter(|l| l.expiry == 0 || l.expiry > now).take(256).collect();
    let leases_json = leases.iter().map(|l| format!(
        "{{\"expiry\":{},\"mac\":\"{}\",\"ip\":\"{}\",\"hostname\":\"{}\"}}",
        l.expiry, esc(&l.mac), esc(&l.ip), esc(&l.hostname)))
        .collect::<Vec<_>>().join(",");
    format!("{{\"service\":\"owrt-ctrl\",\"stage\":9,\"available\":{},\"stale\":{},\"pools\":[{pools}],\"static_hosts\":[{hosts}],\"leases_available\":{},\"leases\":[{leases_json}]}}",
        secs.is_some(), stale_flag(s), leases_text.is_some())
}

fn firewall_json(s: &Settings) -> String {
    let secs = uci_file(s, "firewall");
    let pick = |typ: &str, keys: &[&str]| -> String {
        secs.as_ref().map(|all| all.iter().filter(|x| x.typ == typ)
            .map(|x| if keys.contains(&"name") {
                    format!("{{{}}}", fields_json(x, keys))
                } else {
                    format!("{{\"name\":{}, {}}}", jstr(x.name.as_deref()),
                            fields_json(x, keys))
                })
            .collect::<Vec<_>>().join(",")).unwrap_or_default()
    };
    format!("{{\"service\":\"owrt-ctrl\",\"stage\":9,\"available\":{},\"stale\":{},\"defaults\":[{}],\"zones\":[{}],\"forwardings\":[{}],\"rules\":[{}],\"redirects\":[{}]}}",
        secs.is_some(), stale_flag(s),
        pick("defaults", &["input", "output", "forward", "syn_flood"]),
        // Stage 7 fix: zones also emit their network list.
        secs.as_ref().map(|all| all.iter().filter(|x| x.typ == "zone")
            .map(|x| format!("{{{},\"network\":{}}}",
                fields_json(x, &["name", "input", "output", "forward", "masq", "mtu_fix"]),
                jlist(x.list("network"))))
            .collect::<Vec<_>>().join(",")).unwrap_or_default(),
        pick("forwarding", &["src", "dest"]),
        pick("rule", &["name", "src", "dest", "proto", "dest_port", "target", "enabled"]),
        pick("redirect", &["name", "src", "src_dport", "dest", "dest_ip", "dest_port", "proto", "target", "enabled"]))
}

/// Stage 7 fix: ?limit=1..500 (default 100) and ?filter=text
/// (case-insensitive substring, max 64 chars) on /api/logs.
fn logs_json_query(query: &str) -> String {
    let mut limit = 100usize;
    let mut filter = String::new();
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        if let Some((k, v)) = pair.split_once('=') {
            match k {
                "limit" => if let Ok(n) = url_decode(v).unwrap_or_default().parse::<usize>() {
                    limit = n.clamp(1, 500);
                },
                "filter" => filter = url_decode(v).unwrap_or_default()
                    .chars().take(64).collect(),
                _ => {}
            }
        }
    }
    let fetch = if filter.is_empty() { limit } else { limit.saturating_mul(5).min(2500) };
    let default_cmd = format!("logread -l {fetch}");
    let text = run_env_cmd("OWRT_CTRL_LOG_CMD", &default_cmd);
    let mut lines = text.as_deref().map(|t| parse_logs(t, fetch)).unwrap_or_default();
    if !filter.is_empty() {
        let f = filter.to_ascii_lowercase();
        lines.retain(|l| l.to_ascii_lowercase().contains(&f));
        let start = lines.len().saturating_sub(limit);
        lines = lines.split_off(start);
    }
    let lines_json = lines.iter()
        .map(|l| format!("\"{}\"", esc(l))).collect::<Vec<_>>().join(",");
    format!("{{\"service\":\"owrt-ctrl\",\"stage\":9,\"available\":{},\"limit\":{},\"lines\":[{lines_json}]}}",
        text.is_some(), limit)
}
fn logs_json() -> String { logs_json_query("") }

// ---------- stage 3: controlled writes (whitelist + token) ----------
// The only fields the HTTP API may change. Validation runs before any
// snapshot/pending exists, so a rejected request changes nothing.
// Accepted writes still go through apply() (snapshot -> health probe
// -> 60s confirm -> auto-rollback); there is no direct-write path.
fn validate_hostname(v: &str) -> Result<(), String> {
    if v.is_empty() || v.len() > 63 {
        return Err("hostname must be 1-63 characters".into());
    }
    if !v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return Err("hostname may only contain letters, digits and '-'".into());
    }
    if v.starts_with('-') || v.ends_with('-') {
        return Err("hostname must not start or end with '-'".into());
    }
    if v.bytes().all(|b| b.is_ascii_digit()) {
        return Err("hostname must not be all numeric".into());
    }
    Ok(())
}
fn validate_lan_ip(v: &str) -> Result<(), String> {
    let ip: std::net::Ipv4Addr = v.parse()
        .map_err(|_| format!("lan_ip {v:?} is not a valid IPv4 address"))?;
    if !ip.is_private() {
        return Err(format!("lan_ip {v} must be a private address"));
    }
    Ok(())
}
/// Joint ip+mask check: not network/broadcast for the actual mask
/// (C5). Returns (network, broadcast) as u32.
fn subnet_bounds(ip: std::net::Ipv4Addr, mask: std::net::Ipv4Addr)
    -> (u32, u32) {
    let net = u32::from(ip) & u32::from(mask);
    (net, net | !u32::from(mask))
}
fn check_host_in_subnet(ip: std::net::Ipv4Addr, mask: std::net::Ipv4Addr,
    what: &str) -> Result<(), String> {
    let (net, bcast) = subnet_bounds(ip, mask);
    let v = u32::from(ip);
    if v == net || v == bcast {
        return Err(format!("{what} {ip} is the network/broadcast address"));
    }
    Ok(())
}
fn subnets_overlap(a_ip: std::net::Ipv4Addr, a_mask: std::net::Ipv4Addr,
    b_ip: std::net::Ipv4Addr, b_mask: std::net::Ipv4Addr) -> bool {
    let (a_net, a_bc) = subnet_bounds(a_ip, a_mask);
    let (b_net, b_bc) = subnet_bounds(b_ip, b_mask);
    a_net <= b_bc && b_net <= a_bc
}
fn validate_ssid(v: &str) -> Result<(), String> {
    if v.is_empty() || v.len() > 32 {
        return Err("ssid must be 1-32 bytes".into());
    }
    if v.chars().any(|c| c.is_control()) {
        return Err("ssid must not contain control characters".into());
    }
    Ok(())
}
const APPLY_ALLOWED: &str = "hostname, lan_ip, lan_netmask, ssid, timezone, \
    ntp_server, wifi_device=0|1, wifi_channel, wifi_txpower, wifi_encryption, wifi_key, \
    dhcp_start, dhcp_limit, dhcp_leasetime, wan_proto=dhcp, \
    zone_{lan,wan}_{input,output,forward}, \
    lease_name+lease_mac+lease_ip (group), \
    wan_ip+wan_netmask+wan_gateway[+wan_dns] (static group), \
    wan_username+wan_password (pppoe group), \
    fwd_name+fwd_src_dport+fwd_dest_ip+fwd_dest_port+fwd_proto (group), fwd_delete, \
    warp_enabled=0|1, warp_peer_pubkey+warp_endpoint+warp_address4 \
    [+warp_address6+warp_reserved+warp_mtu+warp_dns+warp_private_key] (warp group)";

fn validate_zonename(v: &str) -> Result<(), String> {
    if v.is_empty() || v.len() > 64 {
        return Err("timezone must be 1-64 characters".into());
    }
    let parts: Vec<&str> = v.split('/').collect();
    if parts.len() > 3 || parts.iter().any(|p| p.is_empty()
        || !p.bytes().all(|b| b.is_ascii_alphanumeric()
            || matches!(b, b'_' | b'-' | b'+'))) {
        return Err(format!("timezone {v:?} is not a zonename like Asia/Shanghai"));
    }
    Ok(())
}
/// zonename -> POSIX TZ string (the value OpenWrt puts in
/// system.@system[0].timezone and /etc/TZ; same values as the
/// official zoneinfo mapping, DST rules included). Writing only
/// zonename leaves the old POSIX value in place, so the pair must
/// always be set together. Unknown zonenames are rejected before
/// any transaction starts: a half-applied pair (new zonename, old
/// POSIX) is exactly the bug this fixes, and guessing an offset
/// could silently shift the clock. Zones not listed are rejected;
/// pick the nearest listed zonename (no second web UI exists).
const TIMEZONES: &[(&str, &str)] = &[
    ("UTC", "UTC0"), ("Etc/UTC", "UTC0"), ("GMT", "GMT0"),
    ("Etc/GMT", "GMT0"),
    // Asia
    ("Asia/Shanghai", "CST-8"), ("Asia/Chongqing", "CST-8"),
    ("Asia/Harbin", "CST-8"), ("Asia/Taipei", "CST-8"),
    ("Asia/Macau", "CST-8"), ("Asia/Hong_Kong", "HKT-8"),
    ("Asia/Tokyo", "JST-9"), ("Asia/Seoul", "KST-9"),
    ("Asia/Singapore", "SGT-8"), ("Asia/Kuala_Lumpur", "MYT-8"),
    ("Asia/Manila", "PHT-8"), ("Asia/Jakarta", "WIB-7"),
    ("Asia/Bangkok", "ICT-7"), ("Asia/Ho_Chi_Minh", "ICT-7"),
    ("Asia/Kolkata", "IST-5:30"), ("Asia/Colombo", "IST-5:30"),
    ("Asia/Kathmandu", "NPT-5:45"), ("Asia/Dhaka", "BST-6"),
    ("Asia/Karachi", "PKT-5"), ("Asia/Dubai", "GST-4"),
    ("Asia/Tehran", "<+0330>-3:30"),
    ("Asia/Jerusalem", "IST-2IDT,M3.4.4/2,M10.5.0"),
    ("Asia/Istanbul", "TRT-3"), ("Europe/Istanbul", "TRT-3"),
    // Europe
    ("Europe/London", "GMT0BST,M3.5.0/1,M10.5.0"),
    ("Europe/Dublin", "IST-1GMT0,M10.5.0,M3.5.0/1"),
    ("Europe/Paris", "CET-1CEST,M3.5.0,M10.5.0/3"),
    ("Europe/Berlin", "CET-1CEST,M3.5.0,M10.5.0/3"),
    ("Europe/Madrid", "CET-1CEST,M3.5.0,M10.5.0/3"),
    ("Europe/Rome", "CET-1CEST,M3.5.0,M10.5.0/3"),
    ("Europe/Amsterdam", "CET-1CEST,M3.5.0,M10.5.0/3"),
    ("Europe/Brussels", "CET-1CEST,M3.5.0,M10.5.0/3"),
    ("Europe/Vienna", "CET-1CEST,M3.5.0,M10.5.0/3"),
    ("Europe/Warsaw", "CET-1CEST,M3.5.0,M10.5.0/3"),
    ("Europe/Prague", "CET-1CEST,M3.5.0,M10.5.0/3"),
    ("Europe/Stockholm", "CET-1CEST,M3.5.0,M10.5.0/3"),
    ("Europe/Oslo", "CET-1CEST,M3.5.0,M10.5.0/3"),
    ("Europe/Copenhagen", "CET-1CEST,M3.5.0,M10.5.0/3"),
    ("Europe/Zurich", "CET-1CEST,M3.5.0,M10.5.0/3"),
    ("Europe/Athens", "EET-2EEST,M3.5.0/3,M10.5.0/4"),
    ("Europe/Helsinki", "EET-2EEST,M3.5.0/3,M10.5.0/4"),
    ("Europe/Bucharest", "EET-2EEST,M3.5.0/3,M10.5.0/4"),
    ("Europe/Kyiv", "EET-2EEST,M3.5.0/3,M10.5.0/4"),
    ("Europe/Kiev", "EET-2EEST,M3.5.0/3,M10.5.0/4"),
    ("Europe/Moscow", "MSK-3"),
    // Americas
    ("America/New_York", "EST5EDT,M3.2.0,M11.1.0"),
    ("America/Toronto", "EST5EDT,M3.2.0,M11.1.0"),
    ("America/Chicago", "CST6CDT,M3.2.0,M11.1.0"),
    ("America/Denver", "MST7MDT,M3.2.0,M11.1.0"),
    ("America/Phoenix", "MST7"),
    ("America/Los_Angeles", "PST8PDT,M3.2.0,M11.1.0"),
    ("America/Vancouver", "PST8PDT,M3.2.0,M11.1.0"),
    ("America/Anchorage", "AKST9AKDT,M3.2.0,M11.1.0"),
    ("Pacific/Honolulu", "HST10"),
    ("America/Mexico_City", "CST6"),
    ("America/Sao_Paulo", "<-03>3"),
    ("America/Argentina/Buenos_Aires", "<-03>3"),
    ("America/Santiago", "<-04>4<-03>,M9.1.6/24,M4.1.6/24"),
    ("America/Lima", "<-05>5"), ("America/Bogota", "<-05>5"),
    // Oceania / Africa
    ("Australia/Sydney", "AEST-10AEDT,M10.1.0,M4.1.0/3"),
    ("Australia/Melbourne", "AEST-10AEDT,M10.1.0,M4.1.0/3"),
    ("Australia/Brisbane", "AEST-10"),
    ("Australia/Adelaide", "ACST-9:30ACDT,M10.1.0,M4.1.0/3"),
    ("Australia/Darwin", "ACST-9:30"),
    ("Australia/Perth", "AWST-8"),
    ("Pacific/Auckland", "NZST-12NZDT,M9.5.0,M4.1.0/3"),
    ("Pacific/Fiji", "<+12>-12"),
    ("Africa/Johannesburg", "SAST-2"),
    ("Africa/Lagos", "WAT-1"), ("Africa/Nairobi", "EAT-3"),
];
fn posix_timezone(zonename: &str) -> Option<String> {
    if let Some((_, p)) = TIMEZONES.iter().find(|(z, _)| *z == zonename) {
        return Some(p.to_string());
    }
    // Etc/GMT+N means UTC-N (POSIX sign flips again): GMT+8 -> "<-08>8".
    if let Some(rest) = zonename.strip_prefix("Etc/GMT") {
        if let Ok(n) = rest.parse::<i32>() {
            if (-14..=12).contains(&n) && n != 0 {
                return Some(format!("<{:+03}>{}", -n, n));
            }
        }
    }
    None
}
fn validate_dns_name(v: &str) -> Result<(), String> {
    let v = v.strip_suffix('.').unwrap_or(v);
    if v.is_empty() || v.len() > 253 {
        return Err("ntp_server must be a hostname".into());
    }
    // All-numeric dotted form must be a real IPv4, not 999.999.x.x.
    if v.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return v.parse::<std::net::Ipv4Addr>()
            .map(|_| ()).map_err(|_| format!("{v:?} is not a valid address"));
    }
    for label in v.split('.') {
        if label.is_empty() || label.len() > 63
            || !label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || label.starts_with('-') || label.ends_with('-') {
            return Err(format!("ntp_server {v:?} is not a valid hostname"));
        }
    }
    Ok(())
}
#[allow(dead_code)]
fn validate_wifi_channel(v: &str) -> Result<String, String> {
    validate_wifi_channel_band(v, None)
}
fn validate_wifi_channel_band(v: &str, band: Option<&str>)
    -> Result<String, String> {
    if v == "auto" { return Ok("auto".into()); }
    let n: u32 = v.parse().map_err(|_| format!("wifi_channel {v:?} invalid"))?;
    const CH24: &[u32] = &[1,2,3,4,5,6,7,8,9,10,11,12,13,14];
    const CH5: &[u32] = &[36,40,44,48,52,56,60,64,100,104,108,112,116,
        120,124,128,132,136,140,144,149,153,157,161,165];
    let ok = match band {
        Some("2.4") => CH24.contains(&n),
        Some("5") => CH5.contains(&n),
        _ => CH24.contains(&n) || CH5.contains(&n),
    };
    if ok { Ok(n.to_string()) }
    else { Err(format!(
        "wifi_channel {n} not valid for {} band",
        band.unwrap_or("2.4/5GHz"))) }
}
fn validate_txpower(v: &str) -> Result<String, String> {
    let n: u32 = v.parse().map_err(|_| format!("wifi_txpower {v:?} invalid"))?;
    if n <= 30 { Ok(n.to_string()) }
    else { Err("wifi_txpower must be 0-30 dBm".into()) }
}
fn validate_wifi_key(v: &str) -> Result<(), String> {
    // WPA passphrase 8-63 bytes (UTF-8 allowed) or 64-hex raw PSK.
    if v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(());
    }
    if v.len() < 8 || v.len() > 63 {
        return Err("wifi_key must be 8-63 characters (or 64-hex PSK)".into());
    }
    if v.chars().any(|c| c.is_control()) {
        return Err("wifi_key must not contain control characters".into());
    }
    if v.starts_with(' ') || v.ends_with(' ') {
        return Err("wifi_key must not start or end with a space".into());
    }
    Ok(())
}
fn validate_mac(v: &str) -> Result<String, String> {
    let parts: Vec<&str> = v.split(':').collect();
    if parts.len() != 6 {
        return Err(format!("lease_mac {v:?} is not a MAC address"));
    }
    let mut octets = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        if p.len() != 2 { return Err(format!("lease_mac {v:?} is not a MAC address")); }
        octets[i] = u8::from_str_radix(p, 16)
            .map_err(|_| format!("lease_mac {v:?} is not a MAC address"))?;
    }
    if octets == [0; 6] || octets[0] & 1 == 1 {
        return Err("lease_mac must be a unicast MAC address".into());
    }
    Ok(octets.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":"))
}
// ---- stage 7 network writes ----
fn validate_ipv4(v: &str, what: &str) -> Result<std::net::Ipv4Addr, String> {
    let ip: std::net::Ipv4Addr = v.parse()
        .map_err(|_| format!("{what} {v:?} is not a valid IPv4 address"))?;
    if ip.is_unspecified() || ip.is_broadcast() || ip.is_loopback()
        || ip.is_multicast() || ip.is_link_local() {
        return Err(format!("{what} {v} is not a usable address"));
    }
    Ok(ip)
}
fn validate_netmask(v: &str) -> Result<std::net::Ipv4Addr, String> {
    let ip: std::net::Ipv4Addr = v.parse()
        .map_err(|_| format!("netmask {v:?} is not a valid IPv4 netmask"))?;
    let bits = u32::from(ip);
    // Contiguous ones then zeros, /8../30.
    let ones = bits.count_ones();
    if !(8..=30).contains(&ones) || bits != u32::MAX << (32 - ones) {
        return Err(format!("netmask {v} is not a contiguous /8-/30 mask"));
    }
    Ok(ip)
}
fn validate_port(v: &str, what: &str) -> Result<u16, String> {
    let n: u32 = v.parse().map_err(|_| format!("{what} {v:?} is not a port"))?;
    if (1..=65535).contains(&n) { Ok(n as u16) }
    else { Err(format!("{what} must be 1-65535")) }
}
fn validate_leasetime(v: &str) -> Result<(), String> {
    if v == "infinite" { return Ok(()); }
    let unit = v.chars().last().map(|c| c.to_string()).unwrap_or_default();
    let num = v.strip_suffix(unit.as_str()).unwrap_or("");
    let unit = unit.as_str();
    let n: u32 = num.parse()
        .map_err(|_| format!("dhcp_leasetime {v:?} invalid, want e.g. 12h"))?;
    if n == 0 || n > 10000 || !matches!(unit, "s" | "m" | "h" | "d" | "w") {
        return Err(format!("dhcp_leasetime {v:?} invalid, want e.g. 12h"));
    }
    Ok(())
}
fn validate_zone_policy(v: &str) -> Result<(), String> {
    if matches!(v, "ACCEPT" | "REJECT" | "DROP") { Ok(()) }
    else { Err("zone policy must be ACCEPT, REJECT or DROP".into()) }
}
/// Static WAN group; gateway must share the WAN subnet.
fn wan_static_changes(ip: &str, mask: &str, gw: &str, dns: Option<&str>)
    -> Result<Vec<String>, String> {
    let ip4 = validate_ipv4(ip, "wan_ip")?;
    let mask4 = validate_netmask(mask)?;
    let gw4 = validate_ipv4(gw, "wan_gateway")?;
    if ip4 == gw4 {
        return Err("wan_ip and wan_gateway must differ".into());
    }
    check_host_in_subnet(ip4, mask4, "wan_ip")?;
    check_host_in_subnet(gw4, mask4, "wan_gateway")?;
    if u32::from(ip4) & u32::from(mask4) != u32::from(gw4) & u32::from(mask4) {
        return Err("wan_gateway is not in the wan_ip subnet".into());
    }
    let mut out = vec![
        "network.wan.proto=static".into(),
        "!del network.wan.username".into(),
        "!del network.wan.password".into(),
        "!del network.wan.mtu".into(),
        "!del network.wan.metric".into(),
        format!("network.wan.ipaddr={ip}"),
        format!("network.wan.netmask={mask}"),
        format!("network.wan.gateway={gw}"),
        "!del network.wan.dns".into(),
    ];
    if let Some(d) = dns {
        validate_ipv4(d, "wan_dns")?;
        out.push(format!("!addlist network.wan.dns={d}"));
    }
    Ok(out)
}
/// PPPoE group; password is write-only and never echoed (error
/// messages deliberately carry no value).
fn wan_pppoe_changes(user: &str, pass: &str) -> Result<Vec<String>, String> {
    if user.is_empty() || user.len() > 64
        || !user.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err("wan_username invalid (1-64 printable chars, no spaces)".into());
    }
    if pass.is_empty() || pass.len() > 64
        || !pass.bytes().all(|b| (0x20..=0x7e).contains(&b))
        || pass.starts_with(' ') || pass.ends_with(' ') {
        return Err("wan_password must be 1-64 printable ASCII, no leading/trailing space".into());
    }
    Ok(vec![
        "network.wan.proto=pppoe".into(),
        "!del network.wan.ipaddr".into(),
        "!del network.wan.netmask".into(),
        "!del network.wan.gateway".into(),
        "!del network.wan.dns".into(),
        "!del network.wan.mtu".into(),
        "!del network.wan.metric".into(),
        format!("network.wan.username={user}"),
        format!("network.wan.password={pass}"),
    ])
}
/// Port-forward group -> named redirect section firewall.fwd_<name>.
fn fwd_changes(name: &str, sport: &str, dip: &str, dport: &str, proto: &str)
    -> Result<Vec<String>, String> {
    validate_hostname(name)?;
    let sport = validate_port(sport, "fwd_src_dport")?;
    let dip4 = validate_ipv4(dip, "fwd_dest_ip")?;
    if !dip4.is_private() {
        return Err("fwd_dest_ip must be a private LAN address".into());
    }
    let dport = validate_port(dport, "fwd_dest_port")?;
    if !matches!(proto, "tcp" | "udp" | "tcpudp") {
        return Err("fwd_proto must be tcp, udp or tcpudp".into());
    }
    let sec = format!("firewall.fwd_{}", name.replace('-', "_"));
    Ok(vec![
        format!("{sec}=redirect"),
        format!("{sec}.name={name}"),
        format!("{sec}.src=wan"),
        format!("{sec}.src_dport={sport}"),
        format!("{sec}.dest=lan"),
        format!("{sec}.dest_ip={dip}"),
        format!("{sec}.dest_port={dport}"),
        format!("{sec}.proto={proto}"),
        format!("{sec}.target=DNAT"),
        format!("{sec}.enabled=1"),
        format!("!del {sec}.src_ip"),
        format!("!del {sec}.src_port"),
        format!("!del {sec}.family"),
        format!("!del {sec}.reflection"),
        format!("!del {sec}.reflection_src"),
        format!("!del {sec}.extra"),
    ])
}
/// Map one whitelisted form key to validated UCI change(s).
/// lease_* keys are group-only and rejected here.
#[allow(dead_code)]
fn whitelist_changes(key: &str, value: &str) -> Result<Vec<String>, String> {
    whitelist_changes_dev(key, value, 0, 0, None)
}
fn whitelist_changes_dev(key: &str, value: &str, dev: usize, iface: usize,
    band: Option<&str>) -> Result<Vec<String>, String> {
    Ok(match key {
        "hostname" => { validate_hostname(value)?;
            vec![format!("system.@system[0].hostname={value}")] }
        "lan_ip" => { validate_lan_ip(value)?;
            vec![format!("network.lan.ipaddr={value}")] }
        "ssid" => { validate_ssid(value)?;
            vec![format!("wireless.@wifi-iface[{iface}].ssid={value}")] }
        "timezone" => { validate_zonename(value)?;
            // zonename + POSIX timezone as a pair; unknown zones
            // are refused here, before any transaction/snapshot.
            let posix = posix_timezone(value).ok_or_else(|| format!(
                "timezone {value:?} not in supported list; \
                 use a common zonename like Asia/Shanghai (supported list only)"))?;
            vec![format!("system.@system[0].zonename={value}"),
                 format!("system.@system[0].timezone={posix}")] }
        "ntp_server" => { validate_dns_name(value)?;
            let v = value.strip_suffix('.').unwrap_or(value);
            vec!["!del system.ntp.server".into(),
                 format!("!addlist system.ntp.server={v}")] }
        "wifi_channel" => vec![format!(
            "wireless.@wifi-device[{dev}].channel={}",
            validate_wifi_channel_band(value, band)?)],
        "wifi_txpower" => vec![format!(
            "wireless.@wifi-device[{dev}].txpower={}", validate_txpower(value)?)],
        "wifi_encryption" => {
            if !matches!(value, "psk2" | "sae" | "psk-mixed") {
                return Err("wifi_encryption must be psk2, sae or psk-mixed".into());
            }
            vec![format!("wireless.@wifi-iface[{iface}].encryption={value}")]
        }
        "wifi_key" => { validate_wifi_key(value)?;
            vec![format!("wireless.@wifi-iface[{iface}].key={value}")] }
        "lan_netmask" => { validate_netmask(value)?;
            vec![format!("network.lan.netmask={value}")] }
        "dhcp_start" => {
            let n: u32 = value.parse()
                .map_err(|_| format!("dhcp_start {value:?} invalid"))?;
            if !(1..=65534).contains(&n) {
                return Err("dhcp_start must be 1-65534".into());
            }
            vec![format!("dhcp.lan.start={n}")]
        }
        "dhcp_limit" => {
            let n: u32 = value.parse()
                .map_err(|_| format!("dhcp_limit {value:?} invalid"))?;
            if !(1..=65534).contains(&n) {
                return Err("dhcp_limit must be 1-65534".into());
            }
            vec![format!("dhcp.lan.limit={n}")]
        }
        "dhcp_leasetime" => { validate_leasetime(value)?;
            vec![format!("dhcp.lan.leasetime={value}")] }
        "wan_proto" => {
            if value != "dhcp" {
                return Err("wan_proto alone only accepts dhcp; static/pppoe                             need their field groups".into());
            }
            vec!["network.wan.proto=dhcp".into(),
                 "!del network.wan.ipaddr".into(),
                 "!del network.wan.netmask".into(),
                 "!del network.wan.gateway".into(),
                 "!del network.wan.dns".into(),
                 "!del network.wan.username".into(),
                 "!del network.wan.password".into()]
        }
        "zone_lan_input" | "zone_lan_output" | "zone_lan_forward"
        | "zone_wan_input" | "zone_wan_output" | "zone_wan_forward" => {
            validate_zone_policy(value)?;
            if matches!(key, "zone_lan_input" | "zone_lan_output"
                        | "zone_wan_output") && value != "ACCEPT" {
                return Err(format!(
                    "{key}={value} would lock out management/outbound;                      refused (self-lock protection)"));
            }
            let mut it = key.split('_');
            let _ = it.next();
            let zone = it.next().unwrap_or("");
            let opt = it.next().unwrap_or("");
            vec![format!("!zone {zone} {opt}={value}")]
        }
        "wifi_device" => return Err(
            "wifi_device only modifies wifi_channel/wifi_txpower/ssid/             wifi_encryption/wifi_key in the same apply".into()),
        "lease_name" | "lease_mac" | "lease_ip" => return Err(
            "lease_name, lease_mac and lease_ip must be given together".into()),
        "wan_ip" | "wan_netmask" | "wan_gateway" | "wan_dns" => return Err(
            "wan_ip, wan_netmask and wan_gateway must be given together              (wan_dns optional)".into()),
        "wan_username" | "wan_password" => return Err(
            "wan_username and wan_password must be given together".into()),
        "warp_enabled" | "warp_peer_pubkey" | "warp_endpoint"
        | "warp_address4" | "warp_address6" | "warp_reserved"
        | "warp_mtu" | "warp_dns" | "warp_private_key" => return Err(
            "warp fields are handled as a group in parse_apply_body".into()),
        "fwd_name" | "fwd_src_dport" | "fwd_dest_ip" | "fwd_dest_port"
        | "fwd_proto" => return Err(
            "fwd_name, fwd_src_dport, fwd_dest_ip, fwd_dest_port and              fwd_proto must be given together".into()),
        other => return Err(format!(
            "unknown key {other:?}; allowed: {APPLY_ALLOWED}")),
    })
}
/// Single-change convenience (stage 3 keys / tests).
#[cfg(test)]
fn whitelist_change(key: &str, value: &str) -> Result<String, String> {
    let mut v = whitelist_changes(key, value)?;
    if v.len() == 1 { Ok(v.remove(0)) }
    else { Err(format!("key {key:?} expands to multiple changes")) }
}

// ---------- stage 9: Cloudflare WARP on native WireGuard ----------
// Whitelist field import only: no arbitrary config text, no
// third-party scripts/binaries, registration not done on-router.
// Private key: generated on-router (wg genkey, /api/warp/genkey)
// or pasted write-only; stored in UCI network.warp.private_key,
// never emitted (net_json/warp_json show private_key_present).
fn b64_decode_32(v: &str, what: &str) -> Result<(), String> {
    if v.len() != 44 || !v.ends_with('=') {
        return Err(format!("{what} must be a 44-char base64 WireGuard key"));
    }
    let val = |c: u8| -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a' + 26) as u32),
            b'0'..=b'9' => Some((c - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let b = v.as_bytes();
    let mut out = 0usize;
    let mut i = 0;
    while i < 44 {
        let chunk = &b[i..i + 4];
        let pad = chunk.iter().filter(|c| **c == b'=').count();
        if pad > 0 && i != 40 { return Err(format!("{what} is not valid base64")); }
        let mut n: u32 = 0;
        for c in chunk {
            n = (n << 6) | if *c == b'=' { 0 } else {
                val(*c).ok_or_else(|| format!("{what} is not valid base64"))?
            };
        }
        out += 3 - pad;
        i += 4;
    }
    if out != 32 { return Err(format!("{what} must decode to 32 bytes")); }
    // Canonical encoding: final quantum unused bits must be zero,
    // and an all-zero key is never a real WireGuard key.
    let last = val(b[42]).ok_or_else(|| format!("{what} is not valid base64"))?;
    if last & 0x03 != 0 {
        return Err(format!("{what} is not canonical base64"));
    }
    if b[..43].iter().all(|c| *c == b'A') {
        return Err(format!("{what} must not be all zero"));
    }
    Ok(())
}
fn validate_warp_endpoint(v: &str) -> Result<(String, u16), String> {
    if v.starts_with('[') {
        return Err("warp_endpoint IPv6 literal not supported; use hostname or IPv4".into());
    }
    let (host, port) = v.rsplit_once(':')
        .ok_or_else(|| "warp_endpoint must be host:port".to_string())?;
    let port = validate_port(port, "warp_endpoint port")?;
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        if ip.is_private() || ip.is_loopback() || ip.is_link_local()
            || ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() {
            return Err("warp_endpoint must not be a private/local address".into());
        }
    } else {
        validate_dns_name(host)
            .map_err(|_| format!("warp_endpoint host {host:?} invalid"))?;
    }
    Ok((host.to_string(), port))
}
fn validate_warp_address4(v: &str) -> Result<(), String> {
    let ip_str = v.strip_suffix("/32")
        .ok_or_else(|| "warp_address4 must be an IPv4 /32".to_string())?;
    let ip = validate_ipv4(ip_str, "warp_address4")?;
    if !ip.is_private() && !ip.is_loopback() {
        // WARP assigns CGNAT/private tunnel addresses; a public
        // address here is a paste error, refuse it.
        let o = ip.octets();
        if !(o[0] == 100 && (64..=127).contains(&o[1])) {
            return Err("warp_address4 must be a private/CGNAT tunnel address".into());
        }
    }
    Ok(())
}
fn validate_warp_address6(v: &str) -> Result<(), String> {
    let ip_str = v.strip_suffix("/128")
        .ok_or_else(|| "warp_address6 must be an IPv6 /128".to_string())?;
    let ip: std::net::Ipv6Addr = ip_str.parse()
        .map_err(|_| format!("warp_address6 {v:?} is not a valid IPv6 /128"))?;
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast()
        || (ip.segments()[0] & 0xffc0) == 0xfe80 {
        return Err("warp_address6 must be a global tunnel address".into());
    }
    Ok(())
}
fn validate_warp_reserved(v: &str) -> Result<Vec<String>, String> {
    let parts: Vec<&str> = v.split(',').collect();
    if parts.len() != 3 {
        return Err("warp_reserved must be three comma bytes like 1,2,3".into());
    }
    let mut out = Vec::new();
    for p in parts {
        let n: u32 = p.trim().parse()
            .map_err(|_| format!("warp_reserved byte {p:?} invalid"))?;
        if n > 255 { return Err("warp_reserved bytes must be 0-255".into()); }
        out.push(n.to_string());
    }
    Ok(out)
}
struct WarpParams<'a> {
    peer_pubkey: &'a str,
    endpoint: &'a str,
    address4: &'a str,
    address6: Option<&'a str>,
    reserved: Option<&'a str>,
    mtu: Option<&'a str>,
    dns: Option<&'a str>,
    private_key: Option<&'a str>,
    /// Existing lan->wan forwarding section names to disable
    /// (kill-switch double insurance, Marta A4).
    lan_wan_forwardings: Vec<String>,
    /// Other zone names (guest/IoT...) to block from wan while on.
    other_zones: Vec<String>,
    /// Pre-WARP DNS state to save for restore on disable (D3);
    /// None = already enabled, keep previously saved state.
    saved_dns: Option<SavedDns>,
}
#[derive(Clone, Default)]
struct SavedDns {
    dhcp_option: Vec<String>,
    dnsmasq_server: Vec<String>,
    noresolv: Option<String>,
    ra_dns: Option<String>,
    dns_service: Option<String>,
}
fn warp_enable_changes(p: &WarpParams) -> Result<Vec<String>, String> {
    b64_decode_32(p.peer_pubkey, "warp_peer_pubkey")?;
    let (host, port) = validate_warp_endpoint(p.endpoint)?;
    validate_warp_address4(p.address4)?;
    if let Some(a6) = p.address6 { validate_warp_address6(a6)?; }
    let reserved = match p.reserved {
        Some(r) => validate_warp_reserved(r)?,
        None => Vec::new(),
    };
    let mtu: u32 = match p.mtu {
        Some(m) => {
            let n: u32 = m.parse()
                .map_err(|_| format!("warp_mtu {m:?} invalid"))?;
            if !(1280..=1420).contains(&n) {
                return Err("warp_mtu must be 1280-1420".into());
            }
            n
        }
        None => 1280,
    };
    let dns = p.dns.filter(|d| !d.trim().is_empty()).unwrap_or("1.1.1.1");
    validate_ipv4(dns, "warp_dns")?;
    if let Some(k) = p.private_key { b64_decode_32(k, "warp_private_key")?; }
    let mut c = vec![
        "network.warp=interface".into(),
        "network.warp.proto=wireguard".into(),
    ];
    if let Some(k) = p.private_key {
        c.push(format!("network.warp.private_key={k}"));
    }
    c.push("!del network.warp.addresses".into());
    c.push(format!("!addlist network.warp.addresses={}", p.address4));
    if let Some(a6) = p.address6 {
        c.push(format!("!addlist network.warp.addresses={a6}"));
    }
    c.push(format!("network.warp.mtu={mtu}"));
    c.push("network.warp.disabled=0".into());
    c.push("!del network.warp.dns".into());
    c.push(format!("!addlist network.warp.dns={dns}"));
    c.push("network.warp_peer=wireguard_warp".into());
    c.push(format!("network.warp_peer.public_key={}", p.peer_pubkey));
    c.push(format!("network.warp_peer.endpoint_host={host}"));
    c.push(format!("network.warp_peer.endpoint_port={port}"));
    c.push("!del network.warp_peer.allowed_ips".into());
    c.push("!addlist network.warp_peer.allowed_ips=0.0.0.0/0".into());
    if p.address6.is_some() {
        c.push("!addlist network.warp_peer.allowed_ips=::/0".into());
    }
    c.push("network.warp_peer.persistent_keepalive=25".into());
    c.push("network.warp_peer.route_allowed_ips=1".into());
    c.push("!del network.warp_peer.preshared_key".into());
    c.push("!del network.warp_peer.reserved".into());
    for r in &reserved {
        c.push(format!("!addlist network.warp_peer.reserved={r}"));
    }
    c.push("firewall.warp_zone=zone".into());
    c.push("firewall.warp_zone.name=warp".into());
    c.push("!del firewall.warp_zone.network".into());
    c.push("!addlist firewall.warp_zone.network=warp".into());
    c.push("firewall.warp_zone.input=REJECT".into());
    c.push("firewall.warp_zone.output=ACCEPT".into());
    c.push("firewall.warp_zone.forward=REJECT".into());
    c.push("firewall.warp_zone.masq=1".into());
    c.push("firewall.warp_zone.mtu_fix=1".into());
    c.push("firewall.warp_fwd=forwarding".into());
    c.push("firewall.warp_fwd.src=lan".into());
    c.push("firewall.warp_fwd.dest=warp".into());
    c.push("firewall.warp_fwd.enabled=1".into());
    // Kill switch double insurance (A4/D1): DROP rule split by
    // family + disable original lan->wan forwarding sections.
    // fw4 chain order still needs real-device verification.
    for (sec, fam) in [("warp_killswitch", "ipv4"),
                       ("warp_killswitch6", "ipv6")] {
        c.push(format!("firewall.{sec}=rule"));
        c.push(format!("firewall.{sec}.name={sec}"));
        c.push(format!("firewall.{sec}.src=lan"));
        c.push(format!("firewall.{sec}.dest=wan"));
        c.push(format!("firewall.{sec}.family={fam}"));
        c.push(format!("firewall.{sec}.proto=all"));
        c.push(format!("firewall.{sec}.target=DROP"));
        c.push(format!("firewall.{sec}.enabled=1"));
        c.push(format!("!del firewall.{sec}.src_ip"));
        c.push(format!("!del firewall.{sec}.dest_ip"));
    }
    for fwd in &p.lan_wan_forwardings {
        c.push(format!("firewall.{fwd}.enabled=0"));
    }
    // Router's own DNS must not leak direct (D1). Full output
    // block would also kill the WireGuard endpoint handshake
    // (dest=wan UDP), so block DNS/DoT ports only; other router
    // output (NTP etc.) is a documented residual, real-device
    // fw4 output-chain semantics still to verify.
    for (sec, proto, dport) in [("warp_outblock", "tcpudp", "53"),
                                ("warp_outblock_dot", "tcp", "853")] {
        c.push(format!("firewall.{sec}=rule"));
        c.push(format!("firewall.{sec}.name={sec}"));
        c.push(format!("firewall.{sec}.dest=wan"));
        c.push(format!("firewall.{sec}.proto={proto}"));
        c.push(format!("firewall.{sec}.dest_port={dport}"));
        c.push(format!("firewall.{sec}.target=DROP"));
        c.push(format!("firewall.{sec}.enabled=1"));
        c.push(format!("!del firewall.{sec}.src"));
    }
    for (i, zone) in p.other_zones.iter().enumerate() {
        let sec = format!("warp_zoneblock{i}");
        c.push(format!("firewall.{sec}=rule"));
        c.push(format!("firewall.{sec}.name={sec}"));
        c.push(format!("firewall.{sec}.src={zone}"));
        c.push(format!("firewall.{sec}.dest=wan"));
        c.push(format!("firewall.{sec}.proto=all"));
        c.push(format!("firewall.{sec}.target=DROP"));
        c.push(format!("firewall.{sec}.enabled=1"));
    }
    if p.address6.is_none() {
        c.push("firewall.warp_v6block=rule".into());
        c.push("firewall.warp_v6block.name=warp_v6block".into());
        c.push("firewall.warp_v6block.src=lan".into());
        c.push("firewall.warp_v6block.dest=wan".into());
        c.push("firewall.warp_v6block.family=ipv6".into());
        c.push("firewall.warp_v6block.proto=all".into());
        c.push("firewall.warp_v6block.target=DROP".into());
        c.push("firewall.warp_v6block.enabled=1".into());
    } else {
        c.push("!delsec? firewall.warp_v6block".into());
    }
    // Save pre-WARP DNS state for exact restore on disable (D3).
    if let Some(saved) = &p.saved_dns {
        c.push("dhcp.warp_saved=owrt_saved".into());
        c.push("!del dhcp.warp_saved.dhcp_option".into());
        for v in &saved.dhcp_option {
            c.push(format!("!addlist dhcp.warp_saved.dhcp_option={v}"));
        }
        c.push("!del dhcp.warp_saved.server".into());
        for v in &saved.dnsmasq_server {
            c.push(format!("!addlist dhcp.warp_saved.server={v}"));
        }
        match &saved.noresolv {
            Some(v) => c.push(format!("dhcp.warp_saved.noresolv={v}")),
            None => c.push("!del dhcp.warp_saved.noresolv".into()),
        }
        match &saved.ra_dns {
            Some(v) => c.push(format!("dhcp.warp_saved.ra_dns={v}")),
            None => c.push("!del dhcp.warp_saved.ra_dns".into()),
        }
        match &saved.dns_service {
            Some(v) => c.push(format!("dhcp.warp_saved.dns_service={v}")),
            None => c.push("!del dhcp.warp_saved.dns_service".into()),
        }
    }
    // DNS into the tunnel: DHCPv4 option 6, dnsmasq upstream, and
    // odhcpd RA RDNSS off so clients get no carrier IPv6 DNS (D2).
    // DoH/DoT from clients cannot be intercepted; panel says so.
    c.push("!del dhcp.lan.dhcp_option".into());
    c.push(format!("!addlist dhcp.lan.dhcp_option=6,{dns}"));
    c.push("dhcp.@dnsmasq[0].noresolv=1".into());
    c.push("!del dhcp.@dnsmasq[0].server".into());
    c.push(format!("!addlist dhcp.@dnsmasq[0].server={dns}"));
    c.push("dhcp.lan.ra_dns=0".into());
    c.push("dhcp.lan.dns_service=0".into());
    Ok(c)
}
/// Disable: interface off, kill-switch/blocks removed, original
/// lan->wan forwardings re-enabled, DNS restored from saved state
/// (or cleared if none was saved).
fn warp_disable_changes(ctx: &ApplyCtx) -> Vec<String> {
    let mut c = vec![
        "network.warp.disabled=1".into(),
        "!delsec? firewall.warp_fwd".into(),
        "!delsec? firewall.warp_killswitch".into(),
        "!delsec? firewall.warp_killswitch6".into(),
        "!delsec? firewall.warp_v6block".into(),
        "!delsec? firewall.warp_outblock".into(),
        "!delsec? firewall.warp_outblock_dot".into(),
    ];
    for i in 0..ctx.warp_other_zones.len() {
        c.push(format!("!delsec? firewall.warp_zoneblock{i}"));
    }
    for fwd in &ctx.lan_wan_forwardings {
        c.push(format!("firewall.{fwd}.enabled=1"));
    }
    match &ctx.warp_saved_dns {
        Some(saved) => {
            c.push("!del dhcp.lan.dhcp_option".into());
            for v in &saved.dhcp_option {
                c.push(format!("!addlist dhcp.lan.dhcp_option={v}"));
            }
            c.push("!del dhcp.@dnsmasq[0].server".into());
            for v in &saved.dnsmasq_server {
                c.push(format!("!addlist dhcp.@dnsmasq[0].server={v}"));
            }
            match &saved.noresolv {
                Some(v) => c.push(format!("dhcp.@dnsmasq[0].noresolv={v}")),
                None => c.push("!del dhcp.@dnsmasq[0].noresolv".into()),
            }
            match &saved.ra_dns {
                Some(v) => c.push(format!("dhcp.lan.ra_dns={v}")),
                None => c.push("!del dhcp.lan.ra_dns".into()),
            }
            match &saved.dns_service {
                Some(v) => c.push(format!("dhcp.lan.dns_service={v}")),
                None => c.push("!del dhcp.lan.dns_service".into()),
            }
            c.push("!delsec? dhcp.warp_saved".into());
        }
        None => {
            c.push("!del dhcp.lan.dhcp_option".into());
            c.push("!del dhcp.@dnsmasq[0].noresolv".into());
            c.push("!del dhcp.@dnsmasq[0].server".into());
            c.push("!del dhcp.lan.ra_dns".into());
            c.push("!del dhcp.lan.dns_service".into());
        }
    }
    c
}
/// Handshake necessary condition: a handshake for THIS peer at or
/// after `since_epoch` (minus small clock slack). Old handshakes
/// and a missing wg binary fail, never soft-pass (D4). Handshake
/// alone does not prove the data path; the note says so.
fn warp_handshake_check(since_epoch: u64, peer_pubkey: Option<&str>)
    -> (bool, String) {
    let wait_s: u64 = env::var("OWRT_CTRL_WARP_WAIT_S").ok()
        .and_then(|v| v.parse::<u64>().ok()).unwrap_or(30).clamp(0, 120);
    let wg = env::var("OWRT_CTRL_WG_CMD").unwrap_or_else(|_| "wg".into());
    let start = std::time::Instant::now();
    loop {
        match run_capture_timeout(&wg, &["show", "warp", "latest-handshakes"],
                                  cmd_timeout()) {
            Ok(cap) if cap.success => {
                for line in cap.stdout.lines() {
                    let mut it = line.split_whitespace();
                    let (peer, ts) = (it.next().unwrap_or(""),
                        it.next().and_then(|x| x.parse::<u64>().ok())
                            .unwrap_or(0));
                    let peer_ok = peer_pubkey
                        .map(|p| p == peer).unwrap_or(true);
                    if peer_ok && ts > 0 && ts + 5 >= since_epoch {
                        return (true, format!(
                            "warp handshake ok ({ts}); data path unverified"));
                    }
                }
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return (false, format!(
                    "warp handshake check failed ({wg} not installed)"));
            }
            Err(_) => {}
        }
        if start.elapsed() >= Duration::from_secs(wait_s) {
            return (false, format!(
                "warp no fresh handshake after {wait_s}s (check endpoint/keys)"));
        }
        thread::sleep(Duration::from_millis(500));
    }
}
fn warp_json(s: &Settings) -> String {
    let secs = uci_file(s, "network").unwrap_or_default();
    let warp = secs.iter()
        .find(|x| x.typ == "interface" && x.name.as_deref() == Some("warp"));
    let peer = secs.iter()
        .find(|x| x.typ == "wireguard_warp" && x.name.as_deref() == Some("warp_peer"));
    let private_present = warp
        .and_then(|w| w.get("private_key")).map(|v| !v.is_empty())
        .unwrap_or(false);
    let peer_ok = peer.map(|p| {
        p.get("public_key").map(|v| !v.is_empty()).unwrap_or(false)
            && p.get("endpoint_host").is_some()
            && p.get("endpoint_port").is_some()
    }).unwrap_or(false);
    let configured = warp.is_some() && peer_ok && private_present;
    let enabled = configured
        && warp.map(|w| w.get("disabled") == Some("0")).unwrap_or(false);
    let endpoint = peer.and_then(|p| match (p.get("endpoint_host"),
                                            p.get("endpoint_port")) {
        (Some(h), Some(port)) => Some(format!("{h}:{port}")),
        _ => None,
    });
    let addresses = warp.map(|w| w.list("addresses")).unwrap_or_default();
    let dns = warp.and_then(|w| w.list("dns").first().map(|v| v.to_string()));
    let handshake = {
        let wg = env::var("OWRT_CTRL_WG_CMD").unwrap_or_else(|_| "wg".into());
        run_capture_timeout(&wg, &["show", "warp", "latest-handshakes"],
                            cmd_timeout())
            .ok().filter(|c| c.success)
            .and_then(|c| c.stdout.lines()
                .filter_map(|l| l.split_whitespace().nth(1)
                    .and_then(|x| x.parse::<u64>().ok()))
                .max())
            .filter(|h| *h > 0)
    };
    let age = handshake.map(|h| now_epoch().saturating_sub(h));
    format!("{{\"service\":\"owrt-ctrl\",\"stage\":9,\"configured\":{},\"enabled\":{},\
             \"private_key_present\":{},\"peer_public_key\":{},\"endpoint\":{},\
             \"addresses\":{},\"dns\":{},\"handshake\":{},\"handshake_age_seconds\":{}}}",
        configured, enabled,
        private_present,
        jstr(peer.and_then(|p| p.get("public_key"))),
        jstr(endpoint.as_deref()), jlist(addresses),
        jstr(dns.as_deref()),
        handshake.map(|h| h.to_string()).unwrap_or_else(|| "null".into()),
        age.map(|a| a.to_string()).unwrap_or_else(|| "null".into()))
}
/// POST /api/warp/genkey: generate on-router, store via transaction,
/// return ONLY the public key. Refused while WARP is enabled (D5:
/// swapping keys under a live kill switch strands the LAN) and
/// when the current config cannot be read (D8). Check+write hold
/// the state lock throughout.
fn warp_genkey(s: &Settings, body: &str) -> Result<String, String> {
    let fields = parse_form(body)?;
    for (k, _) in &fields {
        if k != "confirm" {
            return Err(format!("unknown key {k:?}; allowed: confirm"));
        }
    }
    let confirm = form_get(&fields, "confirm") == Some("yes");
    let _guard = lock_state(s)?;
    let secs = uci_file(s, "network")
        .ok_or("network config unreadable; refusing to overwrite warp key")?;
    let warp = secs.iter()
        .find(|x| x.typ == "interface" && x.name.as_deref() == Some("warp"));
    let existing = warp.and_then(|w| w.get("private_key"))
        .map(|v| !v.is_empty()).unwrap_or(false);
    let enabled = warp.map(|w| w.get("disabled") == Some("0"))
        .unwrap_or(false);
    if enabled {
        return Err("warp is enabled; disable it before generating a new key \
                    (kill switch would strand the LAN)".into());
    }
    if existing && !confirm {
        return Err("warp private key already exists; confirm=yes to overwrite \
                    (old config stays in the snapshot)".into());
    }
    let wg = env::var("OWRT_CTRL_WG_CMD").unwrap_or_else(|_| "wg".into());
    let cap = run_capture_timeout(&wg, &["genkey"], cmd_timeout())
        .map_err(|e| format!("run {wg} genkey: {e}"))?;
    if !cap.success {
        return Err(format!("{wg} genkey failed: {}", cap.stderr.trim()));
    }
    let private_key = cap.stdout.trim().to_string();
    b64_decode_32(&private_key, "generated warp private key")?;
    let pub_cap = run_capture_stdin(&wg, &["pubkey"], &private_key)
        .map_err(|e| format!("run {wg} pubkey: {e}"))?;
    if !pub_cap.success {
        return Err(format!("{wg} pubkey failed: {}", pub_cap.stderr.trim()));
    }
    let public_key = pub_cap.stdout.trim().to_string();
    b64_decode_32(&public_key, "generated warp public key")?;
    let changes = vec![
        "network.warp=interface".into(),
        "network.warp.proto=wireguard".into(),
        format!("network.warp.private_key={private_key}"),
        "network.warp.disabled=1".into(),
    ];
    let p = apply_locked(s, &changes)?;
    drop(_guard);
    if let Err(e) = spawn_watchdog(&p.token) {
        eprintln!("owrt-ctrl: {e}");
    }
    let left = uptime_now()
        .map(|n| seconds_left(p.deadline_uptime, n)).unwrap_or(s.timeout_s);
    Ok(format!("{{\"public_key\":\"{}\",\"confirm_within_seconds\":{},\
                \"note\":\"private key stored on router only, never shown; \
                confirm to keep\"}}",
        esc(&public_key), left))
}

/// Static lease group -> named section dhcp.host_<name> (update in
/// place if it already exists; rollback restores the whole file).
fn lease_changes(name: &str, mac: &str, ip: &str) -> Result<Vec<String>, String> {
    validate_hostname(name)?;
    let mac = validate_mac(mac)?;
    validate_lan_ip(ip)?;
    let sec = format!("dhcp.host_{}", name.replace('-', "_"));
    Ok(vec![
        format!("{sec}=host"),
        format!("{sec}.name={name}"),
        format!("{sec}.mac={mac}"),
        format!("{sec}.ip={ip}"),
        format!("!del {sec}.duid"),
        format!("!del {sec}.leasetime"),
        format!("!del {sec}.hostid"),
    ])
}
fn url_decode(s: &str) -> Result<String, String> {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => { out.push(b' '); i += 1; }
            b'%' => {
                let hex = s.get(i + 1..i + 3).ok_or("truncated % escape")?;
                let b = u8::from_str_radix(hex, 16)
                    .map_err(|_| format!("bad % escape %{hex}"))?;
                out.push(b);
                i += 3;
            }
            b => { out.push(b); i += 1; }
        }
    }
    String::from_utf8(out).map_err(|_| "form value is not valid UTF-8".to_string())
}
/// Current-config snapshot for stage 8 cross-field validation
/// (DHCP pool joint check, forward duplicate/subnet check,
/// encryption-needs-key, fwd_delete existence). Read from UCI
/// files before any transaction starts; unreadable files degrade
/// to defaults / explicit refusal where existence must be proven.
#[derive(Default)]
struct ApplyCtx {
    dhcp_start: Option<u32>,
    dhcp_limit: Option<u32>,
    dhcp_available: bool,
    lan_ip: Option<std::net::Ipv4Addr>,
    lan_mask: Option<std::net::Ipv4Addr>,
    wan_ip: Option<std::net::Ipv4Addr>,
    wan_mask: Option<std::net::Ipv4Addr>,
    redirects: Vec<UciSection>,
    firewall_available: bool,
    hosts: Vec<UciSection>,
    wifi_key_present: bool,
    /// (device section name, band "2.4"/"5"/None) per wifi-device.
    wifi_devices: Vec<(Option<String>, Option<String>)>,
    /// wifi-iface index -> its device option value.
    wifi_iface_devices: Vec<Option<String>>,
    warp_configured: bool,
    warp_enabled: bool,
    warp_private_key_present: bool,
    warp_existing: Option<(String, String, String,
                           Option<String>, Option<String>, Option<String>,
                           Option<String>)>,
    lan_wan_forwardings: Vec<String>,
    warp_other_zones: Vec<String>,
    warp_saved_dns: Option<SavedDns>,
    current_dns: SavedDns,
}
fn apply_ctx(s: &Settings) -> ApplyCtx {
    let mut ctx = ApplyCtx::default();
    if let Some(secs) = uci_file(s, "dhcp") {
        ctx.dhcp_available = true;
        if let Some(lan) = secs.iter()
            .find(|x| x.typ == "dhcp" && x.name.as_deref() == Some("lan")) {
            ctx.dhcp_start = lan.get("start").and_then(|v| v.parse().ok());
            ctx.dhcp_limit = lan.get("limit").and_then(|v| v.parse().ok());
            ctx.current_dns.dhcp_option = lan.list("dhcp_option")
                .iter().map(|v| v.to_string()).collect();
            ctx.current_dns.ra_dns = lan.get("ra_dns").map(|v| v.to_string());
            ctx.current_dns.dns_service =
                lan.get("dns_service").map(|v| v.to_string());
        }
        if let Some(dnsmasq) = secs.iter().find(|x| x.typ == "dnsmasq") {
            ctx.current_dns.dnsmasq_server = dnsmasq.list("server")
                .iter().map(|v| v.to_string()).collect();
            ctx.current_dns.noresolv =
                dnsmasq.get("noresolv").map(|v| v.to_string());
        }
        if let Some(saved) = secs.iter()
            .find(|x| x.typ == "owrt_saved" && x.name.as_deref() == Some("warp_saved")) {
            ctx.warp_saved_dns = Some(SavedDns {
                dhcp_option: saved.list("dhcp_option")
                    .iter().map(|v| v.to_string()).collect(),
                dnsmasq_server: saved.list("server")
                    .iter().map(|v| v.to_string()).collect(),
                noresolv: saved.get("noresolv").map(|v| v.to_string()),
                ra_dns: saved.get("ra_dns").map(|v| v.to_string()),
                dns_service: saved.get("dns_service").map(|v| v.to_string()),
            });
        }
        ctx.hosts = secs.into_iter().filter(|x| x.typ == "host").collect();
    }
    if let Some(secs) = uci_file(s, "network") {
        if let Some(lan) = secs.iter()
            .find(|x| x.typ == "interface" && x.name.as_deref() == Some("lan")) {
            ctx.lan_ip = lan.get("ipaddr").and_then(|v| v.parse().ok());
            ctx.lan_mask = lan.get("netmask").and_then(|v| v.parse().ok());
        }
        if let Some(wan) = secs.iter()
            .find(|x| x.typ == "interface" && x.name.as_deref() == Some("wan")) {
            ctx.wan_ip = wan.get("ipaddr").and_then(|v| v.parse().ok());
            ctx.wan_mask = wan.get("netmask").and_then(|v| v.parse().ok());
        }
        let warp = secs.iter()
            .find(|x| x.typ == "interface" && x.name.as_deref() == Some("warp"));
        let peer = secs.iter()
            .find(|x| x.typ == "wireguard_warp"
                  && x.name.as_deref() == Some("warp_peer"));
        ctx.warp_private_key_present = warp
            .and_then(|w| w.get("private_key"))
            .map(|v| !v.is_empty()).unwrap_or(false);
        ctx.warp_enabled = warp
            .map(|w| w.get("disabled") == Some("0")).unwrap_or(false);
        ctx.warp_configured = warp.is_some() && peer.is_some()
            && ctx.warp_private_key_present;
        if let (Some(w), Some(pr)) = (warp, peer) {
            let addrs = w.list("addresses");
            let addr4 = addrs.iter().find(|a| a.contains('.'))
                .map(|a| a.to_string());
            let addr6 = addrs.iter().find(|a| a.contains(':'))
                .map(|a| a.to_string());
            if let (Some(pubkey), Some(host), Some(port), Some(a4)) = (
                pr.get("public_key"), pr.get("endpoint_host"),
                pr.get("endpoint_port"), addr4) {
                let reserved = pr.list("reserved");
                ctx.warp_existing = Some((
                    pubkey.to_string(), format!("{host}:{port}"), a4,
                    addr6,
                    if reserved.is_empty() { None }
                    else { Some(reserved.join(",")) },
                    w.get("mtu").map(|v| v.to_string()),
                    w.list("dns").first().map(|v| v.to_string())));
            }
        }
    }
    if let Some(secs) = uci_file(s, "firewall") {
        ctx.firewall_available = true;
        for sec in &secs {
            if sec.typ == "forwarding"
                && sec.get("src") == Some("lan")
                && sec.get("dest") == Some("wan") {
                if let Some(name) = &sec.name {
                    ctx.lan_wan_forwardings.push(name.clone());
                }
            }
            if sec.typ == "zone" {
                if let Some(name) = sec.get("name") {
                    if !matches!(name, "lan" | "wan" | "warp") {
                        ctx.warp_other_zones.push(name.to_string());
                    }
                }
            }
        }
        ctx.redirects = secs.into_iter()
            .filter(|x| x.typ == "redirect").collect();
    }
    if let Some(secs) = uci_file(s, "wireless") {
        ctx.wifi_key_present = secs.iter()
            .filter(|x| x.typ == "wifi-iface")
            .any(|x| x.get("key").map(|v| !v.is_empty()).unwrap_or(false));
        for sec in secs.iter().filter(|x| x.typ == "wifi-device") {
            let band = match sec.get("channel")
                .and_then(|v| v.parse::<u32>().ok()) {
                Some(n) if n <= 14 => Some("2.4".to_string()),
                Some(_) => Some("5".to_string()),
                None => sec.get("htmode").and_then(|h| {
                    if h.contains("80") || h.contains("160") {
                        Some("5".to_string())
                    } else { None }
                }),
            };
            ctx.wifi_devices.push((sec.name.clone(), band));
        }
        ctx.wifi_iface_devices = secs.iter()
            .filter(|x| x.typ == "wifi-iface")
            .map(|x| x.get("device").map(|v| v.to_string()))
            .collect();
    }
    ctx
}
/// Parse an application/x-www-form-urlencoded body into validated
/// UCI changes. Empty body, unknown/duplicate keys and invalid
/// values are all rejected here, before any transaction starts.
#[cfg(test)]
fn parse_apply_body(body: &str) -> Result<Vec<String>, String> {
    // Test-only entry without current config: assume a wifi key
    // exists (encryption precondition is covered via settings).
    let ctx = ApplyCtx { wifi_key_present: true, ..Default::default() };
    parse_apply_body_ctx(&ctx, body)
}
fn parse_apply_body_settings(s: &Settings, body: &str)
    -> Result<Vec<String>, String> {
    parse_apply_body_ctx(&apply_ctx(s), body)
}
fn parse_apply_body_ctx(ctx: &ApplyCtx, body: &str)
    -> Result<Vec<String>, String> {
    let mut fields: Vec<(String, String)> = Vec::new();
    for pair in body.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=')
            .ok_or_else(|| "bad form field, want key=value".to_string())?;
        let key = url_decode(k)?;
        let value = url_decode(v)?;
        if fields.iter().any(|(k, _)| *k == key) {
            return Err(format!("duplicate key {key:?}"));
        }
        fields.push((key, value));
    }
    if fields.is_empty() {
        return Err(format!("no fields given; allowed: {APPLY_ALLOWED}"));
    }
    let get = |k: &str| fields.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
    const KNOWN_KEYS: &[&str] = &[
        "hostname", "lan_ip", "lan_netmask", "ssid", "timezone",
        "ntp_server", "wifi_device", "wifi_channel", "wifi_txpower",
        "wifi_encryption", "wifi_key", "dhcp_start", "dhcp_limit",
        "dhcp_leasetime", "wan_proto", "wan_ip", "wan_netmask",
        "wan_gateway", "wan_dns", "wan_username", "wan_password",
        "zone_lan_input", "zone_lan_output", "zone_lan_forward",
        "zone_wan_input", "zone_wan_output", "zone_wan_forward",
        "lease_name", "lease_mac", "lease_ip",
        "fwd_name", "fwd_src_dport", "fwd_dest_ip", "fwd_dest_port",
        "fwd_proto", "fwd_delete",
        "warp_enabled", "warp_peer_pubkey", "warp_endpoint",
        "warp_address4", "warp_address6", "warp_reserved", "warp_mtu",
        "warp_dns", "warp_private_key",
    ];
    for (k, _) in &fields {
        if !KNOWN_KEYS.contains(&k.as_str()) {
            return Err(format!("unknown key {k:?}; allowed: {APPLY_ALLOWED}"));
        }
    }
    // wifi_device selects radio for wifi fields in same apply (B1).
    let wifi_dev: usize = match get("wifi_device") {
        Some(v) => {
            let n: usize = v.parse()
                .map_err(|_| "wifi_device must be 0 or 1".to_string())?;
            if n > 1 { return Err("wifi_device must be 0 or 1".into()); }
            if !ctx.wifi_devices.is_empty() && n >= ctx.wifi_devices.len() {
                return Err(format!("wifi_device {n} does not exist"));
            }
            n
        }
        None => 0,
    };
    let wifi_band: Option<String> = ctx.wifi_devices.get(wifi_dev)
        .and_then(|(_, b)| b.clone());
    let wifi_iface: usize = {
        let dev_name = ctx.wifi_devices.get(wifi_dev)
            .and_then(|(n, _)| n.clone());
        match dev_name {
            Some(name) => ctx.wifi_iface_devices.iter()
                .position(|d| d.as_deref() == Some(name.as_str()))
                .unwrap_or(wifi_dev),
            None => wifi_dev,
        }
    };
    // Stage 7 groups: all-or-nothing, and WAN mode is exclusive
    // (dhcp proto vs static group vs pppoe group).
    let group = |keys: &[&str]| keys.iter().filter(|k| get(k).is_some()).count();
    let lease_given = group(&["lease_name", "lease_mac", "lease_ip"]);
    if lease_given != 0 && lease_given != 3 {
        return Err("lease_name, lease_mac and lease_ip must be given together".into());
    }
    let static_given = group(&["wan_ip", "wan_netmask", "wan_gateway"]);
    if static_given != 0 && static_given != 3 {
        return Err("wan_ip, wan_netmask and wan_gateway must be given together".into());
    }
    if get("wan_dns").is_some() && static_given != 3 {
        return Err("wan_dns only with the static WAN group".into());
    }
    let pppoe_given = group(&["wan_username", "wan_password"]);
    if pppoe_given != 0 && pppoe_given != 2 {
        return Err("wan_username and wan_password must be given together".into());
    }
    let fwd_given = group(&["fwd_name", "fwd_src_dport", "fwd_dest_ip",
                             "fwd_dest_port", "fwd_proto"]);
    if fwd_given != 0 && fwd_given != 5 {
        return Err("fwd_name, fwd_src_dport, fwd_dest_ip, fwd_dest_port                     and fwd_proto must be given together".into());
    }
    // Stage 9 WARP group: params all-or-nothing (required trio),
    // toggle alone only with existing config, no config text.
    let warp_params = group(&["warp_peer_pubkey", "warp_endpoint",
                              "warp_address4"]);
    // Empty optional warp fields = absent (panel sends blanks).
    let warp_any = group(&["warp_peer_pubkey", "warp_endpoint",
        "warp_address4", "warp_address6", "warp_reserved", "warp_mtu",
        "warp_dns", "warp_private_key"]);
    if warp_any > 0 && warp_params != 3 {
        return Err("warp_peer_pubkey, warp_endpoint and warp_address4                     must be given together".into());
    }
    if let Some(en) = get("warp_enabled") {
        if en != "0" && en != "1" {
            return Err("warp_enabled must be 0 or 1".into());
        }
        if en == "1" && warp_params != 3 && !ctx.warp_configured {
            return Err("warp not configured yet: give warp_peer_pubkey,                         warp_endpoint and warp_address4 (and generate or                         paste the private key first)".into());
        }
        if en == "1" && warp_params == 3
            && get("warp_private_key").is_none()
            && !ctx.warp_private_key_present {
            return Err("warp private key missing: use genkey on the panel                         or give warp_private_key".into());
        }
        if en == "0" && !ctx.warp_configured && warp_params != 3 {
            return Err("warp is not configured; nothing to disable".into());
        }
    } else if warp_any > 0 {
        return Err("warp parameters need warp_enabled=1 (enable) or                     warp_enabled=0 (save disabled)".into());
    }
    let wan_modes = (get("wan_proto").is_some() as u8)
        + (static_given == 3) as u8 + (pppoe_given == 2) as u8;
    if wan_modes > 1 {
        return Err("choose one WAN mode: wan_proto=dhcp, static group,                     or pppoe group".into());
    }
    // ---- stage 8 cross-field validation (still pre-transaction) ----
    // Effective LAN ip/mask after this apply (same-batch values win).
    let eff_lan_ip: Option<std::net::Ipv4Addr> = match get("lan_ip") {
        Some(v) => { validate_lan_ip(v)?; v.parse().ok() }
        None => ctx.lan_ip,
    };
    let eff_lan_mask: Option<std::net::Ipv4Addr> = match get("lan_netmask") {
        Some(v) => Some(validate_netmask(v)?),
        None => ctx.lan_mask,
    };
    if get("lan_ip").is_some() || get("lan_netmask").is_some() {
        if let (Some(ip), Some(mask)) = (eff_lan_ip, eff_lan_mask) {
            check_host_in_subnet(ip, mask, "lan_ip")?;
            if let (Some(wip), Some(wmask)) = (ctx.wan_ip, ctx.wan_mask) {
                if subnets_overlap(ip, mask, wip, wmask) {
                    return Err("LAN subnet overlaps WAN subnet".into());
                }
            }
        }
    }
    if get("dhcp_start").is_some() || get("dhcp_limit").is_some()
        || get("lan_netmask").is_some() {
        if !ctx.dhcp_available && get("dhcp_start").is_none()
            && get("dhcp_limit").is_none() {
            // Mask-only change with unreadable dhcp: cannot verify pool.
            return Err("dhcp config unreadable; refusing netmask change".into());
        }
        let start: u32 = match get("dhcp_start") {
            Some(v) => v.parse()
                .map_err(|_| format!("dhcp_start {v:?} invalid"))?,
            None => ctx.dhcp_start
                .ok_or("current dhcp_start unreadable; give dhcp_start")?,
        };
        let limit: u32 = match get("dhcp_limit") {
            Some(v) => v.parse()
                .map_err(|_| format!("dhcp_limit {v:?} invalid"))?,
            None => ctx.dhcp_limit
                .ok_or("current dhcp_limit unreadable; give dhcp_limit")?,
        };
        let mask = eff_lan_mask
            .ok_or("LAN netmask unreadable; refusing dhcp pool change")?;
        let ones = u32::from(mask).count_ones();
        let host_max: u64 = (1u64 << (32 - ones)) - 2;
        if start == 0 || start as u64 + limit as u64 - 1 > host_max {
            return Err(format!(
                "dhcp pool start {start} + limit {limit} exceeds LAN subnet                  host range (max offset {host_max}); shrink start or limit"));
        }
        // Pool must not contain the router LAN IP offset.
        if let Some(ip) = eff_lan_ip {
            let (net, _) = subnet_bounds(ip, mask);
            let lan_off = (u32::from(ip) - net) as u64;
            if lan_off >= start as u64
                && lan_off < start as u64 + limit as u64 {
                return Err("dhcp pool contains the router LAN IP".into());
            }
        }
    }
    if static_given == 3 {
        let wip = validate_ipv4(get("wan_ip").unwrap(), "wan_ip")?;
        let wmask = validate_netmask(get("wan_netmask").unwrap())?;
        if let (Some(lip), Some(lmask)) = (eff_lan_ip, eff_lan_mask) {
            if subnets_overlap(wip, wmask, lip, lmask) {
                return Err("WAN subnet overlaps LAN subnet".into());
            }
        }
    }
    if lease_given == 3 {
        let name = get("lease_name").unwrap();
        let mac = validate_mac(get("lease_mac").unwrap())?;
        let ip = validate_ipv4(get("lease_ip").unwrap(), "lease_ip")?;
        let sec_name = format!("host_{}", name.replace('-', "_"));
        for h in &ctx.hosts {
            if h.name.as_deref() == Some(sec_name.as_str()) {
                if h.get("name").map(|n| n != name).unwrap_or(false) {
                    return Err(format!(
                        "lease name {name:?} collides with existing host"));
                }
                continue;
            }
            if h.get("mac").map(|m| m.to_ascii_lowercase())
                == Some(mac.clone()) {
                return Err("lease_mac already used by another static lease".into());
            }
            if h.get("ip") == Some(get("lease_ip").unwrap()) {
                return Err("lease_ip already used by another static lease".into());
            }
        }
        if let (Some(lip), Some(lmask)) = (eff_lan_ip, eff_lan_mask) {
            let (net, bcast) = subnet_bounds(lip, lmask);
            let v = u32::from(ip);
            if v <= net || v >= bcast
                || (v & u32::from(lmask)) != net {
                return Err("lease_ip is not in the LAN subnet".into());
            }
            if ip == lip {
                return Err("lease_ip is the router LAN IP".into());
            }
        }
    }
    if get("wifi_encryption").is_some() && get("wifi_key").is_none()
        && !ctx.wifi_key_present {
        return Err("wifi_encryption needs an existing wifi key or                     wifi_key in the same apply".into());
    }
    if fwd_given == 5 {
        let name = get("fwd_name").unwrap();
        let proto = get("fwd_proto").unwrap();
        let sport = validate_port(get("fwd_src_dport").unwrap(),
                                  "fwd_src_dport")?;
        let sec_name = format!("fwd_{}", name.replace('-', "_"));
        let proto_set = |p: &str| -> Vec<String> {
            match p {
                "tcpudp" | "all" => vec!["tcp".into(), "udp".into()],
                other => other.split([' ', ','])
                    .filter(|x| !x.is_empty()).map(|x| x.to_string()).collect(),
            }
        };
        let new_protos = proto_set(proto);
        for r in &ctx.redirects {
            if r.name.as_deref() == Some(sec_name.as_str())
                || r.get("name") == Some(name) { continue; }
            if r.get("enabled") == Some("0") { continue; }
            if let Some(src) = r.get("src") {
                if src != "wan" { continue; }
            }
            let rproto = r.get("proto").unwrap_or("tcpudp");
            if !proto_set(rproto).iter().any(|p| new_protos.contains(p)) {
                continue;
            }
            // src_dport may be a range "8000-8010" or list.
            let mut hit = false;
            if let Some(spec) = r.get("src_dport") {
                for part in spec.split([' ', ',']) {
                    if let Some((a, b)) = part.split_once('-') {
                        if let (Ok(a), Ok(b)) =
                            (a.parse::<u16>(), b.parse::<u16>()) {
                            if sport >= a && sport <= b { hit = true; }
                        }
                    } else if part.parse::<u16>() == Ok(sport) {
                        hit = true;
                    }
                }
            }
            if hit {
                return Err(format!(
                    "port forward {proto}/{sport} already used by another                      redirect; pick a different external port"));
            }
        }
        if let (Some(lan), Some(mask)) = (ctx.lan_ip, ctx.lan_mask) {
            let dest = validate_ipv4(get("fwd_dest_ip").unwrap(),
                                     "fwd_dest_ip")?;
            if u32::from(dest) & u32::from(mask)
                != u32::from(lan) & u32::from(mask) {
                return Err("fwd_dest_ip is not in the LAN subnet".into());
            }
            if dest == lan {
                return Err("fwd_dest_ip is the router itself; refusing                             to expose management via WAN".into());
            }
            check_host_in_subnet(dest, mask, "fwd_dest_ip")?;
        }
    }
    if let Some(name) = get("fwd_delete") {
        validate_hostname(name)?;
        if fwd_given == 5 && get("fwd_name") == Some(name) {
            return Err("cannot add and delete the same forward".into());
        }
        if !ctx.firewall_available {
            return Err("firewall config unreadable; refusing fwd_delete".into());
        }
        let sec_name = format!("fwd_{}", name.replace('-', "_"));
        if !ctx.redirects.iter()
            .any(|r| r.name.as_deref() == Some(sec_name.as_str())) {
            return Err(format!("port forward {name:?} not found"));
        }
    }
    let mut changes = Vec::new();
    let mut done: Vec<&str> = Vec::new();
    for (key, value) in &fields {
        let grp = if matches!(key.as_str(),
                "lease_name" | "lease_mac" | "lease_ip") { Some("lease") }
            else if matches!(key.as_str(), "wan_ip" | "wan_netmask"
                             | "wan_gateway" | "wan_dns") { Some("static") }
            else if matches!(key.as_str(), "wan_username" | "wan_password") {
                Some("pppoe") }
            else if matches!(key.as_str(), "fwd_name" | "fwd_src_dport"
                             | "fwd_dest_ip" | "fwd_dest_port" | "fwd_proto") {
                Some("fwd") }
            else if matches!(key.as_str(), "warp_enabled"
                | "warp_peer_pubkey" | "warp_endpoint" | "warp_address4"
                | "warp_address6" | "warp_reserved" | "warp_mtu"
                | "warp_dns" | "warp_private_key") { Some("warp") }
            else { None };
        if key == "wifi_device" { continue; }
        if key == "fwd_delete" {
            changes.push(format!("!delsec firewall.fwd_{}",
                                 value.replace('-', "_")));
            continue;
        }
        match grp {
            Some(g) => {
                if done.contains(&g) { continue; }
                done.push(g);
                changes.extend(match g {
                    "lease" => lease_changes(get("lease_name").unwrap(),
                        get("lease_mac").unwrap(), get("lease_ip").unwrap())?,
                    "static" => wan_static_changes(get("wan_ip").unwrap(),
                        get("wan_netmask").unwrap(), get("wan_gateway").unwrap(),
                        get("wan_dns"))?,
                    "pppoe" => wan_pppoe_changes(get("wan_username").unwrap(),
                        get("wan_password").unwrap())?,
                    "warp" => {
                        let saved = if ctx.warp_enabled {
                            None
                        } else {
                            Some(ctx.current_dns.clone())
                        };
                        if get("warp_enabled") == Some("0")
                            && warp_params != 3 {
                            warp_disable_changes(ctx)
                        } else if warp_params != 3 {
                            let (pubkey, endpoint, addr4, addr6,
                                 reserved, mtu, existing_dns) =
                                ctx.warp_existing.clone().ok_or(
                                    "warp existing parameters unreadable;                                      give the full parameter group")?;
                            warp_enable_changes(&WarpParams {
                                peer_pubkey: &pubkey,
                                endpoint: &endpoint,
                                address4: &addr4,
                                address6: addr6.as_deref(),
                                reserved: reserved.as_deref(),
                                mtu: mtu.as_deref(),
                                dns: get("warp_dns")
                                    .filter(|d| !d.trim().is_empty())
                                    .or(existing_dns.as_deref()),
                                private_key: None,
                                lan_wan_forwardings:
                                    ctx.lan_wan_forwardings.clone(),
                                other_zones: ctx.warp_other_zones.clone(),
                                saved_dns: saved,
                            })?
                        } else {
                            let opt = |k: &str| get(k)
                                .filter(|v| !v.trim().is_empty());
                            let mut c = warp_enable_changes(&WarpParams {
                                peer_pubkey: get("warp_peer_pubkey").unwrap(),
                                endpoint: get("warp_endpoint").unwrap(),
                                address4: get("warp_address4").unwrap(),
                                address6: opt("warp_address6"),
                                reserved: opt("warp_reserved"),
                                mtu: opt("warp_mtu"),
                                dns: opt("warp_dns"),
                                private_key: opt("warp_private_key"),
                                lan_wan_forwardings:
                                    ctx.lan_wan_forwardings.clone(),
                                other_zones: ctx.warp_other_zones.clone(),
                                saved_dns: saved,
                            })?;
                            if get("warp_enabled") == Some("0") {
                                c.retain(|x| x != "network.warp.disabled=0");
                                c.extend(warp_disable_changes(ctx));
                            }
                            c
                        }
                    }
                    _ => fwd_changes(get("fwd_name").unwrap(),
                        get("fwd_src_dport").unwrap(), get("fwd_dest_ip").unwrap(),
                        get("fwd_dest_port").unwrap(), get("fwd_proto").unwrap())?,
                });
            }
            None => changes.extend(whitelist_changes_dev(
                key, value, wifi_dev, wifi_iface, wifi_band.as_deref())?),
        }
    }
    Ok(changes)
}
/// Constant-time token comparison (length must match; all bytes
/// folded, no early exit on mismatch).
fn token_ok(provided: Option<&str>, expected: &str) -> bool {
    if expected.trim().is_empty() { return false; }
    let p = match provided { Some(p) => p.trim().as_bytes(), None => return false };
    let e = expected.as_bytes();
    p.len() == e.len()
        && p.iter().zip(e).fold(0u8, |a, (x, y)| a | (x ^ y)) == 0
}
/// Same-origin check for browser writes: no Origin (curl / local
/// tooling) passes and relies on the token; a present Origin must
/// match the Host header exactly (CSRF guard).
fn origin_ok(origin: Option<&str>, host: Option<&str>) -> bool {
    let o = match origin { Some(o) if !o.is_empty() => o, _ => return true };
    if !(o.starts_with("http://") || o.starts_with("https://")) {
        return false;
    }
    let auth = o.split("://").nth(1).unwrap_or(o)
        .split('/').next().unwrap_or("");
    match host {
        Some(h) => auth.eq_ignore_ascii_case(h.trim()),
        None => false,
    }
}
fn gen_token() -> io::Result<String> {
    let mut buf = [0u8; 32];
    fs::File::open("/dev/urandom")?.read_exact(&mut buf)?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}
/// Resolve the effective write token: configured (UCI option token
/// via OWRT_CTRL_TOKEN) wins; else <state_dir>/token if it holds a
/// plausible token (>=32 chars); else generate one, persist it
/// 0600 with create_new, and use it. Auth is never off.
fn resolve_token(s: &Settings) -> Result<String, String> {
    if let Some(t) = &s.token {
        let t = t.trim();
        if t.len() >= 32 { return Ok(t.to_string()); }
        if !t.is_empty() {
            eprintln!("owrt-ctrl: configured token shorter than 32 chars;                        ignoring it and using generated token");
        }
    }
    ensure_state_dir(s)?;
    let path = s.state_dir.join("token");
    // Cache with mtime+len invalidation (B4/E4): no per-request
    // reread, but an external rotation is picked up. If the file
    // disappears after we have served a token, keep serving the
    // cached one and log loudly instead of silently rotating and
    // locking the user out.
    static CACHE: Mutex<Option<(PathBuf, SystemTime, u64, String)>> =
        Mutex::new(None);
    let meta = fs::metadata(&path).ok();
    {
        let cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((cp, mt, len, tok)) = &*cache {
            if *cp == path {
                match &meta {
                    Some(m) if m.modified().ok() == Some(*mt)
                        && m.len() == *len => return Ok(tok.clone()),
                    None => {
                        eprintln!("owrt-ctrl: token file disappeared;                                    keeping cached token (restore the file                                    or restart to rotate)");
                        return Ok(tok.clone());
                    }
                    _ => {}
                }
            }
        }
    }
    if let Ok(existing) = fs::read_to_string(&path) {
        let existing = existing.trim();
        if existing.len() >= 32 {
            // Repair permissions on an existing token file.
            let _ = fs::set_permissions(&path,
                fs::Permissions::from_mode(0o600));
            let tok = existing.to_string();
            if let Some(m) = &meta {
                let mut cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
                *cache = Some((path.clone(),
                    m.modified().unwrap_or(UNIX_EPOCH), m.len(), tok.clone()));
            }
            return Ok(tok);
        }
        let _ = fs::remove_file(&path);
    }
    let token = gen_token().map_err(|e| format!("generate token: {e}"))?;
    match fs::OpenOptions::new().write(true).create_new(true)
        .mode(0o600).open(&path) {
        Ok(mut f) => {
            f.write_all(token.as_bytes()).map_err(|e| e.to_string())?;
            f.sync_all().map_err(|e| e.to_string())?;
            drop(f);
            sync_dir(&s.state_dir)?;
            if let Ok(m) = fs::metadata(&path) {
                let mut cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
                *cache = Some((path.clone(),
                    m.modified().unwrap_or(UNIX_EPOCH), m.len(), token.clone()));
            }
            Ok(token)
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            fs::read_to_string(&path).map(|t| t.trim().to_string())
                .map_err(|e| e.to_string())
        }
        Err(e) => Err(format!("write token file: {e}")),
    }
}
/// Rotate the generated token (panel action). Configured tokens
/// are managed via UCI and refuse rotation here.
fn rotate_token(s: &Settings) -> Result<String, String> {
    if let Some(t) = &s.token {
        if t.trim().len() >= 32 {
            return Err("token is configured via UCI; change it there".into());
        }
    }
    let _guard = lock_state(s)?;
    let token = gen_token().map_err(|e| e.to_string())?;
    atomic_write(&s.state_dir.join("token"), token.as_bytes(), 0o600)?;
    Ok(token)
}


// ---------- stage 4: upgrade guard ----------
// sysupgrade is only ever invoked on the fixed image path (never a
// caller-supplied path or shell string), after size/board/sha256
// checks and a `sysupgrade -T` dry test. A pending config
// transaction or an existing upgrade marker refuses the upgrade.
// Before spawning, a config snapshot and `sysupgrade -b` backup are
// taken and a marker is written; the spawn is detached because
// sysupgrade stops services (including this one) and reboots.
const UPGRADE_MIN_BYTES: u64 = 1024 * 1024; // 1 MiB
const UPGRADE_MAX_BYTES: u64 = 235520 * 1024; // IMAGE_SIZE 235520k
fn upgrade_image() -> PathBuf {
    PathBuf::from(env::var("OWRT_CTRL_UPGRADE_IMAGE")
        .unwrap_or_else(|_| "/tmp/owrt-upgrade.bin".into()))
}
fn sysupgrade_bin() -> String {
    env::var("OWRT_CTRL_SYSUPGRADE").unwrap_or_else(|_| "sysupgrade".into())
}
fn upgrade_marker(s: &Settings) -> PathBuf { s.state_dir.join("upgrade.marker") }
/// boot_id recorded in the marker: None = no marker file,
/// Some(None) = legacy marker without boot_id (0.4.0), Some(Some(b)).
#[allow(dead_code)]
enum MarkerState { Absent, Legacy, Boot(String), Corrupt(String) }
fn marker_state(s: &Settings) -> MarkerState {
    let text = match fs::read_to_string(upgrade_marker(s)) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return MarkerState::Absent;
        }
        Err(e) => return MarkerState::Corrupt(e.to_string()),
    };
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("boot_id=") {
            let v = v.trim();
            if !v.is_empty() { return MarkerState::Boot(v.to_string()); }
        }
    }
    MarkerState::Legacy
}
fn marker_boot_id(s: &Settings) -> Option<Option<String>> {
    let text = fs::read_to_string(upgrade_marker(s)).ok()?;
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("boot_id=") {
            let v = v.trim();
            if !v.is_empty() { return Some(Some(v.to_string())); }
        }
    }
    Some(None)
}
/// Caller must hold the state lock. Clears (and logs) a marker from
/// a previous boot -- the upgrade it guarded has rebooted past.
/// Same-boot marker stays (refuses a second upgrade); a legacy
/// marker without boot_id is NEVER auto-cleared (cannot prove the
/// upgrade happened); unreadable current boot_id is an error so
/// upgrade() refuses instead of guessing.
fn clear_stale_marker(s: &Settings) -> Result<bool, String> {
    match marker_boot_id(s) {
        None => Ok(false),
        Some(None) => {
            eprintln!("owrt-ctrl: legacy upgrade marker without boot_id kept;                        remove /etc/owrt-ctrl/upgrade.marker manually only if no upgrade is in flight");
            Ok(false)
        }
        Some(Some(marked)) => {
            let current = boot_id()
                .ok_or("boot_id unreadable; refusing to judge upgrade marker")?;
            if marked == current { return Ok(false); }
            fs::remove_file(upgrade_marker(s))
                .map_err(|e| format!("remove stale upgrade marker: {e}"))?;
            sync_dir(&s.state_dir)?;
            eprintln!("owrt-ctrl: cleared upgrade marker from previous boot ({marked} != {current})");
            Ok(true)
        }
    }
}
/// Keep only the newest `keep` backup-*.tar.gz in state_dir
/// (mtime order, name tiebreak; `protect` is never deleted).
/// Caller must hold the state lock.
fn prune_backups(s: &Settings, keep: usize, protect: Option<&Path>) {
    let mut files: Vec<(SystemTime, PathBuf)> = match fs::read_dir(&s.state_dir) {
        Ok(rd) => rd.flatten().map(|e| e.path())
            .filter(|p| p.is_file() && p.file_name()
                .map(|n| { let n = n.to_string_lossy();
                           n.starts_with("backup-") && n.ends_with(".tar.gz") })
                .unwrap_or(false))
            .map(|p| (fs::metadata(&p).and_then(|m| m.modified())
                        .unwrap_or(UNIX_EPOCH), p))
            .collect(),
        Err(_) => return,
    };
    files.sort();
    let mut excess = files.len().saturating_sub(keep);
    for (_, old) in &files {
        if excess == 0 { break; }
        if protect.map(|p| p == old.as_path()).unwrap_or(false) { continue; }
        match fs::remove_file(old) {
            Ok(()) => {
                eprintln!("owrt-ctrl: pruned old config backup {}", old.display());
                excess -= 1;
            }
            Err(e) => {
                eprintln!("owrt-ctrl: prune backup {}: {e}", old.display());
                break;
            }
        }
    }
}
#[derive(Debug, Clone)]
struct UpgradeInfo { image: PathBuf, size: u64, board: String, sha256: String, pending: bool, marker: bool }
#[derive(Debug)]
struct UpgradeStarted { info: UpgradeInfo, snapshot: PathBuf, backup: PathBuf }

fn upgrade_json(s: &Settings) -> String {
    let image = upgrade_image();
    let size = fs::metadata(&image).ok().filter(|m| m.is_file()).map(|m| m.len());
    format!("{{\"image\":\"{}\",\"present\":{},\"size\":{},\"marker\":{}}}",
        esc(&image.display().to_string()), size.is_some(),
        jnum(size), upgrade_marker(s).exists())
}

/// Optional form body for upgrade endpoints: only `sha256=<64 hex>`.
fn parse_sha_body(body: &str) -> Result<Option<String>, String> {
    let mut sha = None;
    for pair in body.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=')
            .ok_or_else(|| "bad form field, want sha256=<hex>".to_string())?;
        if url_decode(k)? != "sha256" {
            return Err("unknown key; only sha256 is allowed".into());
        }
        if sha.is_some() { return Err("duplicate key sha256".into()); }
        sha = Some(url_decode(v)?);
    }
    Ok(sha)
}
fn valid_sha256_hex(v: &str) -> bool {
    v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit())
}

/// All pre-flight checks, no state change. Expected sha256 comes
/// from the caller, else OWRT_CTRL_UPGRADE_SHA256, else unchecked
/// (the computed digest is still reported).
fn upgrade_check(s: &Settings, expected_sha: Option<&str>) -> Result<UpgradeInfo, String> {
    let image = upgrade_image();
    let meta = fs::symlink_metadata(&image)
        .map_err(|e| format!("upgrade image {} not readable: {e}", image.display()))?;
    if !meta.is_file() {
        return Err(format!("upgrade image {} is not a regular file", image.display()));
    }
    let size = meta.len();
    if size < UPGRADE_MIN_BYTES {
        return Err(format!("upgrade image too small: {size} < {UPGRADE_MIN_BYTES} bytes"));
    }
    if size > UPGRADE_MAX_BYTES {
        return Err(format!(
            "upgrade image too large: {size} > {UPGRADE_MAX_BYTES} bytes (IMAGE_SIZE)"));
    }
    let board_file = env::var("OWRT_CTRL_BOARD_FILE")
        .unwrap_or_else(|_| "/tmp/sysinfo/board_name".into());
    let board = fs::read_to_string(&board_file)
        .map_err(|e| format!("board name {board_file} unreadable: {e}"))?
        .trim().to_string();
    let expected_board = env::var("OWRT_CTRL_BOARD")
        .unwrap_or_else(|_| "cudy,tr3000-256mb-v1".into());
    if board != expected_board {
        return Err(format!("board mismatch: device is {board:?}, image target {expected_board:?}"));
    }
    let digest = sha256_file(&image)?;
    if let Some(v) = expected_sha {
        if v.trim().is_empty() {
            return Err("sha256 must not be empty".into());
        }
    }
    let expected = expected_sha.map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .or_else(|| env::var("OWRT_CTRL_UPGRADE_SHA256").ok()
            .map(|v| v.trim().to_string()).filter(|v| !v.is_empty()));
    if let Some(exp) = expected {
        if !valid_sha256_hex(&exp) {
            return Err("expected sha256 must be 64 hex characters".into());
        }
        if !digest.eq_ignore_ascii_case(&exp) {
            return Err(format!("sha256 mismatch: image {digest}, expected {exp}"));
        }
    }
    // Official dry test: validates image metadata/compatibility
    // without flashing. Timeout-bounded like every external command.
    let img = image.display().to_string();
    run_cmd_timeout(&sysupgrade_bin(), &["-T", &img], long_cmd_timeout())
        .map_err(|e| format!("sysupgrade -T rejected the image: {e}"))?;
    Ok(UpgradeInfo { image, size, board, sha256: digest,
        pending: read_pending(s).is_some(),
        marker: !matches!(marker_state(s), MarkerState::Absent) })
}

fn upgrade(s: &Settings, expected_sha: Option<&str>) -> Result<UpgradeStarted, String> {
    let _guard = lock_state(s)?;
    clear_stale_marker(s)?;
    let boot = boot_id().ok_or("boot_id unreadable; refusing to upgrade")?;
    if read_pending_strict(s)?.is_some() {
        return Err("a config transaction is pending; confirm or rollback before upgrading".into());
    }
    if !matches!(marker_state(s), MarkerState::Absent) {
        return Err("upgrade marker exists for this boot (or legacy/corrupt marker); an upgrade was already started (remove /etc/owrt-ctrl/upgrade.marker only if it did not happen)".into());
    }
    // sha256 is mandatory for an actual upgrade (G1): the check
    // endpoint reports the digest so the user can confirm it.
    let has_sha = expected_sha.map(|v| !v.trim().is_empty()).unwrap_or(false)
        || env::var("OWRT_CTRL_UPGRADE_SHA256")
            .map(|v| !v.trim().is_empty()).unwrap_or(false);
    if !has_sha {
        return Err("sha256 is required to upgrade; run check first and                     confirm the digest".into());
    }
    let info = upgrade_check(s, expected_sha)?;
    // Copy into the private state dir and upgrade from the copy:
    // /tmp is world-writable, the checked file could be swapped
    // between check and spawn (TOCTOU, G1).
    ensure_state_dir(s)?;
    let private_image = s.state_dir.join("upgrade.bin");
    {
        let data = fs::read(&info.image)
            .map_err(|e| format!("read upgrade image: {e}"))?;
        atomic_write(&private_image, &data, 0o600)?;
    }
    let copy_sha = sha256_file(&private_image)?;
    if copy_sha != info.sha256 {
        let _ = fs::remove_file(&private_image);
        return Err("upgrade image changed during copy; aborted".into());
    }
    let snap = snapshot(s, "pre-upgrade")?;
    // Unique backup name even within the same second (G3).
    let backups = ensure_backups_dir(s)?;
    let mut epoch = now_epoch();
    let backup = loop {
        let b = backups.join(format!("backup-{epoch}.tar.gz"));
        if !b.exists() { break b; }
        epoch += 1;
    };
    let backup_arg = backup.display().to_string();
    run_cmd_timeout(&sysupgrade_bin(), &["-b", &backup_arg], long_cmd_timeout())
        .map_err(|e| format!("config backup (sysupgrade -b) failed, upgrade aborted: {e}"))?;
    match fs::metadata(&backup) {
        Ok(m) if m.is_file() && m.len() > 0 => {
            let _ = fs::set_permissions(&backup,
                fs::Permissions::from_mode(0o600));
        }
        _ => return Err("config backup missing/empty, upgrade aborted".into()),
    }
    let marker_body = format!(
        "image={}
size={}
board={}
sha256={}
snapshot={}
backup={}
epoch={}
boot_id={}
",
        private_image.display(), info.size, info.board, info.sha256,
        snap.display(), backup.display(), now_epoch(), boot);
    {
        let mut f = fs::OpenOptions::new().write(true).create_new(true)
            .mode(0o600).open(upgrade_marker(s))
            .map_err(|e| format!("write upgrade marker: {e}"))?;
        f.write_all(marker_body.as_bytes()).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    sync_dir(&s.state_dir)?;
    // Spawn with output to a log; briefly wait to catch immediate
    // failure (G2) instead of reporting a dead upgrade as started.
    let log_path = s.state_dir.join("upgrade.log");
    let log = fs::OpenOptions::new().create(true).write(true).truncate(true)
        .mode(0o600).open(&log_path).ok();
    let (out, err) = match log {
        Some(f) => {
            let f2 = f.try_clone().ok();
            (Stdio::from(f), f2.map(Stdio::from).unwrap_or_else(Stdio::null))
        }
        None => (Stdio::null(), Stdio::null()),
    };
    let img = private_image.display().to_string();
    let mut child = Command::new(sysupgrade_bin()).arg(&img)
        .stdin(Stdio::null()).stdout(out).stderr(err)
        .spawn()
        .map_err(|e| format!("spawn sysupgrade failed (marker kept): {e}"))?;
    let wait_ms: u64 = env::var("OWRT_CTRL_UPGRADE_SPAWN_WAIT_MS").ok()
        .and_then(|v| v.parse().ok()).unwrap_or(3000).clamp(0, 30000);
    let start = std::time::Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(st)) => {
                // Exited already: real sysupgrade reboots, so an
                // early exit is a failure. Clear marker for retry.
                let _ = fs::remove_file(upgrade_marker(s));
                let _ = sync_dir(&s.state_dir);
                return Err(format!(
                    "sysupgrade exited immediately ({st}); see upgrade.log"));
            }
            Ok(None) => {
                if start.elapsed() >= Duration::from_millis(wait_ms) { break; }
                thread::sleep(Duration::from_millis(100));
            }
            Err(e) => return Err(format!("wait sysupgrade: {e}")),
        }
    }
    prune_backup_dir(s, 5,
        backup.file_name().map(|n| n.to_string_lossy()).as_deref());
    Ok(UpgradeStarted { info, snapshot: snap, backup })
}

// SHA-256 (FIPS 180-4), std-only, streaming over the image file.
fn sha256_file(path: &Path) -> Result<String, String> {
    let mut f = fs::File::open(path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = f.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 { break; }
        h.update(&buf[..n]);
    }
    Ok(h.finish_hex())
}
struct Sha256 { state: [u32; 8], buf: [u8; 64], buflen: usize, total: u64 }
const SHA_K: [u32; 64] = [
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
impl Sha256 {
    fn new() -> Self {
        Sha256 { state: [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                         0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19],
                 buf: [0; 64], buflen: 0, total: 0 }
    }
    fn update(&mut self, mut data: &[u8]) {
        self.total = self.total.wrapping_add(data.len() as u64);
        if self.buflen > 0 {
            let take = (64 - self.buflen).min(data.len());
            self.buf[self.buflen..self.buflen + take].copy_from_slice(&data[..take]);
            self.buflen += take;
            data = &data[take..];
            if self.buflen == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buflen = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buflen = data.len();
        }
    }
    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([block[4*i], block[4*i+1], block[4*i+2], block[4*i+3]]);
        }
        for i in 16..64 {
            let s0 = w[i-15].rotate_right(7) ^ w[i-15].rotate_right(18) ^ (w[i-15] >> 3);
            let s1 = w[i-2].rotate_right(17) ^ w[i-2].rotate_right(19) ^ (w[i-2] >> 10);
            w[i] = w[i-16].wrapping_add(s0).wrapping_add(w[i-7]).wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h) =
            (self.state[0], self.state[1], self.state[2], self.state[3],
             self.state[4], self.state[5], self.state[6], self.state[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h.wrapping_add(s1).wrapping_add(ch)
                .wrapping_add(SHA_K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g; g = f; f = e; e = d.wrapping_add(t1);
            d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        for (i, v) in [a, b, c, d, e, f, g, h].iter().enumerate() {
            self.state[i] = self.state[i].wrapping_add(*v);
        }
    }
    fn finish_hex(mut self) -> String {
        let bitlen = self.total.wrapping_mul(8);
        self.update(&[0x80]);
        while self.buflen != 56 { self.update(&[0]); }
        // Append length without counting it in total.
        let len_bytes = bitlen.to_be_bytes();
        self.buf[56..64].copy_from_slice(&len_bytes);
        let block = self.buf;
        self.compress(&block);
        self.state.iter().map(|v| format!("{v:08x}")).collect()
    }
}

// ---------- stage 8: system surface ----------
// System surface (LuCI removed in stage 9). Read-only endpoints are token-gated
// like stage 5; writes are POST + write_gate. Config writes still
// go through the transaction (apply); service/reboot/backup/
// restore/cron are non-UCI actions with their own guards (white-
// lists, confirm, pending refusal, pre-restore snapshot). No
// arbitrary crontab editing, file browsing, opkg or user/password
// management in this stage.
const SERVICE_WHITELIST: &[&str] = &[
    "network", "firewall", "dnsmasq", "sysntpd", "dropbear",
    "owrt-ctrl", "cron",
];
fn init_dir() -> PathBuf {
    PathBuf::from(env::var("OWRT_CTRL_INIT_DIR")
        .unwrap_or_else(|_| "/etc/init.d".into()))
}
fn service_proc_name(name: &str) -> &str {
    // init script name -> /proc comm name where they differ.
    match name {
        "network" => "netifd",
        "cron" => "crond",
        "sysntpd" => "ntpd",
        other => other,
    }
}
fn service_enabled(name: &str) -> bool {
    let rc = env::var("OWRT_CTRL_RC_DIR")
        .unwrap_or_else(|_| "/etc/rc.d".into());
    match fs::read_dir(&rc) {
        Ok(rd) => rd.flatten().any(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            n.len() > name.len() && n.starts_with('S')
                && n.ends_with(name)
                && n[1..n.len() - name.len()]
                    .chars().all(|c| c.is_ascii_digit())
        }),
        Err(_) => false,
    }
}
fn services_json(_s: &Settings) -> String {
    let items: Vec<String> = SERVICE_WHITELIST.iter().map(|name| format!(
        "{{\"name\":\"{name}\",\"running\":{},\"enabled\":{}}}",
        service_alive(service_proc_name(name)), service_enabled(name)))
        .collect();
    format!("{{\"service\":\"owrt-ctrl\",\"stage\":9,\"services\":[{}]}}",
            items.join(","))
}
fn crontab_path() -> PathBuf {
    PathBuf::from(env::var("OWRT_CTRL_CRONTAB")
        .unwrap_or_else(|_| "/etc/crontabs/root".into()))
}
/// Parse crontab text into (schedule, command) rows; comments and
/// blank lines skipped, commands redacted like log lines.
fn parse_cron(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') { continue; }
        if let Some(rest) = t.strip_prefix('@') {
            let mut it = rest.splitn(2, char::is_whitespace);
            let sched = format!("@{}", it.next().unwrap_or(""));
            let cmd = it.next().unwrap_or("").trim();
            out.push((sched, redact_log_line(cmd)));
            continue;
        }
        let parts: Vec<&str> = t.split_whitespace().collect();
        if parts.len() >= 6 {
            out.push((parts[..5].join(" "),
                      redact_log_line(&parts[5..].join(" "))));
        } else {
            out.push((String::new(), redact_log_line(t)));
        }
    }
    out
}
fn cron_json() -> String {
    match fs::read_to_string(crontab_path()) {
        Ok(text) => {
            let rows: Vec<String> = parse_cron(&text).iter().map(|(sch, cmd)|
                format!("{{\"schedule\":\"{}\",\"command\":\"{}\"}}",
                        esc(sch), esc(cmd))).collect();
            let daily = text.lines()
                .find(|l| l.contains("# owrt-ctrl:daily-reboot"))
                .map(|l| {
                    let p: Vec<&str> = l.split_whitespace().collect();
                    if p.len() >= 2 {
                        format!("{:02}:{:02}",
                                p[1].parse::<u32>().unwrap_or(0),
                                p[0].parse::<u32>().unwrap_or(0))
                    } else { String::new() }
                }).filter(|v| !v.is_empty());
            format!("{{\"service\":\"owrt-ctrl\",\"stage\":9,\"available\":true,\
                     \"daily_reboot\":{},\"entries\":[{}]}}",
                    jstr(daily.as_deref()), rows.join(","))
        }
        Err(_) => "{\"service\":\"owrt-ctrl\",\"stage\":9,\"available\":false,\
                    \"daily_reboot\":null,\"entries\":[]}".into(),
    }
}
fn backups_dir(s: &Settings) -> PathBuf { s.state_dir.join("backups") }
/// Backup filenames are server-generated only: backup-<epoch>.tar.gz.
/// Anything else (path traversal included) is refused.
fn backup_name_ok(name: &str) -> bool {
    match name.strip_prefix("backup-")
        .and_then(|r| r.strip_suffix(".tar.gz")) {
        Some(digits) => !digits.is_empty() && digits.len() <= 20
            && digits.bytes().all(|b| b.is_ascii_digit()),
        None => false,
    }
}
fn list_backups(s: &Settings) -> Vec<(String, u64, u64)> {
    let mut out: Vec<(String, u64, u64)> = match fs::read_dir(backups_dir(s)) {
        Ok(rd) => rd.flatten().filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            if !backup_name_ok(&name) { return None; }
            let m = fs::symlink_metadata(e.path()).ok()?;
            if !m.file_type().is_file() { return None; }
            let mtime = m.modified().ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs()).unwrap_or(0);
            Some((name, m.len(), mtime))
        }).collect(),
        Err(_) => Vec::new(),
    };
    out.sort_by(|a, b| b.2.cmp(&a.2).then(b.0.cmp(&a.0)));
    out
}
fn backup_list_json(s: &Settings) -> String {
    let rows: Vec<String> = list_backups(s).iter().map(|(n, size, mtime)|
        format!("{{\"name\":\"{}\",\"size\":{size},\"mtime\":{mtime}}}", esc(n)))
        .collect();
    format!("{{\"service\":\"owrt-ctrl\",\"stage\":9,\"backups\":[{}]}}",
            rows.join(","))
}
fn prune_backup_dir(s: &Settings, keep: usize, protect: Option<&str>) {
    let mut files = list_backups(s); // newest first
    files.reverse(); // oldest first
    let mut excess = files.len().saturating_sub(keep);
    for (name, _, _) in &files {
        if excess == 0 { break; }
        if protect == Some(name.as_str()) { continue; }
        match fs::remove_file(backups_dir(s).join(name)) {
            Ok(()) => {
                eprintln!("owrt-ctrl: pruned old config backup {name}");
                excess -= 1;
            }
            Err(e) => {
                eprintln!("owrt-ctrl: prune backup {name}: {e}");
                break;
            }
        }
    }
}
fn parse_form(body: &str) -> Result<Vec<(String, String)>, String> {
    let mut fields: Vec<(String, String)> = Vec::new();
    for pair in body.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=')
            .ok_or_else(|| "bad form field, want key=value".to_string())?;
        let key = url_decode(k)?;
        let value = url_decode(v)?;
        if fields.iter().any(|(k, _)| *k == key) {
            return Err(format!("duplicate key {key:?}"));
        }
        fields.push((key, value));
    }
    Ok(fields)
}
fn form_reject_unknown(fields: &[(String, String)], allowed: &[&str])
    -> Result<(), String> {
    for (k, _) in fields {
        if !allowed.contains(&k.as_str()) {
            return Err(format!("unknown key {k:?}"));
        }
    }
    Ok(())
}
fn form_get<'a>(fields: &'a [(String, String)], key: &str)
    -> Option<&'a str> {
    fields.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
}
/// POST /api/service: whitelist init.d control with self-lock
/// guards. Critical services cannot be disabled at all; stopping
/// one auto-recovers after OWRT_CTRL_SERVICE_RECOVER_S (default
/// 120s) unless confirm_stop is posted (F1/A2).
fn service_action(s: &Settings, body: &str) -> Result<String, String> {
    let fields = parse_form(body)?;
    form_reject_unknown(&fields, &["service", "action"])?;
    let name = form_get(&fields, "service")
        .ok_or("service field required")?.to_string();
    let action = form_get(&fields, "action")
        .ok_or("action field required")?.to_string();
    if !SERVICE_WHITELIST.contains(&name.as_str()) {
        return Err(format!("service {name:?} not in whitelist"));
    }
    if !matches!(action.as_str(),
        "start" | "stop" | "restart" | "enable" | "disable" | "confirm_stop") {
        return Err("action must be start, stop, restart, enable, disable \
                    or confirm_stop".into());
    }
    const CRITICAL: &[&str] = &["network", "dropbear", "owrt-ctrl",
                                "firewall", "dnsmasq"];
    if action == "disable" && CRITICAL.contains(&name.as_str()) {
        return Err(format!(
            "refusing to disable {name} (would lose management after reboot)"));
    }
    if name == "owrt-ctrl" && action == "stop" {
        return Err("refusing to stop owrt-ctrl itself (self-lock)".into());
    }
    if name == "network" && action == "stop" {
        return Err("refusing to stop network (locks management plane); use restart".into());
    }
    let stop_marker = s.state_dir.join(format!("service-stop-{name}"));
    if action == "confirm_stop" {
        let _guard = lock_state(s)?;
        let _ = fs::remove_file(&stop_marker);
        return Ok(format!(
            "{{\"service\":\"{}\",\"action\":\"confirm_stop\",\"done\":true}}",
            esc(&name)));
    }
    let _guard = lock_state(s)?;
    if read_pending_strict(s)?.is_some()
        && matches!(name.as_str(), "network" | "firewall")
        && matches!(action.as_str(), "stop" | "restart") {
        return Err("config transaction pending; service action refused".into());
    }
    let script = init_dir().join(&name);
    if !script.exists() {
        return Err(format!("service {name} init script not found"));
    }
    let script_s = script.display().to_string();
    // owrt-ctrl restart would kill this process before the HTTP
    // response; delay it detached (F2).
    if name == "owrt-ctrl" && action == "restart" {
        let script2 = script_s.clone();
        thread::spawn(move || {
            thread::sleep(Duration::from_secs(2));
            let _ = run_cmd_timeout(&script2, &["restart"],
                Duration::from_secs(30));
        });
        return Ok(format!(
            "{{\"service\":\"owrt-ctrl\",\"action\":\"restart\",\"done\":true,\
             \"note\":\"restarting in 2s\"}}"));
    }
    run_cmd_timeout(&script_s, &[action.as_str()], Duration::from_secs(30))
        .map_err(|e| format!("service {name} {action} failed: {e}"))?;
    eprintln!("owrt-ctrl: service {name} {action} via panel/CLI");
    let mut note = String::new();
    if action == "stop" && CRITICAL.contains(&name.as_str()) {
        // Auto-recovery unless confirm_stop arrives in time.
        let recover_s: u64 = env::var("OWRT_CTRL_SERVICE_RECOVER_S").ok()
            .and_then(|v| v.parse().ok()).unwrap_or(120).clamp(1, 3600);
        let token = random_hex(8);
        atomic_write(&stop_marker, token.as_bytes(), 0o600)?;
        let marker2 = stop_marker.clone();
        let script2 = script_s.clone();
        let name2 = name.clone();
        thread::spawn(move || {
            thread::sleep(Duration::from_secs(recover_s));
            let still = fs::read_to_string(&marker2)
                .map(|t| t.trim() == token).unwrap_or(false);
            if still {
                eprintln!("owrt-ctrl: auto-recovering stopped service {name2}");
                let _ = run_cmd_timeout(&script2, &["start"],
                    Duration::from_secs(30));
                let _ = fs::remove_file(&marker2);
            }
        });
        note = format!(",\"auto_recover_seconds\":{recover_s}");
    }
    if matches!(action.as_str(), "start" | "restart") {
        let _ = fs::remove_file(&stop_marker);
    }
    Ok(format!("{{\"service\":\"{}\",\"action\":\"{}\",\"done\":true{note}}}",
               esc(&name), esc(&action)))
}
/// Reboot-pending marker (0.9.2). Content is "boot_id=<id>" so a
/// marker left by a successful reboot is recognisable as previous-
/// boot residue and cleared at boot; the pre-0.9.2 fixed content
/// "1" is legacy. The marker only guards the reboot delay window,
/// it protects no irreversible operation.
fn reboot_marker(s: &Settings) -> PathBuf { s.state_dir.join("reboot.pending") }
enum RebootMarker { Absent, Legacy, Boot(String), Corrupt(String) }
fn valid_boot_id_value(v: &str) -> bool {
    !v.is_empty() && v.len() <= 128
        && v.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}
fn reboot_marker_state(s: &Settings) -> RebootMarker {
    let text = match fs::read_to_string(reboot_marker(s)) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return RebootMarker::Absent;
        }
        Err(e) => return RebootMarker::Corrupt(format!("unreadable: {e}")),
    };
    if text.trim() == "1" { return RebootMarker::Legacy; }
    // Strict: exactly one "boot_id=<id>" line, optional final newline.
    let body = text.strip_suffix('\n').unwrap_or(&text);
    if let Some(v) = body.strip_prefix("boot_id=") {
        if valid_boot_id_value(v) { return RebootMarker::Boot(v.to_string()); }
    }
    RebootMarker::Corrupt(format!("unrecognised content ({} bytes)", text.len()))
}
/// Remove the marker and log the outcome. Err means the marker may
/// still exist; callers must not pretend it was cleared.
fn remove_reboot_marker(s: &Settings, why: &str) -> Result<bool, String> {
    match fs::remove_file(reboot_marker(s)) {
        Ok(()) => {
            sync_dir(&s.state_dir)
                .map_err(|e| format!("sync after removing reboot marker: {e}"))?;
            eprintln!("owrt-ctrl: cleared reboot marker ({why})");
            Ok(true)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => {
            let msg = format!("remove reboot marker ({why}): {e}");
            eprintln!("owrt-ctrl: {msg}");
            Err(msg)
        }
    }
}
/// Caller must hold the state lock. Clears a reboot marker that
/// cannot belong to a reboot still in flight in this boot:
/// previous-boot, legacy "1", or corrupt content (atomic_write
/// cannot produce torn content, so corrupt means tampering or fs
/// damage; keeping it would refuse writes forever, while the
/// marker guards only the delay window). A same-boot marker is
/// kept. Unreadable current boot_id is an error, never treated as
/// cross-boot evidence: a valid-format marker is then kept.
/// Idempotent: absent marker is Ok(false).
fn clear_stale_reboot_marker(s: &Settings) -> Result<bool, String> {
    match reboot_marker_state(s) {
        RebootMarker::Absent => Ok(false),
        RebootMarker::Legacy => remove_reboot_marker(s, "legacy pre-0.9.2 marker"),
        RebootMarker::Corrupt(why) => {
            eprintln!("owrt-ctrl: corrupt reboot marker ({why}); clearing");
            remove_reboot_marker(s, "corrupt marker")
        }
        RebootMarker::Boot(marked) => {
            let current = boot_id()
                .ok_or("boot_id unreadable; refusing to judge reboot marker")?;
            if marked == current { return Ok(false); }
            remove_reboot_marker(s,
                &format!("previous boot {marked} != {current}"))
        }
    }
}
/// Run the reboot command now. On failure the marker is removed
/// (pre-0.9.2 behaviour) so writes are not refused for a reboot
/// that never happened; removal failure is reported, not hidden.
/// On success the marker stays until the next boot clears it.
fn execute_reboot(s: &Settings, cmd: &str) -> Result<(), String> {
    let parts: Vec<&str> = cmd.split_whitespace().collect();
    let ok = !parts.is_empty() && run_cmd(parts[0], &parts[1..]).is_ok();
    if ok { return Ok(()); }
    eprintln!("owrt-ctrl: reboot command failed");
    match remove_reboot_marker(s, "reboot command failed") {
        Ok(_) => Err("reboot command failed; marker removed".into()),
        Err(e) => Err(format!("reboot command failed; {e}")),
    }
}
/// POST /api/reboot: explicit confirm, no pending, no upgrade
/// marker. A reboot-pending marker blocks new write transactions
/// during the delay window (F9). Panel path is async (serve is
/// resident); CLI path is synchronous so the process cannot exit
/// before the delayed command runs (0.9.2).
fn reboot_action(s: &Settings, body: &str) -> Result<String, String> {
    reboot_action_mode(s, body, false)
}
fn reboot_action_mode(s: &Settings, body: &str, sync: bool)
    -> Result<String, String> {
    let fields = parse_form(body)?;
    form_reject_unknown(&fields, &["confirm"])?;
    if form_get(&fields, "confirm") != Some("yes") {
        return Err("reboot needs confirm=yes".into());
    }
    let guard = lock_state(s)?;
    if read_pending_strict(s)?.is_some() {
        return Err("a config transaction is pending; confirm or rollback before reboot".into());
    }
    if !matches!(marker_state(s), MarkerState::Absent) {
        return Err("upgrade marker present; refusing reboot".into());
    }
    // Clear previous-boot/legacy/corrupt residue first; a marker
    // that remains is same-boot (or unjudgeable): a reboot is
    // already in flight, refuse a second one.
    if let Err(e) = clear_stale_reboot_marker(s) {
        eprintln!("owrt-ctrl: reboot marker check before reboot: {e}");
    }
    if reboot_marker(s).exists() {
        return Err("reboot already in progress; refusing another".into());
    }
    let boot = boot_id()
        .ok_or("boot_id unreadable; refusing reboot")?;
    if !valid_boot_id_value(&boot) {
        return Err("boot_id malformed; refusing reboot".into());
    }
    let delay: u64 = env::var("OWRT_CTRL_REBOOT_DELAY_S").ok()
        .and_then(|v| v.parse::<u64>().ok()).unwrap_or(2).clamp(0, 60);
    let cmd = env::var("OWRT_CTRL_REBOOT_CMD")
        .unwrap_or_else(|_| "reboot".into());
    atomic_write(&reboot_marker(s), format!("boot_id={boot}\n").as_bytes(), 0o600)?;
    // Release the lock before the delay: the marker (same boot)
    // is what refuses apply during the window, not the lock.
    drop(guard);
    if sync {
        thread::sleep(Duration::from_secs(delay));
        execute_reboot(s, &cmd)?;
        Ok(format!(
            "{{\"rebooting\":true,\"delay_seconds\":{delay},\"executed\":true}}"))
    } else {
        let s2 = s.clone();
        thread::spawn(move || {
            thread::sleep(Duration::from_secs(delay));
            let _ = execute_reboot(&s2, &cmd);
        });
        Ok(format!("{{\"rebooting\":true,\"delay_seconds\":{delay}}}"))
    }
}
fn ensure_backups_dir(s: &Settings) -> Result<PathBuf, String> {
    ensure_state_dir(s)?;
    let dir = backups_dir(s);
    fs::create_dir_all(&dir)
        .map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod backups 0700: {e}"))?;
    Ok(dir)
}
/// POST /api/backup: sysupgrade -b into state_dir/backups (0700,
/// file 0600), keep 5. Refused while pending (F6). The archive
/// contains credentials; panel warns, download needs a one-time
/// token (A3). Encryption is not available std-only: residual.
fn backup_create(s: &Settings) -> Result<String, String> {
    let _guard = lock_state(s)?;
    if read_pending_strict(s)?.is_some() {
        return Err("config transaction pending; confirm or rollback \
                    before backup".into());
    }
    let dir = ensure_backups_dir(s)?;
    // Rough space guard: need at least 2 MiB free on overlay.
    if let Some((_, _, avail_kb, _)) = disk_stats() {
        if avail_kb < 2048 {
            return Err("not enough free space for backup".into());
        }
    }
    let mut epoch = now_epoch();
    let (name, path) = loop {
        let name = format!("backup-{epoch}.tar.gz");
        let path = dir.join(&name);
        if !path.exists() { break (name, path); }
        epoch += 1;
    };
    let arg = path.display().to_string();
    let r = run_cmd_timeout(&sysupgrade_bin(), &["-b", &arg],
        long_cmd_timeout())
        .map_err(|e| format!("config backup (sysupgrade -b) failed: {e}"));
    if let Err(e) = r {
        let _ = fs::remove_file(&path);
        return Err(e);
    }
    let size = match fs::metadata(&path) {
        Ok(m) if m.is_file() && m.len() > 0 => m.len(),
        _ => {
            let _ = fs::remove_file(&path);
            return Err("config backup missing/empty".into());
        }
    };
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod backup 0600: {e}"))?;
    prune_backup_dir(s, 5, Some(&name));
    Ok(format!("{{\"name\":\"{}\",\"size\":{size},\
                \"warning\":\"backup contains wifi/PPPoE/WARP credentials; \
                store safely, not encrypted\"}}", esc(&name)))
}
const BACKUP_MAX_BYTES: u64 = 32 * 1024 * 1024;
fn backup_download(s: &Settings, name: &str)
    -> Result<(String, Vec<u8>), String> {
    if !backup_name_ok(name) {
        return Err("invalid backup name".into());
    }
    let path = backups_dir(s).join(name);
    let md = fs::symlink_metadata(&path)
        .map_err(|_| format!("backup {name:?} not found"))?;
    if !md.file_type().is_file() {
        return Err(format!("backup {name:?} not a regular file"));
    }
    if md.len() > BACKUP_MAX_BYTES {
        return Err("backup too large to download".into());
    }
    let bytes = fs::read(&path)
        .map_err(|_| format!("backup {name:?} not found"))?;
    Ok((name.to_string(), bytes))
}
/// One-time download tokens (A3): 5-minute expiry, single use,
/// bound to one backup name. Stored hashed-by-name file in state
/// dir; the long-lived panel token never appears in a URL.
fn issue_download_token(s: &Settings, name: &str) -> Result<String, String> {
    if !backup_name_ok(name) {
        return Err("invalid backup name".into());
    }
    let _guard = lock_state(s)?;
    ensure_state_dir(s)?;
    let token = random_hex(16);
    let expiry = now_epoch() + 300;
    atomic_write(&s.state_dir.join("download.token"),
        format!("{name}
{expiry}
{token}
").as_bytes(), 0o600)?;
    Ok(token)
}
fn consume_download_token(s: &Settings, name: &str, token: &str)
    -> Result<(), String> {
    let _guard = lock_state(s)?;
    let path = s.state_dir.join("download.token");
    let text = fs::read_to_string(&path)
        .map_err(|_| "download token invalid or expired".to_string())?;
    // Single use: consume before checking, so reuse always fails.
    let _ = fs::remove_file(&path);
    let mut it = text.lines();
    let (saved_name, expiry, saved_token) =
        (it.next().unwrap_or(""), it.next().unwrap_or(""),
         it.next().unwrap_or(""));
    let expiry: u64 = expiry.parse().unwrap_or(0);
    if saved_name != name || !token_ok(Some(token), saved_token)
        || now_epoch() > expiry {
        return Err("download token invalid or expired".into());
    }
    Ok(())
}
/// Validate a verbose tar listing (`tar -tvzf`): only regular
/// files/directories, relative paths, no `..`, path whitelist,
/// entry count and total size limits, must contain etc/config/.
/// Symlink/hardlink/device/FIFO/setuid entries are refused (F4).
#[allow(dead_code)]
fn validate_tar_entries(listing: &str) -> Result<(), String> {
    validate_tar_listing(listing, false)
}
fn validate_tar_listing(listing: &str, verbose: bool) -> Result<(), String> {
    let mut has_config = false;
    let mut count = 0usize;
    let mut total: u64 = 0;
    let mut seen: Vec<String> = Vec::new();
    for line in listing.lines() {
        let line = line.trim_end();
        if line.trim().is_empty() { continue; }
        count += 1;
        if count > 4096 {
            return Err("restore archive has too many entries".into());
        }
        let (entry, size) = if verbose {
            // -rw-r--r-- owner/group size date time name [-> target]
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 6 {
                return Err(format!("unparseable tar entry {line:?}"));
            }
            let mode = f[0];
            let kind = mode.chars().next().unwrap_or('?');
            if kind != '-' && kind != 'd' {
                return Err(format!(
                    "restore archive has non-regular entry {line:?}"));
            }
            if mode.contains('s') || mode.contains('S')
                || mode.contains('t') || mode.contains('T') {
                return Err("restore archive has setuid/sticky entry".into());
            }
            if line.contains(" -> ") || line.contains(" link to ") {
                return Err("restore archive has link entry".into());
            }
            let size: u64 = f[2].parse().unwrap_or(0);
            // Name is everything after the time field; busybox and
            // GNU tar both put date+time before the name.
            let name = f[5..].join(" ");
            (name, size)
        } else {
            (line.trim().to_string(), 0)
        };
        total = total.saturating_add(size);
        if total > 64 * 1024 * 1024 {
            return Err("restore archive uncompressed size too large".into());
        }
        if entry.starts_with('/') {
            return Err(format!("restore archive has absolute path {entry:?}"));
        }
        let norm = entry.strip_prefix("./").unwrap_or(&entry).to_string();
        if norm.split('/').any(|c| c == "..") {
            return Err(format!("restore archive has .. entry {entry:?}"));
        }
        if seen.contains(&norm) {
            return Err(format!("restore archive duplicates {norm:?}"));
        }
        seen.push(norm.clone());
        // Path whitelist: config + known sysupgrade keep areas.
        let allowed = norm == "etc" || norm == "etc/"
            || norm.starts_with("etc/config/")
            || norm.starts_with("etc/owrt-ctrl/")
            || norm.starts_with("etc/dropbear/")
            || norm.starts_with("etc/crontabs/")
            || matches!(norm.as_str(),
                "etc/shadow" | "etc/passwd" | "etc/group"
                | "etc/sysupgrade.conf" | "etc/rc.local"
                | "etc/hosts" | "etc/TZ");
        if !allowed {
            return Err(format!(
                "restore archive entry {norm:?} not in whitelist"));
        }
        if norm.starts_with("etc/config/") && norm.len() > "etc/config/".len() {
            has_config = true;
        }
    }
    if !has_config {
        return Err("restore archive has no etc/config/ entries".into());
    }
    Ok(())
}
/// POST /api/restore: transactional (A1/F3). Snapshot first, write
/// pending intent, sysupgrade -r (long timeout), reload, health
/// probe; any failure auto-restores the snapshot. Success enters
/// the confirm window: unconfirmed restore auto-rolls-back via
/// watchdog (LAN IP may have changed; reconnect at the new
/// address to confirm, or wait for timeout rollback).
fn restore_backup(s: &Settings, body: &str) -> Result<String, String> {
    let fields = parse_form(body)?;
    form_reject_unknown(&fields, &["name", "confirm"])?;
    let name = form_get(&fields, "name").ok_or("name field required")?
        .to_string();
    if form_get(&fields, "confirm") != Some("yes") {
        return Err("restore needs confirm=yes".into());
    }
    if !backup_name_ok(&name) {
        return Err("invalid backup name".into());
    }
    let _guard = lock_state(s)?;
    if read_pending_strict(s)?.is_some() {
        return Err("a config transaction is pending; confirm or rollback before restore".into());
    }
    let path = backups_dir(s).join(&name);
    let md = fs::symlink_metadata(&path)
        .map_err(|_| format!("backup {name:?} not found"))?;
    if !md.file_type().is_file() || md.len() > BACKUP_MAX_BYTES {
        return Err(format!("backup {name:?} not a regular file/too large"));
    }
    let tar = env::var("OWRT_CTRL_TAR").unwrap_or_else(|_| "tar".into());
    let arg = path.display().to_string();
    let cap = run_capture_timeout(&tar, &["-tvzf", &arg],
                                  long_cmd_timeout())
        .map_err(|e| format!("list restore archive failed: {e}"))?;
    if !cap.success {
        return Err(format!("restore archive unreadable: {}",
                           cap.stderr.trim()));
    }
    validate_tar_listing(&cap.stdout, true)?;
    let now = uptime_now().ok_or("uptime unreadable; refusing restore")?;
    let boot = boot_id().ok_or("boot_id unreadable; refusing restore")?;
    let snap = snapshot(s, "pre-restore")?;
    let mut pending = Pending {
        snapshot: snap.clone(),
        deadline_uptime: now + s.timeout_s as f64 + APPLY_GRACE_S,
        boot_id: boot,
        legacy: false,
        touched: s.configs.clone(),
        token: random_hex(16),
    };
    write_pending(s, &pending)?;
    let do_restore = (|| -> Result<(), String> {
        run_cmd_timeout(&sysupgrade_bin(), &["-r", &arg],
            long_cmd_timeout())
            .map_err(|e| format!("restore (sysupgrade -r) failed: {e}"))?;
        reload_services(s)?;
        let (ok, why) = health_ok();
        if !ok {
            return Err(format!("health probe failed after restore ({why})"));
        }
        Ok(())
    })();
    if let Err(e) = do_restore {
        return Err(apply_fail(s, e));
    }
    match uptime_now() {
        Some(now) => {
            pending.deadline_uptime = now + s.timeout_s as f64;
            if let Err(e) = write_pending(s, &pending) {
                return Err(apply_fail(s,
                    format!("refresh confirm window failed ({e})")));
            }
        }
        None => return Err(apply_fail(s,
            "uptime unreadable after restore".into())),
    }
    drop(_guard);
    if let Err(e) = spawn_watchdog(&pending.token) {
        eprintln!("owrt-ctrl: {e}");
    }
    Ok(format!("{{\"restored\":\"{}\",\"snapshot\":\"{}\",\
                \"confirm_within_seconds\":{},\
                \"note\":\"confirm to keep; unconfirmed restore \
                auto-rolls-back (reconnect at new LAN address if \
                it changed)\"}}",
               esc(&name), esc(&snap.display().to_string()), s.timeout_s))
}
/// POST /api/cron: preset daily-reboot toggle only. Read errors
/// other than NotFound refuse (never wipe the table, F8); .bak
/// failure aborts; cron restart failure rolls back the file.
fn cron_set(s: &Settings, body: &str) -> Result<String, String> {
    let fields = parse_form(body)?;
    form_reject_unknown(&fields, &["cron_reboot_daily"])?;
    let value = form_get(&fields, "cron_reboot_daily")
        .ok_or("cron_reboot_daily field required (HH:MM or off)")?
        .to_string();
    let new_line = if value == "off" {
        None
    } else {
        let (h, m) = value.split_once(':')
            .ok_or("cron_reboot_daily must be HH:MM or off")?;
        if h.len() != 2 || m.len() != 2
            || !h.bytes().all(|b| b.is_ascii_digit())
            || !m.bytes().all(|b| b.is_ascii_digit()) {
            return Err("cron_reboot_daily must be HH:MM or off".into());
        }
        let h: u32 = h.parse().unwrap();
        let m: u32 = m.parse().unwrap();
        if h > 23 || m > 59 {
            return Err("cron_reboot_daily must be HH:MM or off".into());
        }
        Some(format!("{m} {h} * * * /sbin/reboot # owrt-ctrl:daily-reboot"))
    };
    let _guard = lock_state(s)?;
    if read_pending_strict(s)?.is_some() {
        return Err("config transaction pending; cron change refused".into());
    }
    let path = crontab_path();
    let existing = match fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("read crontab: {e}; refusing to overwrite")),
    };
    // Only our exact marker suffix lines are managed (F10).
    let mut lines: Vec<String> = existing.lines()
        .filter(|l| !l.trim_end().ends_with("# owrt-ctrl:daily-reboot"))
        .map(|l| l.to_string()).collect();
    if let Some(line) = &new_line { lines.push(line.clone()); }
    let mut content = lines.join("
");
    if !content.is_empty() { content.push('\n'); }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    let bak = PathBuf::from(format!("{}.bak", path.display()));
    if path.exists() {
        fs::copy(&path, &bak)
            .map_err(|e| format!("backup crontab: {e}; aborting"))?;
        fs::set_permissions(&bak, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod crontab bak: {e}"))?;
    }
    atomic_write(&path, content.as_bytes(), 0o600)?;
    let cron_init = init_dir().join("cron");
    if !cron_init.exists() {
        // Roll back the file: a schedule that never runs must not
        // report success.
        if bak.exists() {
            let _ = fs::copy(&bak, &path);
        }
        return Err("cron init script not found; crontab rolled back".into());
    }
    let script = cron_init.display().to_string();
    let enable_r = run_cmd_timeout(&script, &["enable"],
        Duration::from_secs(30));
    let restart_r = run_cmd_timeout(&script, &["restart"],
        Duration::from_secs(30));
    if let Err(e) = enable_r.and(restart_r) {
        if bak.exists() {
            let _ = fs::copy(&bak, &path);
            let _ = run_cmd_timeout(&script, &["restart"],
                Duration::from_secs(30));
        }
        return Err(format!("cron enable/restart failed ({e}); \
                            crontab rolled back"));
    }
    Ok(format!("{{\"daily_reboot\":{}}}",
               jstr(new_line.as_ref().map(|_| value.as_str()))))
}

// Embedded panel (stage 9 UI): structured cards/tables rendered
// with textContent/createElement only (no HTML string injection),
// light/dark via prefers-color-scheme, responsive grid. The form
// only POSTs whitelisted fields to /api/apply; secrets are
// password inputs cleared after apply. Token in sessionStorage,
// sent as X-Owrt-Token.
const PANEL_HTML: &str = r#"<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>owrt-ctrl 状态面板（0.9.2）</title>
<style>
:root{--bg:#f4f6f8;--card:#fff;--text:#1a1d21;--muted:#6b7280;--border:#e2e6ea;
--accent:#16794c;--accent-text:#fff;--danger:#b3261e;--warn:#9a6a00;--ok:#16794c;
--bad:#b3261e;--input:#fff;--chip:#eef3f0;--shadow:0 1px 3px rgba(16,24,40,.08)}
@media (prefers-color-scheme:dark){:root{--bg:#101418;--card:#1a1f24;--text:#e8ebee;
--muted:#9aa4ae;--border:#2c333a;--accent:#2ea36b;--warn:#ffb020;--ok:#4cc38a;
--bad:#ff6b61;--input:#12161a;--chip:#222a31;--shadow:none}}
*{box-sizing:border-box}
body{font-family:system-ui,-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;
margin:0;background:var(--bg);color:var(--text);font-size:15px;line-height:1.5}
.wrap{max-width:1080px;margin:0 auto;padding:16px 14px 40px}
header{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin:6px 0 14px}
header h1{font-size:20px;margin:0}
.dot{width:11px;height:11px;border-radius:50%;background:var(--muted);flex:none}
.dot.ok{background:var(--ok)}.dot.bad{background:var(--bad)}
.sub{color:var(--muted);font-size:13px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:12px}
.card{background:var(--card);border:1px solid var(--border);border-radius:14px;
padding:14px 16px;box-shadow:var(--shadow);margin:0 0 12px;overflow-x:auto}
.grid .card{margin:0}
.card h2{font-size:15px;margin:0 0 10px;display:flex;justify-content:space-between;align-items:center}
.tag{font-size:11px;color:var(--muted);background:var(--chip);border-radius:20px;padding:2px 9px;font-weight:400}
table{border-collapse:collapse;width:100%;font-size:13.5px}
td,th{padding:4px 10px 4px 0;text-align:left;vertical-align:top;word-break:break-all}
th{color:var(--muted);font-weight:500;white-space:nowrap}
.k{color:var(--muted)}.warn{color:var(--warn)}.bad{color:var(--bad)}.ok{color:var(--ok)}
.meter{height:8px;background:var(--chip);border-radius:6px;overflow:hidden;margin:4px 0 8px}
.meter i{display:block;height:100%;background:var(--accent)}
label{display:block;margin:10px 0 3px;color:var(--muted);font-size:13px}
input,select{background:var(--input);color:var(--text);border:1px solid var(--border);
border-radius:9px;padding:9px 11px;width:100%;font-size:15px}
input:focus,select:focus{outline:2px solid var(--accent);outline-offset:0;border-color:transparent}
.row{display:grid;grid-template-columns:1fr 1fr;gap:10px}
.row3{display:grid;grid-template-columns:1fr 1fr 1fr;gap:10px}
@media (max-width:560px){.row,.row3{grid-template-columns:1fr}}
fieldset{border:1px solid var(--border);border-radius:12px;padding:4px 14px 14px;margin:14px 0 0}
legend{color:var(--muted);font-size:13px;padding:0 6px}
button{background:var(--accent);color:var(--accent-text);border:0;border-radius:10px;
padding:11px 20px;margin:14px 8px 2px 0;cursor:pointer;font-size:15px}
button.danger{background:var(--danger);color:#fff}
button:disabled{opacity:.45;cursor:default}
pre{white-space:pre-wrap;word-break:break-all;font-size:12px;margin:0;
max-height:320px;overflow:auto}
#pending_box{position:sticky;top:10px;z-index:5;border:1px solid var(--warn);
background:var(--card);border-radius:14px;padding:12px 16px;margin:0 0 12px;box-shadow:var(--shadow)}
.empty{color:var(--muted);font-size:13.5px}
</style></head>
<body><div class="wrap">
<header><span class="dot" id="health_dot"></span>
<h1>owrt-ctrl 状态面板</h1><span class="sub">0.9.2 · 唯一管理面板 + WARP 开关 + 系统面 + 网络写（仅可信 LAN 使用，明文 HTTP 无 TLS）</span></header>
<div id="pending_box" style="display:none">
<p class="warn" id="pending_text" style="margin:0"></p>
<button id="btn_confirm">确认保留</button>
<button id="btn_rollback" class="danger">立即回滚</button>
</div>
<div class="grid">
<div class="card"><h2>系统</h2><div id="main">加载中…</div></div>
<div class="card"><h2>网络接口流量</h2><div id="ifaces">加载中…</div></div>
<div class="card"><h2>网络 <span class="tag">只读</span></h2><div id="ro_net">加载中…</div></div>
<div class="card"><h2>无线 <span class="tag">密钥不回显</span></h2><div id="ro_wifi">加载中…</div></div>
<div class="card"><h2>DHCP / 租约 <span class="tag">只读</span></h2><div id="ro_dhcp">加载中…</div></div>
<div class="card"><h2>防火墙 <span class="tag">只读</span></h2><div id="ro_firewall">加载中…</div></div>
</div>
<div class="card" style="margin-top:12px"><h2>系统日志 <span class="tag">可过滤</span></h2>
<div class="row3"><div><label>级别过滤</label>
<select id="log_filter"><option value="">全部</option><option value="err">err</option><option value="warn">warn</option></select></div>
<div><label>自动刷新</label>
<select id="log_auto"><option value="1">开</option><option value="0">关</option></select></div>
<div><button id="btn_logs_refresh" type="button">刷新日志</button></div></div>
<pre id="ro_logs" style="margin-top:10px">加载中…</pre></div>
<div class="card"><h2>设置 <span class="tag">只填要改的项，应用后60秒内确认</span></h2>
<fieldset><legend>系统</legend>
<div class="row"><div><label>主机名 hostname</label>
<input id="f_hostname" maxlength="63" placeholder="例如 myrouter"></div>
<div><label>时区 timezone（常用时区，如 Asia/Shanghai）</label>
<input id="f_timezone" maxlength="64" placeholder="Asia/Shanghai"></div></div>
<label>NTP 服务器（单个主机名，替换现有列表）</label>
<input id="f_ntp_server" maxlength="253" placeholder="例如 ntp.aliyun.com">
</fieldset>
<fieldset><legend>无线（改信道/功率/密码会断开无线客户端）</legend>
<label>射频 wifi_device（0=第一射频，1=第二射频；信道须与频段匹配）</label>
<select id="f_wifi_device"><option value="">0（默认）</option><option value="0">0</option><option value="1">1</option></select>
<div class="row"><div><label>WiFi 名称 SSID</label>
<input id="f_ssid" maxlength="32" placeholder="例如 MyWiFi"></div>
<div><label>信道（auto 或常用信道）</label>
<input id="f_wifi_channel" maxlength="4" placeholder="auto"></div></div>
<div class="row3"><div><label>发射功率 txpower（0-30 dBm）</label>
<input id="f_wifi_txpower" maxlength="2" placeholder="例如 20"></div>
<div><label>加密</label>
<select id="f_wifi_encryption"><option value="">不改</option>
<option value="psk2">psk2</option><option value="sae">sae</option>
<option value="psk-mixed">psk-mixed</option></select></div>
<div><label>WiFi 密码（8-63位，只写不回显）</label>
<input id="f_wifi_key" type="password" maxlength="63" autocomplete="new-password"></div></div>
</fieldset>
<fieldset><legend>LAN / DHCP 地址池</legend>
<div class="row"><div><label>LAN IP（改错会失联，60秒未确认自动恢复）</label>
<input id="f_lan_ip" maxlength="15" placeholder="例如 192.168.1.1"></div>
<div><label>LAN 子网掩码</label>
<input id="f_lan_netmask" maxlength="15" placeholder="255.255.255.0"></div></div>
<div class="row3"><div><label>DHCP 起始地址段</label>
<input id="f_dhcp_start" maxlength="3" placeholder="100"></div>
<div><label>DHCP 地址数量</label>
<input id="f_dhcp_limit" maxlength="3" placeholder="150"></div>
<div><label>租期（如 12h / 7d / infinite）</label>
<input id="f_dhcp_leasetime" maxlength="10" placeholder="12h"></div></div>
<label>静态租约：名称 / MAC / IP（三项一起填）</label>
<div class="row3"><input id="f_lease_name" maxlength="63" placeholder="例如 printer">
<input id="f_lease_mac" maxlength="17" placeholder="aa:bb:cc:dd:ee:ff">
<input id="f_lease_ip" maxlength="15" placeholder="192.168.1.50"></div>
</fieldset>
<fieldset><legend>WAN 上网方式（改错可能断网，60秒未确认自动恢复）</legend>
<label>协议（静态/PPPoE 请填下面对应组，不要同时选）</label>
<select id="f_wan_proto"><option value="">不改</option>
<option value="dhcp">DHCP 自动获取</option></select>
<label>静态 IP 组：IP / 掩码 / 网关（DNS 可选）</label>
<div class="row"><input id="f_wan_ip" maxlength="15" placeholder="IP">
<input id="f_wan_netmask" maxlength="15" placeholder="255.255.255.0"></div>
<div class="row" style="margin-top:8px"><input id="f_wan_gateway" maxlength="15" placeholder="网关">
<input id="f_wan_dns" maxlength="15" placeholder="DNS（可选）"></div>
<label>PPPoE 组：宽带账号 / 密码（密码只写不回显）</label>
<div class="row"><input id="f_wan_username" maxlength="64" placeholder="宽带账号">
<input id="f_wan_password" type="password" maxlength="64" autocomplete="new-password"></div>
</fieldset>
<fieldset><legend>端口转发（WAN → LAN，五项一起填）</legend>
<div class="row3"><input id="f_fwd_name" maxlength="63" placeholder="名称 如 nas">
<input id="f_fwd_src_dport" maxlength="5" placeholder="外部端口">
<select id="f_fwd_proto"><option value="">协议</option>
<option value="tcp">tcp</option><option value="udp">udp</option>
<option value="tcpudp">tcp+udp</option></select></div>
<div class="row" style="margin-top:8px"><input id="f_fwd_dest_ip" maxlength="15" placeholder="内网 IP">
<input id="f_fwd_dest_port" maxlength="5" placeholder="内网端口"></div>
<label>删除已有转发（填名称，单独应用，走护栏可回滚）</label>
<input id="f_fwd_delete" maxlength="63" placeholder="要删除的转发名称">
</fieldset>
<fieldset><legend>防火墙区域策略（慎改 WAN 入站，改错可能暴露路由器）</legend>
<div class="row3"><div><label>LAN 入站</label>
<select id="f_zone_lan_input"><option value="">不改</option><option>ACCEPT</option><option>REJECT</option><option>DROP</option></select></div>
<div><label>LAN 出站</label>
<select id="f_zone_lan_output"><option value="">不改</option><option>ACCEPT</option><option>REJECT</option><option>DROP</option></select></div>
<div><label>LAN 转发</label>
<select id="f_zone_lan_forward"><option value="">不改</option><option>ACCEPT</option><option>REJECT</option><option>DROP</option></select></div></div>
<div class="row3"><div><label>WAN 入站</label>
<select id="f_zone_wan_input"><option value="">不改</option><option>ACCEPT</option><option>REJECT</option><option>DROP</option></select></div>
<div><label>WAN 出站</label>
<select id="f_zone_wan_output"><option value="">不改</option><option>ACCEPT</option><option>REJECT</option><option>DROP</option></select></div>
<div><label>WAN 转发</label>
<select id="f_zone_wan_forward"><option value="">不改</option><option>ACCEPT</option><option>REJECT</option><option>DROP</option></select></div></div>
</fieldset>
<label>令牌（必填：路由器上 cat /etc/owrt-ctrl/token 查看；只存本标签页 sessionStorage，关标签页即清）</label>
<input id="f_token" type="password" placeholder="粘贴令牌">
<button id="btn_token_clear" type="button">清除令牌</button>
<button id="btn_token_rotate" type="button" class="danger">轮换令牌</button>
<button id="btn_apply">应用（60 秒内需确认）</button>
<p id="msg"></p>
</div>
<div class="card"><h2>WARP <span class="tag">Cloudflare · 原生 WireGuard · 默认关闭</span></h2>
<p class="k">参数在你自己的电脑上用官方 WARP 客户端或 wgcf 生成后逐字段填入；路由器不做注册、不装第三方插件。私钥可在路由器本地生成（只显示公钥，私钥永不回显）。启用后流量经 Cloudflare，kill switch 会阻断 LAN 直连外网（含其它区域），DNS 走隧道并关闭 IPv6 RA DNS；客户端 DoH/DoT 无法拦截。端点填域名时隧道建立前靠 WAN DNS 解析。握手失败自动回滚。备份文件含私钥，妥善保管。</p>
<div id="warp_status">加载中…</div>
<div class="row"><div><label>对端公钥 warp_peer_pubkey（44 字符）</label>
<input id="f_warp_peer_pubkey" maxlength="44" placeholder="base64 公钥"></div>
<div><label>端点 warp_endpoint（host:port）</label>
<input id="f_warp_endpoint" maxlength="80" placeholder="engage.cloudflareclient.com:2408"></div></div>
<div class="row3"><div><label>隧道 IPv4（/32）</label>
<input id="f_warp_address4" maxlength="18" placeholder="172.16.0.2/32"></div>
<div><label>隧道 IPv6（/128，可选）</label>
<input id="f_warp_address6" maxlength="43" placeholder="2606:4700:110::2/128"></div>
<div><label>reserved（三字节，可选）</label>
<input id="f_warp_reserved" maxlength="11" placeholder="1,2,3"></div></div>
<div class="row3"><div><label>MTU（1280-1420，可选）</label>
<input id="f_warp_mtu" maxlength="4" placeholder="1280"></div>
<div><label>DNS（可选，默认 1.1.1.1）</label>
<input id="f_warp_dns" maxlength="15" placeholder="1.1.1.1"></div>
<div><label>私钥（可选，只写不回显；留空用本地生成）</label>
<input id="f_warp_private_key" type="password" maxlength="44" autocomplete="new-password"></div></div>
<button id="btn_warp_genkey" type="button">本地生成私钥（只显示公钥）</button>
<button id="btn_warp_on" type="button">启用 WARP</button>
<button id="btn_warp_off" type="button" class="danger">关闭 WARP</button>
<p id="warp_msg"></p>
</div>
<div class="card"><h2>系统 <span class="tag">服务 / 备份 / 重启 / 定时</span></h2>
<p class="k">关键服务不能开机禁用；误停 dnsmasq/firewall/dropbear 后 120 秒自动拉起（点“确认保持停止”才保持）。备份含 WiFi/PPPoE/WARP 私钥且未加密，下载用一次性短时令牌，下载后妥善保管并删除本地副本。恢复是全量替换：恢复前快照，恢复后 60 秒内确认，超时自动回滚。</p>
<div id="sys_services">加载中…</div>
<div class="row" style="margin-top:10px">
<div><button id="btn_backup" type="button">创建配置备份</button></div>
<div><button id="btn_reboot" type="button" class="danger">重启路由器</button></div></div>
<div id="sys_backups" style="margin-top:8px">备份列表加载中…</div>
<label>每日自动重启（HH:MM，留空点关闭则取消）</label>
<div class="row3"><input id="f_cron_reboot" maxlength="5" placeholder="例如 04:30">
<button id="btn_cron_set" type="button">设置</button>
<button id="btn_cron_off" type="button">关闭</button></div>
<p id="sys_msg"></p>
</div>
<div class="card"><h2>固件升级 <span class="tag">守卫</span></h2>
<p class="k">先把固件传到路由器固定路径：scp 固件.bin root@路由器:/tmp/owrt-upgrade.bin<br>
升级前自动校验大小/机型/sha256（必填，先检查看摘要再填）并跑 sysupgrade -T 测试，再快照+备份配置；有待确认事务时拒绝升级。<br><b>升级默认保留配置</b>（keep config），不提供不保留配置升级。</p>
<p id="upgrade_info">升级文件：读取中…</p>
<label>期望 sha256（升级必填，64 位十六进制；先点检查固件看摘要）</label>
<input id="f_sha256" maxlength="64" placeholder="检查后填入摘要">
<button id="btn_upgrade_check">检查固件</button>
<button id="btn_upgrade" class="danger">开始升级（会重启）</button>
<p id="upgrade_msg"></p>
</div>
<p class="sub">系统状态每 3 秒、只读卡每 15 秒自动刷新。所有修改走事务护栏：先快照、健康探测，60 秒内不确认自动回滚。</p>
</div>
<script>
const fmtB=b=>b==null?"—":(b>1073741824?(b/1073741824).toFixed(2)+" GB":b>1048576?(b/1048576).toFixed(1)+" MB":b>1024?(b/1024).toFixed(1)+" KB":b+" B");
const fmtKB=kb=>kb==null?"—":fmtB(kb*1024);
const fmtUp=s=>s==null?"—":Math.floor(s/86400)+"天 "+Math.floor(s%86400/3600)+"时 "+Math.floor(s%3600/60)+"分 "+Math.floor(s%60)+"秒";
const $=id=>document.getElementById(id);
function el(tag,cls,text){const e=document.createElement(tag);if(cls)e.className=cls;
 if(text!=null)e.textContent=text;return e;}
function kvTable(pairs){const t=el("table");
 for(const [k,v] of pairs){const tr=el("tr");tr.append(el("th",null,k),el("td",null,v==null||v===""?"—":String(v)));t.append(tr);}
 return t;}
function listTable(head,rows){if(!rows.length)return el("p","empty","无");
 const t=el("table");const hr=el("tr");
 for(const h of head)hr.append(el("th",null,h));t.append(hr);
 for(const r of rows){const tr=el("tr");
  for(const c of r)tr.append(el("td",null,c==null||c===""?"—":String(c)));t.append(tr);}
 return t;}
function setMsg(id,cls,text){const m=$(id);m.className=cls;m.textContent=text;}
$("f_token").value=sessionStorage.getItem("owrt-ctrl-token")||"";
let tokenTimer=null;
$("f_token").addEventListener("input",e=>{
 clearTimeout(tokenTimer);
 tokenTimer=setTimeout(()=>{
  sessionStorage.setItem("owrt-ctrl-token",e.target.value.trim());
  tick();tickSys();tickRo();tickWarp();
 },400);
});
$("btn_token_clear").onclick=()=>{
 sessionStorage.removeItem("owrt-ctrl-token");$("f_token").value="";
 setMsg("msg","ok","令牌已清除");
};
$("btn_token_rotate").onclick=async()=>{
 if(!confirm("轮换令牌？旧令牌立即失效，新令牌会填入上方输入框。"))return;
 try{
  const d=await post("/api/token/rotate","");
  $("f_token").value=d.token;
  sessionStorage.setItem("owrt-ctrl-token",d.token);
  setMsg("msg","warn","令牌已轮换，请保存新令牌："+d.token);
 }catch(e){setMsg("msg","bad","轮换失败："+e.message);}
};
function writeHeaders(){
 const h={"Content-Type":"application/x-www-form-urlencoded"};
 const t=$("f_token").value.trim();
 if(t)h["X-Owrt-Token"]=t;
 return h;
}
async function post(path,body){
 const r=await fetch(path,{method:"POST",headers:writeHeaders(),body:body||""});
 const d=await r.json().catch(()=>({}));
 if(!r.ok)throw new Error(d.error||("HTTP "+r.status));
 return d;
}
const FIELDS=["hostname","lan_ip","ssid","timezone","ntp_server","wifi_device","wifi_channel",
"wifi_txpower","wifi_encryption","wifi_key","lease_name","lease_mac","lease_ip",
"lan_netmask","dhcp_start","dhcp_limit","dhcp_leasetime","wan_proto","wan_ip",
"wan_netmask","wan_gateway","wan_dns","wan_username","wan_password","fwd_name",
"fwd_src_dport","fwd_dest_ip","fwd_dest_port","fwd_proto","fwd_delete","zone_lan_input",
"zone_lan_output","zone_lan_forward","zone_wan_input","zone_wan_output","zone_wan_forward"];
$("btn_apply").onclick=async()=>{
 const p=new URLSearchParams();
 const NO_TRIM=new Set(["wifi_key","wan_password","ssid","warp_private_key"]);
 for(const k of FIELDS){
  const raw=$("f_"+k).value;
  const v=NO_TRIM.has(k)?raw:raw.trim();
  if(v)p.set(k,v);
 }
 if(![...p.keys()].length){setMsg("msg","warn","至少填一项");return;}
 const warns=[];
 const zl=$("f_zone_lan_input").value,zw=$("f_zone_wan_input").value;
 if(zl==="DROP"||zl==="REJECT")warns.push("LAN 入站改成 "+zl+" 会锁住管理面（服务端会拒绝此类自锁改动）。");
 if($("f_zone_lan_output").value&&$("f_zone_lan_output").value!=="ACCEPT")warns.push("LAN 出站非 ACCEPT 会断开管理面回程（服务端会拒绝）。");
 if($("f_zone_lan_forward").value==="DROP"||$("f_zone_lan_forward").value==="REJECT")warns.push("LAN 转发改成 DROP/REJECT 后内网设备无法上网。");
 if(zw==="ACCEPT")warns.push("WAN 入站改成 ACCEPT 会把路由器管理面暴露到外网，风险很高。");
 if($("f_zone_wan_output").value&&$("f_zone_wan_output").value!=="ACCEPT")warns.push("WAN 出站非 ACCEPT 会断外网（服务端会拒绝）。");
 if($("f_zone_wan_forward").value==="ACCEPT")warns.push("WAN 转发 ACCEPT 风险很高。");
 if(p.has("wan_proto")||p.has("wan_ip")||p.has("wan_username"))
  warns.push("改 WAN 上网方式：应用后会等最多 20 秒确认 WAN 拿到 IP，PPPoE 拨号慢可能超时自动回滚；改错断网，60 秒未确认自动恢复。");
 if(p.has("fwd_delete"))warns.push("将删除端口转发 "+p.get("fwd_delete")+"，60 秒内不确认自动恢复。");
 if(warns.length&&!confirm(warns.join("\n\n")+"\n\n确认继续？"))return;
 try{
  const d=await post("/api/apply",p.toString());
  for(const k of FIELDS)$("f_"+k).value="";
  setMsg("msg","warn","已应用，"+d.confirm_within_seconds+" 秒内点确认保留，否则自动回滚");
  tick();
 }catch(e){setMsg("msg","bad","应用失败："+e.message);}
};
$("btn_confirm").onclick=async()=>{
 try{await post("/api/confirm");setMsg("msg","ok","已确认保留");tick();}
 catch(e){setMsg("msg","bad","确认失败："+e.message);}
};
function shaBody(){
 const v=$("f_sha256").value.trim();
 return v?("sha256="+encodeURIComponent(v)):"";
}
$("btn_upgrade_check").onclick=async()=>{
 try{
  const d=await post("/api/upgrade-check",shaBody());
  setMsg("upgrade_msg","ok","检查通过："+d.size+" 字节，机型 "+d.board+"，sha256 "+d.sha256+"（默认保留配置）"
   +(d.pending?" 注意：有待确认事务，升级会被拒绝":"")
   +(d.marker?" 注意：已有升级标记，升级会被拒绝":""));
 }catch(e){setMsg("upgrade_msg","bad","检查失败："+e.message);}
};
$("btn_upgrade").onclick=async()=>{
 if(!confirm("确认升级？路由器将重启，默认保留配置，升级前会自动快照并备份配置。"))return;
 try{
  const d=await post("/api/upgrade",shaBody());
  setMsg("upgrade_msg","warn","升级已启动，备份："+d.backup+"，等待重启…");
 }catch(e){setMsg("upgrade_msg","bad","升级被拒绝："+e.message);}
};
$("btn_rollback").onclick=async()=>{
 try{await post("/api/rollback");setMsg("msg","ok","已回滚");tick();}
 catch(e){setMsg("msg","bad","回滚失败："+e.message);}
};
let tickBusy=false;
async function tick(){
 if(tickBusy)return;tickBusy=true;
 try{
  const d=await (await fetch("/api/system",{headers:writeHeaders()})).json();
  const m=d.memory||{},disk=d.disk;
  const box=$("main");box.replaceChildren();
  box.append(kvTable([
   ["运行时间",fmtUp(d.uptime_seconds)],
   ["负载 (1/5/15分)",d.loadavg?d.loadavg.join(" / "):null],
   ["内存","总 "+fmtKB(m.total_kb)+" · 可用 "+fmtKB(m.available_kb)+" · 空闲 "+fmtKB(m.free_kb)],
   ["磁盘",disk?("挂载 "+disk.mount+" · 总 "+fmtKB(disk.total_kb)+" · 已用 "+fmtKB(disk.used_kb)+" · 可用 "+fmtKB(disk.available_kb)):null],
   ["健康",(d.healthy?"正常":"异常")+(d.health?"（"+d.health+"）":"")],
   ["待确认事务",d.pending?(d.pending.seconds_left+" 秒后未确认将自动回滚"):"无"],
  ]));
  if(m.total_kb&&m.available_kb!=null){
   const meter=el("div","meter");const bar=el("i");
   bar.style.width=Math.min(100,Math.max(0,100*(1-m.available_kb/m.total_kb)))+"%";
   meter.append(bar);box.append(meter);
  }
  $("health_dot").className="dot "+(d.healthy?"ok":"bad");
  $("pending_box").style.display=d.pending?"block":"none";
  if(d.pending)$("pending_text").textContent="待确认："+d.pending.seconds_left+" 秒后自动回滚，确认无误请点确认保留";
  $("btn_apply").disabled=!!d.pending;
  for(const id of ["btn_warp_on","btn_warp_off","btn_warp_genkey",
   "btn_backup","btn_reboot","btn_cron_set","btn_cron_off"])
   $(id).disabled=!!d.pending;
  const u=d.upgrade||{};
  $("upgrade_info").textContent="升级文件 "+(u.image||"/tmp/owrt-upgrade.bin")+"："+(u.present?(u.size+" 字节"):"未上传")+(u.marker?"（已有升级标记，拒绝重复升级）":"");
  $("btn_upgrade").disabled=!!d.pending||!u.present||!!u.marker;
  $("ifaces").replaceChildren(listTable(["接口","接收","发送"],
   (d.interfaces||[]).map(i=>[i.name,fmtB(i.rx_bytes),fmtB(i.tx_bytes)])));
 }catch(e){const b=$("main");b.replaceChildren(el("span","bad","读取失败："+e));}
 finally{tickBusy=false;}
}
tick();setInterval(tick,3000);
function renderNet(d){const box=$("ro_net");box.replaceChildren();
 if(!d.available){box.append(el("p","empty","network 配置不可读"));return;}
 box.append(listTable(["接口","协议","设备","IP","网关","DNS"],
  (d.interfaces||[]).map(i=>[i.name+(i.disabled?"（禁用）":""),i.proto,i.device,
   i.ipaddr?(i.ipaddr+(i.netmask?" / "+i.netmask:"")):null,i.gateway,(i.dns||[]).join(", ")])));
 box.append(el("p","k","默认网关："+(d.default_gateway||"—")));
}
function renderWifi(d){const box=$("ro_wifi");box.replaceChildren();
 if(!d.available){box.append(el("p","empty","wireless 配置不可读"));return;}
 box.append(listTable(["射频","信道","模式","功率","国家"],
  (d.devices||[]).map(x=>[x.name+(x.disabled?"（禁用）":""),x.channel,x.htmode,x.txpower,x.country])));
 box.append(listTable(["SSID","网络","加密","密钥"],
  (d.interfaces||[]).map(x=>[(x.ssid||"—")+(x.disabled?"（禁用）":""),x.network,x.encryption,x.key_present?"已设置":"未设置"])));
 box.append(el("p","k","已连接客户端："+(d.stations_available?(d.stations||[]).length:"不可读")));
 if((d.stations||[]).length)box.append(listTable(["MAC","接口","信号","接收","发送"],
  d.stations.map(s=>[s.mac,s.iface,s.signal_dbm==null?null:s.signal_dbm+" dBm",
   s.rx_mbit==null?null:s.rx_mbit+" Mbit/s",s.tx_mbit==null?null:s.tx_mbit+" Mbit/s"])));
}
function renderDhcp(d){const box=$("ro_dhcp");box.replaceChildren();
 if(!d.available){box.append(el("p","empty","dhcp 配置不可读"));return;}
 box.append(listTable(["地址池","接口","起始","数量","租期"],
  (d.pools||[]).map(p=>[p.name,p.interface,p.start,p.limit,p.leasetime])));
 if((d.static_hosts||[]).length){box.append(el("p","k","静态租约"));
  box.append(listTable(["名称","MAC","IP"],
   d.static_hosts.map(h=>[h.name,h.mac,h.ip])));}
 box.append(el("p","k","当前租约："+(d.leases_available?(d.leases||[]).length:"不可读")));
 if((d.leases||[]).length)box.append(listTable(["主机","IP","MAC"],
  d.leases.map(l=>[l.hostname,l.ip,l.mac])));
}
function renderFirewall(d){const box=$("ro_firewall");box.replaceChildren();
 if(!d.available){box.append(el("p","empty","firewall 配置不可读"));return;}
 box.append(listTable(["区域","网络","入站","出站","转发","NAT"],
  (d.zones||[]).map(z=>[z.name,(z.network||[]).join(", "),z.input,z.output,z.forward,
   z.masq==="1"?"开":z.masq==="0"?"关":z.masq])));
 if((d.redirects||[]).length){box.append(el("p","k","端口转发"));
  box.append(listTable(["名称","外部端口","内网","协议","状态"],
   d.redirects.map(r=>[r.name,r.src_dport,
    (r.dest_ip||"")+(r.dest_port?":"+r.dest_port:""),r.proto,
    r.enabled==="0"?"禁用":"启用"])));}
 if((d.rules||[]).length){box.append(el("p","k","规则 "+d.rules.length+" 条"));}
}
async function sysAction(path,body,okText){
 try{const d=await post(path,body);setMsg("sys_msg","ok",okText);tickSys();return d;}
 catch(e){setMsg("sys_msg","bad","操作失败："+e.message);throw e;}
}
function svcBtn(name,action,label,danger){
 const b=el("button",danger?"danger":null,label);b.type="button";
 b.style.padding="4px 10px";b.style.margin="2px 4px 2px 0";b.style.fontSize="13px";
 b.onclick=async()=>{
  if((action==="stop"||action==="disable")&&
     !confirm("确认对服务 "+name+" 执行 "+action+"？关键服务误停 120 秒后自动拉起（除非点确认保持停止）；开机禁用关键服务会被拒绝。"))return;
  await sysAction("/api/service","service="+encodeURIComponent(name)+
   "&action="+action,name+" "+action+" 已执行").catch(()=>{});
 };
 return b;
}

async function tickWarp(){
 try{
  const r=await fetch("/api/warp",{headers:writeHeaders()});
  const d=await r.json().catch(()=>({}));
  const box=$("warp_status");box.replaceChildren();
  if(!r.ok){box.append(el("span","bad","WARP 状态读取失败 HTTP "+r.status));return;}
  box.append(kvTable([
   ["状态",d.configured?(d.enabled?"已启用":"已配置（关闭）"):"未配置"],
   ["私钥",d.private_key_present?"已存路由器（不回显）":"未设置"],
   ["对端公钥",d.peer_public_key],
   ["端点",d.endpoint],
   ["隧道地址",(d.addresses||[]).join(", ")],
   ["最近握手",d.handshake?new Date(d.handshake*1000).toLocaleString():"无"],
  ]));
 }catch(e){$("warp_status").replaceChildren(el("span","bad","读取失败："+e));}
}
tickWarp();setInterval(tickWarp,15000);
$("btn_warp_genkey").onclick=async()=>{
 if(!confirm("在路由器本地生成 WARP 私钥？已有私钥会被覆盖（旧配置在快照里，60 秒内不确认自动回滚）。私钥只存路由器、永不显示，只回公钥。"))return;
 try{
  const d=await post("/api/warp/genkey","confirm=yes");
  setMsg("warp_msg","warn","公钥："+d.public_key+"（把这个公钥填到你的注册工具里；"+d.confirm_within_seconds+" 秒内点确认保留）");
  tick();tickWarp();
 }catch(e){setMsg("warp_msg","bad","生成失败："+e.message);}
};
$("btn_warp_on").onclick=async()=>{
 const p=new URLSearchParams();p.set("warp_enabled","1");
 for(const k of ["warp_peer_pubkey","warp_endpoint","warp_address4","warp_address6","warp_reserved","warp_mtu","warp_dns","warp_private_key"]){
  const raw=$("f_"+k).value;
  const v=k==="warp_private_key"?raw:raw.trim();if(v)p.set(k,v);
 }
 if(!confirm("启用 WARP？流量将经 Cloudflare 出口，kill switch 阻断 LAN 直连外网，DNS 走隧道。握手失败会自动回滚；应用后 60 秒内需确认保留。"))return;
 try{
  const d=await post("/api/apply",p.toString());
  $("f_warp_private_key").value="";
  setMsg("warp_msg","warn","已应用，"+d.confirm_within_seconds+" 秒内点确认保留，否则自动回滚");
  tick();tickWarp();
 }catch(e){setMsg("warp_msg","bad","启用失败："+e.message);}
};
$("btn_warp_off").onclick=async()=>{
 if(!confirm("关闭 WARP？将恢复 LAN 直连外网和原 DNS，60 秒内不确认自动回滚到启用状态。"))return;
 try{
  const d=await post("/api/apply","warp_enabled=0");
  setMsg("warp_msg","warn","已关闭，"+d.confirm_within_seconds+" 秒内点确认保留");
  tick();tickWarp();
 }catch(e){setMsg("warp_msg","bad","关闭失败："+e.message);}
};
async function tickSys(){
 try{
  const r=await fetch("/api/services",{headers:writeHeaders()});
  const d=await r.json().catch(()=>({}));
  const box=$("sys_services");box.replaceChildren();
  if(!r.ok){box.append(el("span","bad","服务读取失败 HTTP "+r.status));}
  else{
   const t=el("table");const hr=el("tr");
   for(const h of ["服务","运行","开机","操作"])hr.append(el("th",null,h));
   t.append(hr);
   for(const sv of (d.services||[])){
    const tr=el("tr");
    tr.append(el("td",null,sv.name),
     el("td",sv.running?"ok":"bad",sv.running?"运行中":"未运行"),
     el("td",null,sv.enabled?"启用":"禁用"));
    const ops=el("td");
    ops.append(svcBtn(sv.name,"start","启动"),svcBtn(sv.name,"restart","重启"),
     svcBtn(sv.name,"stop","停止",true),svcBtn(sv.name,"confirm_stop","确认保持停止"),
     svcBtn(sv.name,"enable","开机启用"),
     svcBtn(sv.name,"disable","开机禁用",true));
    tr.append(ops);t.append(tr);
   }
   box.append(t);
  }
 }catch(e){$("sys_services").replaceChildren(el("span","bad","服务读取失败："+e));}
 try{
  const r=await fetch("/api/backup/list",{headers:writeHeaders()});
  const d=await r.json().catch(()=>({}));
  const box=$("sys_backups");box.replaceChildren();
  if(!r.ok){box.append(el("span","bad","备份列表读取失败 HTTP "+r.status));}
  else if(!(d.backups||[]).length){box.append(el("p","empty","暂无备份"));}
  else{
   const t=el("table");const hr=el("tr");
   for(const h of ["备份","大小","时间","操作"])hr.append(el("th",null,h));
   t.append(hr);
   for(const b of d.backups){
    const tr=el("tr");
    tr.append(el("td",null,b.name),el("td",null,fmtB(b.size)),
     el("td",null,b.mtime?new Date(b.mtime*1000).toLocaleString():"—"));
    const ops=el("td");
    const dl=el("button",null,"下载");dl.type="button";
    dl.style.padding="4px 10px";dl.style.margin="2px 4px 2px 0";dl.style.fontSize="13px";
    dl.onclick=async()=>{
     if(!confirm("下载备份 "+b.name+"？文件含 WiFi/PPPoE/WARP 私钥且未加密，请妥善保管。"))return;
     try{
      const td=await post("/api/backup/download-token",
       "name="+encodeURIComponent(b.name));
      const rr=await fetch("/api/backup/download?name="+
       encodeURIComponent(b.name)+"&dt="+encodeURIComponent(td.download_token));
      if(!rr.ok)throw new Error("HTTP "+rr.status);
      const blob=await rr.blob();
      const a=document.createElement("a");
      a.href=URL.createObjectURL(blob);a.download=b.name;a.click();
      setTimeout(()=>URL.revokeObjectURL(a.href),5000);
     }catch(e){setMsg("sys_msg","bad","下载失败："+e.message);}
    };
    const rs=el("button","danger","恢复");rs.type="button";
    rs.style.padding="4px 10px";rs.style.margin="2px 4px 2px 0";rs.style.fontSize="13px";
    rs.onclick=async()=>{
     if(!confirm("恢复备份 "+b.name+"？将全量替换当前配置。"))return;
     if(!confirm("再次确认：恢复前自动快照，恢复后 60 秒内需确认保留，超时自动回滚（LAN IP 变了要在新地址确认）。继续？"))return;
     await sysAction("/api/restore","name="+encodeURIComponent(b.name)+
      "&confirm=yes","已恢复 "+b.name).catch(()=>{});
    };
    ops.append(dl,rs);tr.append(ops);t.append(tr);
   }
   box.append(t);
  }
 }catch(e){$("sys_backups").replaceChildren(el("span","bad","备份列表读取失败："+e));}
 try{
  const r=await fetch("/api/cron",{headers:writeHeaders()});
  const d=await r.json().catch(()=>({}));
  if(r.ok&&d.daily_reboot)$("f_cron_reboot").value=d.daily_reboot;
 }catch(e){}
}
$("btn_backup").onclick=async()=>{
 if(!confirm("创建配置备份？备份含 WiFi/PPPoE/WARP 私钥且未加密。"))return;
 await sysAction("/api/backup","","备份已创建").catch(()=>{});
};
$("btn_reboot").onclick=async()=>{
 if(!confirm("确认重启路由器？"))return;
 if(!confirm("再次确认重启？重启期间网络会中断。"))return;
 await sysAction("/api/reboot","confirm=yes","重启已启动").catch(()=>{});
};
$("btn_cron_set").onclick=async()=>{
 const v=$("f_cron_reboot").value.trim();
 if(!v){setMsg("sys_msg","warn","先填 HH:MM");return;}
 await sysAction("/api/cron","cron_reboot_daily="+encodeURIComponent(v),
  "每日重启已设置 "+v).catch(()=>{});
};
$("btn_cron_off").onclick=async()=>{
 await sysAction("/api/cron","cron_reboot_daily=off","每日重启已关闭").catch(()=>{});
};
tickSys();setInterval(tickSys,15000);
const RENDER={net:renderNet,wifi:renderWifi,dhcp:renderDhcp,firewall:renderFirewall};
async function tickRo(){
 for(const name of ["net","wifi","dhcp","firewall","logs"]){
  const elx=$("ro_"+name);
  if(name==="logs"&&$("log_auto").value!=="1"&&!window.__logsForce)continue;
  try{
   const qs=name==="logs"&&$("log_filter").value
    ?"?limit=100&filter="+encodeURIComponent($("log_filter").value):"";
   const r=await fetch("/api/"+name+qs,{headers:writeHeaders()});
   const d=await r.json().catch(()=>({}));
   if(!r.ok){elx.replaceChildren(el("span","bad","读取失败 HTTP "+r.status+" "+(d.error||"")));continue;}
   if(name==="logs"){elx.textContent=d.available?(d.lines||[]).join("\n"):"日志不可读";}
   else RENDER[name](d);
  }catch(e){elx.replaceChildren(el("span","bad","读取失败："+e));}
 }
}
$("log_filter").addEventListener("change",()=>{window.__logsForce=1;tickRo().then(()=>window.__logsForce=0);});
$("btn_logs_refresh").onclick=()=>{window.__logsForce=1;tickRo().then(()=>window.__logsForce=0);};
tickRo();setInterval(tickRo,15000);
</script></body></html>
"#;

// ---------- HTTP API (stage 1: status/confirm/rollback;
// stage 2: GET / panel + GET /api/system;
// stage 3: POST /api/apply whitelist writes + optional token) ----------
fn reason_phrase(code: u16) -> &'static str {
    match code {
        200 => "OK", 400 => "Bad Request", 401 => "Unauthorized",
        403 => "Forbidden", 404 => "Not Found",
        405 => "Method Not Allowed", 409 => "Conflict",
        413 => "Payload Too Large", 429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error", 501 => "Not Implemented",
        503 => "Service Unavailable",
        _ => "Status",
    }
}
const SECURITY_HEADERS: &str =
    "Content-Security-Policy: default-src 'self'; frame-ancestors 'none'; \
     base-uri 'none'; form-action 'self'
\
     X-Frame-Options: DENY
X-Content-Type-Options: nosniff
\
     Cache-Control: no-store
Referrer-Policy: no-referrer
";
fn respond(stream: &mut TcpStream, code: u16, ctype: &str, body: &str) {
    let ctype = if ctype == "application/json" {
        "application/json; charset=utf-8"
    } else { ctype };
    let resp = format!(
        "HTTP/1.1 {code} {}
Content-Type: {ctype}
\
         Content-Length: {}
{SECURITY_HEADERS}\
         Connection: close

{body}",
        reason_phrase(code), body.len());
    let _ = stream.write_all(resp.as_bytes());
}
fn respond_bytes(stream: &mut TcpStream, code: u16, ctype: &str,
                 filename: &str, body: &[u8]) {
    let head = format!(
        "HTTP/1.1 {code} {}\r\nContent-Type: {ctype}\r\n\
         Content-Length: {}\r\n{SECURITY_HEADERS}\
         Content-Disposition: attachment; filename=\"{filename}\"\r\n\
         Connection: close\r\n\r\n", reason_phrase(code), body.len());
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
}
fn json_err(code: u16, msg: &str) -> (u16, &'static str, String) {
    (code, "application/json", format!("{{\"error\":\"{}\"}}", esc(msg)))
}

/// Per-IP 401 rate limit (B6/E5): 5 failures -> 60s block,
/// doubling per further failure, capped 15min. Logged.
fn auth_rate_check(ip: &str) -> bool {
    let map = auth_fails();
    let guard = map.lock().unwrap_or_else(|e| e.into_inner());
    match guard.get(ip) {
        Some((_, until)) => std::time::Instant::now() >= *until,
        None => true,
    }
}
fn auth_fails() -> &'static Mutex<std::collections::HashMap<String,
    (u32, std::time::Instant)>> {
    static MAP: std::sync::OnceLock<Mutex<std::collections::HashMap<String,
        (u32, std::time::Instant)>>> = std::sync::OnceLock::new();
    MAP.get_or_init(|| Mutex::new(std::collections::HashMap::new()))
}
fn auth_rate_record(ip: &str, success: bool) {
    let map = auth_fails();
    let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
    if success {
        guard.remove(ip);
        return;
    }
    let entry = guard.entry(ip.to_string())
        .or_insert((0, std::time::Instant::now()));
    entry.0 += 1;
    if entry.0 >= 5 {
        let block_s = (60u64 << (entry.0 - 5).min(4)).min(900);
        entry.1 = std::time::Instant::now()
            + Duration::from_secs(block_s);
        eprintln!("owrt-ctrl: auth failures from {ip}: {} (blocked {block_s}s)",
            entry.0);
    } else {
        eprintln!("owrt-ctrl: auth failure from {ip} ({})", entry.0);
    }
    if guard.len() > 1024 {
        guard.retain(|_, (_, until)| *until > std::time::Instant::now());
    }
}
fn handle_http(s: &Settings, mut stream: TcpStream) {
    let peer_ip = stream.peer_addr()
        .map(|a| a.ip().to_string()).unwrap_or_else(|_| "?".into());
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    // Read headers (16KiB cap -> 431), then exactly Content-Length
    // body bytes (16KiB cap -> 413; stricter than the 64KiB review
    // suggestion, whitelist bodies are tiny).
    let mut raw: Vec<u8> = Vec::new();
    let mut buf = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break Some(pos + 4);
        }
        if raw.len() > 16384 {
            respond(&mut stream, 431, "application/json",
                "{\"error\":\"request headers too large\"}");
            return;
        }
        if std::time::Instant::now() > deadline { break None; }
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => break None,
            Ok(n) => raw.extend_from_slice(&buf[..n]),
        }
    };
    let Some(header_end) = header_end else { return };
    let head = String::from_utf8_lossy(&raw[..header_end]).to_string();
    let mut lines = head.lines();
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let raw_path = parts.next().unwrap_or("").to_string();
    let version = parts.next().unwrap_or("");
    if method.is_empty() || !raw_path.starts_with('/')
        || !matches!(version, "HTTP/1.0" | "HTTP/1.1")
        || parts.next().is_some() {
        respond(&mut stream, 400, "application/json",
            "{\"error\":\"bad request line\"}");
        return;
    }
    let (path, query) = match raw_path.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (raw_path.clone(), String::new()),
    };
    if method != "GET" && method != "POST" {
        respond(&mut stream, 405, "application/json",
            "{\"error\":\"method not allowed\"}");
        return;
    }
    let mut content_length = 0usize;
    let mut provided_token: Option<String> = None;
    let mut origin: Option<String> = None;
    let mut host: Option<String> = None;
    let mut chunked = false;
    let mut seen_headers: Vec<String> = Vec::new();
    for line in lines {
        if line.trim().is_empty() { continue; }
        let Some((k, v)) = line.split_once(':') else {
            respond(&mut stream, 400, "application/json",
                "{\"error\":\"bad header line\"}");
            return;
        };
        let key = k.trim().to_ascii_lowercase();
        if matches!(key.as_str(), "content-length" | "host" | "origin"
                    | "x-owrt-token") {
            if seen_headers.contains(&key) {
                respond(&mut stream, 400, "application/json",
                    "{\"error\":\"duplicate header\"}");
                return;
            }
            seen_headers.push(key.clone());
        }
        match key.as_str() {
            "content-length" => {
                match v.trim().parse::<usize>() {
                    Ok(n) => content_length = n,
                    Err(_) => {
                        respond(&mut stream, 400, "application/json",
                            "{\"error\":\"bad content-length\"}");
                        return;
                    }
                }
            }
            "x-owrt-token" => provided_token = Some(v.trim().to_string()),
            "origin" => origin = Some(v.trim().to_string()),
            "host" => host = Some(v.trim().to_string()),
            "transfer-encoding" => {
                chunked = v.trim().to_ascii_lowercase().contains("chunked");
            }
            _ => {}
        }
    }
    if chunked {
        respond(&mut stream, 501, "application/json",
            "{\"error\":\"chunked transfer-encoding not supported\"}");
        return;
    }
    if content_length > 16384 {
        respond(&mut stream, 413, "application/json",
            "{\"error\":\"request body too large\"}");
        return;
    }
    while raw.len() < header_end + content_length {
        if std::time::Instant::now() > deadline { break; }
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => raw.extend_from_slice(&buf[..n]),
        }
    }
    if raw.len() < header_end + content_length {
        respond(&mut stream, 400, "application/json",
            "{\"error\":\"truncated body\"}");
        return;
    }
    let body = match String::from_utf8(
        raw[header_end..header_end + content_length].to_vec()) {
        Ok(b) => b,
        Err(_) => {
            respond(&mut stream, 400, "application/json",
                "{\"error\":\"body is not valid UTF-8\"}");
            return;
        }
    };
    // Write gate: Origin/Host first (403), then token (401). Auth
    // is always on: resolve_token generates a persisted token when
    // none is configured.
    let write_gate = |s: &Settings| -> Option<(u16, &'static str, String)> {
        if !origin_ok(origin.as_deref(), host.as_deref()) {
            return Some(json_err(403, "origin does not match host"));
        }
        if !auth_rate_check(&peer_ip) {
            return Some(json_err(429, "too many auth failures; wait"));
        }
        match resolve_token(s) {
            Ok(expected) => {
                if token_ok(provided_token.as_deref(), &expected) {
                    auth_rate_record(&peer_ip, true);
                    None
                } else {
                    auth_rate_record(&peer_ip, false);
                    Some(json_err(401, "missing or wrong X-Owrt-Token"))
                }
            }
            Err(e) => Some(json_err(500, &e)),
        }
    };
    if method == "GET" && path == "/api/backup/download" {
        let mut name = String::new();
        let mut dt = String::new();
        for kv in query.split('&') {
            if let Some((k, v)) = kv.split_once('=') {
                match k {
                    "name" => name = url_decode(v).unwrap_or_default(),
                    "dt" => dt = url_decode(v).unwrap_or_default(),
                    _ => {}
                }
            }
        }
        if let Err(e) = consume_download_token(s, &name, &dt) {
            let (code, ctype, resp_body) = json_err(401, &e);
            respond(&mut stream, code, ctype, &resp_body);
            return;
        }
        match backup_download(s, &name) {
            Ok((name, bytes)) => respond_bytes(
                &mut stream, 200, "application/gzip", &name, &bytes),
            Err(e) => {
                let (code, ctype, resp_body) = json_err(400, &e);
                respond(&mut stream, code, ctype, &resp_body);
            }
        }
        return;
    }
    let (code, ctype, resp_body) = match (method.as_str(), path.as_str()) {
        ("GET", "/") | ("GET", "/index.html") =>
            (200, "text/html; charset=utf-8", PANEL_HTML.to_string()),
        ("GET", "/api/system") => match write_gate(s) {
            Some(err) => err,
            None => (200, "application/json", system_json(s)),
        },
        ("GET", "/api/status") => match write_gate(s) {
            Some(err) => err,
            None => (200, "application/json", status_json(s)),
        },
        ("GET", "/api/net") => match write_gate(s) {
            Some(err) => err,
            None => (200, "application/json", net_json(s)),
        },
        ("GET", "/api/wifi") => match write_gate(s) {
            Some(err) => err,
            None => (200, "application/json", wifi_json(s)),
        },
        ("GET", "/api/dhcp") => match write_gate(s) {
            Some(err) => err,
            None => (200, "application/json", dhcp_json(s)),
        },
        ("GET", "/api/firewall") => match write_gate(s) {
            Some(err) => err,
            None => (200, "application/json", firewall_json(s)),
        },
        ("GET", "/api/logs") => match write_gate(s) {
            Some(err) => err,
            None => (200, "application/json", logs_json_query(&query)),
        },
        ("GET", "/api/services") => match write_gate(s) {
            Some(err) => err,
            None => (200, "application/json", services_json(s)),
        },
        ("GET", "/api/cron") => match write_gate(s) {
            Some(err) => err,
            None => (200, "application/json", cron_json()),
        },
        ("GET", "/api/warp") => match write_gate(s) {
            Some(err) => err,
            None => (200, "application/json", warp_json(s)),
        },
        ("GET", "/api/backup/list") => match write_gate(s) {
            Some(err) => err,
            None => (200, "application/json", backup_list_json(s)),
        },
        ("GET", "/healthz") => (200, "text/plain", "ok\n".into()),
        ("POST", "/api/apply") => {
            if let Some(err) = write_gate(s) {
                err
            } else {
                // Parse (ctx read) + apply under one lock: no
                // cross-field TOCTOU between concurrent applies.
                let locked = (|| -> Result<Pending, String> {
                    let _guard = lock_state(s)?;
                    let changes = parse_apply_body_settings(s, &body)?;
                    apply_locked(s, &changes)
                })();
                match locked {
                    Ok(p) => match spawn_watchdog(&p.token) {
                        Ok(()) => {
                            let left = uptime_now()
                                .map(|n| seconds_left(p.deadline_uptime, n))
                                .unwrap_or(s.timeout_s);
                            (200, "application/json", format!(
                                "{{\"applied\":true,\"confirm_within_seconds\":{},\
                                 \"snapshot\":\"{}\"}}",
                                left, esc(&p.snapshot.display().to_string())))
                        }
                        Err(e) => {
                            let rb = rollback(s);
                            json_err(500, &format!(
                                "watchdog spawn failed ({e}); rollback: {:?}",
                                rb.map(|d| d.display().to_string())))
                        }
                    },
                    Err(e) => json_err(409, &e),
                }
            }
        }
        ("POST", "/api/backup/download-token") => {
            if let Some(err) = write_gate(s) { err }
            else {
                let fields = parse_form(&body).unwrap_or_default();
                match form_get(&fields, "name")
                    .ok_or_else(|| "name field required".to_string())
                    .and_then(|n| issue_download_token(s, n)
                        .map(|t| (n.to_string(), t))) {
                    Ok((name, token)) => (200, "application/json", format!(
                        "{{\"name\":\"{}\",\"download_token\":\"{}\",\
                         \"expires_in_seconds\":300}}",
                        esc(&name), esc(&token))),
                    Err(e) => json_err(400, &e),
                }
            }
        }
        ("POST", "/api/token/rotate") => {
            if let Some(err) = write_gate(s) { err }
            else { match rotate_token(s) {
                Ok(t) => (200, "application/json", format!(
                    "{{\"token\":\"{}\",\"note\":\"old token invalid now;                      update the panel token field\"}}", esc(&t))),
                Err(e) => json_err(409, &e),
            } }
        }
        ("POST", "/api/confirm") => {
            if let Some(err) = write_gate(s) {
                err
            } else {
                match confirm(s) {
                    Ok(()) => (200, "application/json", "{\"confirmed\":true}".into()),
                    Err(e) => json_err(409, &e),
                }
            }
        }
        ("POST", "/api/upgrade-check") => {
            if let Some(err) = write_gate(s) {
                err
            } else {
                match parse_sha_body(&body).and_then(|sha| upgrade_check(s, sha.as_deref())) {
                    Ok(info) => (200, "application/json", format!(
                        "{{\"ok\":true,\"image\":\"{}\",\"size\":{},\"board\":\"{}\",\"sha256\":\"{}\",\"pending\":{},\"marker\":{},\"keep_config\":true}}",
                        esc(&info.image.display().to_string()), info.size,
                        esc(&info.board), info.sha256, info.pending, info.marker)),
                    Err(e) => json_err(409, &e),
                }
            }
        }
        ("POST", "/api/upgrade") => {
            if let Some(err) = write_gate(s) {
                err
            } else {
                match parse_sha_body(&body).and_then(|sha| upgrade(s, sha.as_deref())) {
                    Ok(r) => (200, "application/json", format!(
                        "{{\"upgrading\":true,\"image\":\"{}\",\"size\":{},\"sha256\":\"{}\",\"snapshot\":\"{}\",\"backup\":\"{}\"}}",
                        esc(&r.info.image.display().to_string()), r.info.size,
                        r.info.sha256, esc(&r.snapshot.display().to_string()),
                        esc(&r.backup.display().to_string()))),
                    Err(e) => json_err(409, &e),
                }
            }
        }
        ("POST", "/api/service") => {
            if let Some(err) = write_gate(s) { err }
            else { match service_action(s, &body) {
                Ok(j) => (200, "application/json", j),
                Err(e) => json_err(400, &e),
            } }
        }
        ("POST", "/api/reboot") => {
            if let Some(err) = write_gate(s) { err }
            else { match reboot_action(s, &body) {
                Ok(j) => (200, "application/json", j),
                Err(e) => json_err(409, &e),
            } }
        }
        ("POST", "/api/backup") => {
            if let Some(err) = write_gate(s) { err }
            else { match backup_create(s) {
                Ok(j) => (200, "application/json", j),
                Err(e) => json_err(409, &e),
            } }
        }
        ("POST", "/api/restore") => {
            if let Some(err) = write_gate(s) { err }
            else { match restore_backup(s, &body) {
                Ok(j) => (200, "application/json", j),
                Err(e) => json_err(409, &e),
            } }
        }
        ("POST", "/api/cron") => {
            if let Some(err) = write_gate(s) { err }
            else { match cron_set(s, &body) {
                Ok(j) => (200, "application/json", j),
                Err(e) => json_err(400, &e),
            } }
        }
        ("POST", "/api/warp/genkey") => {
            if let Some(err) = write_gate(s) { err }
            else { match warp_genkey(s, &body) {
                Ok(j) => (200, "application/json", j),
                Err(e) => json_err(409, &e),
            } }
        }
        ("POST", "/api/rollback") => {
            if let Some(err) = write_gate(s) {
                err
            } else {
                match rollback(s) {
                    Ok(dir) => (200, "application/json", format!(
                        "{{\"rolled_back_to\":\"{}\"}}",
                        esc(&dir.display().to_string()))),
                    Err(e) => json_err(409, &e),
                }
            }
        }
        _ => (404, "text/plain", "not found\n".into()),
    };
    respond(&mut stream, code, ctype, &resp_body);
}

static ACTIVE_CONN: AtomicUsize = AtomicUsize::new(0);
const MAX_CONN: usize = 32;

fn serve(s: &Settings) -> Result<(), String> {
    // Boot recovery first (E9): a bad pending rolls back even if
    // token resolution would fail. Failure is logged and surfaced
    // in status, not silently served over.
    match boot_recover(s) {
        Ok(Some(token)) => {
            if let Err(e) = spawn_watchdog(&token) {
                eprintln!("owrt-ctrl: {e}");
            }
        }
        Ok(None) => {}
        Err(e) => {
            eprintln!("owrt-ctrl boot recovery FAILED: {e}");
            if let Ok(mut g) = BOOT_ERROR.lock() {
                *g = Some(e);
            }
        }
    }
    resolve_token(s)?;
    // WAN exposure warning (C1/E2): panel is plain HTTP on LAN;
    // if the wan zone accepts input, it may face the internet.
    if let Some(secs) = uci_file(s, "firewall") {
        for sec in secs.iter().filter(|x| x.typ == "zone") {
            if sec.get("name") == Some("wan")
                && sec.get("input") == Some("ACCEPT") {
                eprintln!("owrt-ctrl WARNING: wan zone input=ACCEPT;                            plain-HTTP panel may be exposed to WAN");
            }
        }
    }
    let addr = env::var("OWRT_CTRL_ADDR").unwrap_or_else(|_| "0.0.0.0:8081".into());
    let listener = TcpListener::bind(&addr).map_err(|e| format!("bind {addr}: {e}"))?;
    eprintln!("owrt-ctrl listening on {addr}");
    // Per-IP connection cap (E8) on top of the global cap.
    static PER_IP: Mutex<Option<std::collections::HashMap<String, usize>>> =
        Mutex::new(None);
    for stream in listener.incoming() {
        match stream {
            Ok(mut st) => {
                let ip = st.peer_addr().map(|a| a.ip().to_string())
                    .unwrap_or_else(|_| "?".into());
                let over_ip = {
                    let mut g = PER_IP.lock().unwrap_or_else(|e| e.into_inner());
                    let map = g.get_or_insert_with(Default::default);
                    let n = map.entry(ip.clone()).or_insert(0);
                    *n += 1;
                    *n > 8
                };
                if over_ip
                    || ACTIVE_CONN.fetch_add(1, Ordering::SeqCst) >= MAX_CONN {
                    if !over_ip {
                        ACTIVE_CONN.fetch_sub(1, Ordering::SeqCst);
                    } else {
                        let mut g = PER_IP.lock()
                            .unwrap_or_else(|e| e.into_inner());
                        if let Some(map) = g.as_mut() {
                            if let Some(n) = map.get_mut(&ip) {
                                *n = n.saturating_sub(1);
                            }
                        }
                    }
                    respond(&mut st, 503, "application/json",
                        "{\"error\":\"too many connections\"}");
                    continue;
                }
                let s2 = s.clone();
                thread::spawn(move || {
                    handle_http(&s2, st);
                    ACTIVE_CONN.fetch_sub(1, Ordering::SeqCst);
                    let mut g = PER_IP.lock()
                        .unwrap_or_else(|e| e.into_inner());
                    if let Some(map) = g.as_mut() {
                        if let Some(n) = map.get_mut(&ip) {
                            *n = n.saturating_sub(1);
                            if *n == 0 { map.remove(&ip); }
                        }
                    }
                });
            }
            Err(e) => {
                eprintln!("owrt-ctrl: accept error: {e}");
                thread::sleep(Duration::from_millis(200));
            }
        }
    }
    Ok(())
}
static BOOT_ERROR: Mutex<Option<String>> = Mutex::new(None);

// ---------- CLI ----------
fn main() {
    let s = Settings::from_env();
    let args: Vec<String> = env::args().skip(1).collect();
    let cmd = args.first().map(|x| x.as_str()).unwrap_or("status");
    let result: Result<String, String> = match cmd {
        "snapshot" => {
            let _guard = lock_state(&s);
            match _guard {
                Ok(_g) => snapshot(&s, args.get(1).map(|x| x.as_str()).unwrap_or("manual"))
                    .map(|d| format!("snapshot {}", d.display())),
                Err(e) => Err(e),
            }
        }
        "apply" => apply(&s, &args[1..]).map(|p| {
            let _ = spawn_watchdog(&p.token);
            format!("applied; confirm within {}s (owrt-ctrl confirm) or auto-rollback to {}",
                uptime_now().map(|n| seconds_left(p.deadline_uptime, n))
                    .unwrap_or(s.timeout_s),
                p.snapshot.display())
        }),
        "confirm" => confirm(&s).map(|()| "confirmed; change kept".into()),
        "rollback" => rollback(&s).map(|d| format!("rolled back to {}", d.display())),
        "rollback-latest" => rollback_latest(&s)
            .map(|d| format!("rolled back to latest snapshot {}", d.display())),
        "status" => Ok(status_json(&s)),
        "system" => Ok(system_json(&s)),
        "net" => Ok(net_json(&s)),
        "wifi" => Ok(wifi_json(&s)),
        "dhcp" => Ok(dhcp_json(&s)),
        "firewall" => Ok(firewall_json(&s)),
        "logs" => Ok(logs_json()),
        "services" => Ok(services_json(&s)),
        "cron" => Ok(cron_json()),
        "backup-list" => Ok(backup_list_json(&s)),
        "warp" => Ok(warp_json(&s)),
        "warp-genkey" => {
            if args[1..].iter().any(|a| a == "--yes") {
                warp_genkey(&s, "confirm=yes")
            } else {
                warp_genkey(&s, "")
            }
        }
        "service" => {
            let name = args.get(1).map(|x| x.as_str()).unwrap_or("");
            let action = args.get(2).map(|x| x.as_str()).unwrap_or("");
            if !SERVICE_WHITELIST.contains(&name)
                || !matches!(action, "start" | "stop" | "restart"
                             | "enable" | "disable" | "confirm_stop") {
                Err("usage: service <whitelisted-name> <start|stop|restart|enable|disable|confirm_stop>".into())
            } else {
                service_action(&s, &format!("service={name}&action={action}"))
            }
        }
        "reboot" => {
            if args[1..].iter().any(|a| a == "--yes") {
                // Synchronous: a CLI process must not exit before
                // the delayed reboot command has actually run.
                reboot_action_mode(&s, "confirm=yes", true)
            } else {
                Err("reboot needs --yes".into())
            }
        }
        "backup" => backup_create(&s),
        "restore" => {
            let name = args.get(1).map(|x| x.as_str()).unwrap_or("");
            if !backup_name_ok(name) {
                Err("restore needs a backup-<epoch>.tar.gz name".into())
            } else if args[1..].iter().any(|a| a == "--yes") {
                restore_backup(&s, &format!("name={name}&confirm=yes"))
            } else {
                Err("restore needs <backup-name> --yes".into())
            }
        }
        "cron-reboot" => {
            let v = args.get(1).map(|x| x.as_str()).unwrap_or("");
            if v != "off" && !(v.len() == 5 && v.as_bytes()[2] == b':') {
                Err("cron-reboot needs HH:MM or off".into())
            } else {
                cron_set(&s, &format!("cron_reboot_daily={v}"))
            }
        }
        "serve" => serve(&s).map(|()| String::new()),
        "boot-recover" => boot_recover(&s).map(|pending| match pending {
            Some(token) => {
                let _ = spawn_watchdog(&token);
                "pending transaction still in confirm window; watchdog respawned".into()
            }
            None => "no pending transaction (or rolled back)".into(),
        }),
        "upgrade-check" => {
            let sha = args.get(1).map(|x| x.as_str());
            upgrade_check(&s, sha).map(|i| format!(
                "upgrade check ok: {} {} bytes board={} sha256={} pending={} marker={} keep_config=true (default; no wipe option)",
                i.image.display(), i.size, i.board, i.sha256, i.pending, i.marker))
        }
        "upgrade" => {
            if !args[1..].iter().any(|a| a == "--yes") {
                Err("upgrade needs --yes (run upgrade-check first)".into())
            } else {
                let sha = args[1..].iter().find(|a| a.as_str() != "--yes")
                    .map(|x| x.as_str());
                upgrade(&s, sha).map(|r| format!(
                    "upgrade started: {} ({} bytes, sha256={}); snapshot={} backup={}",
                    r.info.image.display(), r.info.size, r.info.sha256,
                    r.snapshot.display(), r.backup.display()))
            }
        }
        "watchdog" => {
            let token = env::var("OWRT_CTRL_WATCHDOG_TOKEN")
                .ok().filter(|t| !t.is_empty())
                .or_else(|| args.get(1).cloned()).unwrap_or_default();
            watchdog(&s, &token, |secs| thread::sleep(Duration::from_secs(secs.max(1))))
        }
        other => Err(format!(
            "unknown command {other}\nusage: owrt-ctrl [snapshot|apply k=v...|confirm|rollback|rollback-latest|status|system|net|wifi|dhcp|firewall|logs|services|cron|backup-list|service <name> <action>|reboot --yes|backup|restore <name> --yes|cron-reboot <HH:MM|off>|warp|warp-genkey [--yes]|serve|boot-recover|upgrade-check [sha256]|upgrade --yes [sha256]]")),
    };
    match result {
        Ok(msg) => { if !msg.is_empty() { println!("{msg}"); } }
        Err(e) => { eprintln!("error: {e}"); std::process::exit(1); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Mutex;

    // Health simulation goes through env vars; serialize tests using it.
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    fn temp_settings(tag: &str) -> (Settings, PathBuf) {
        let root = env::temp_dir().join(format!("owrt-ctrl-test-{}-{}", std::process::id(), tag));
        let _ = fs::remove_dir_all(&root);
        let config_dir = root.join("config");
        fs::create_dir_all(&config_dir).unwrap();
        fs::write(config_dir.join("network"),
            "config interface 'lan'\n option ipaddr '192.168.1.1'\n").unwrap();
        // Fake uci: `set cfg.sec.key=value` appends to the config file,
        // `commit cfg` is a no-op. Enough to prove apply/rollback.
        let fake_uci = root.join("fake-uci");
        fs::write(&fake_uci, format!(
            "#!/bin/sh\nif [ \"$1\" = set ]; then\n  cfg=$(echo \"$2\" | cut -d. -f1)\n  echo \"# set $2\" >> \"{}/$cfg\"\nfi\nexit 0\n",
            config_dir.display())).unwrap();
        fs::set_permissions(&fake_uci, fs::Permissions::from_mode(0o755)).unwrap();
        let s = Settings {
            config_dir,
            state_dir: root.join("state"),
            uci: fake_uci.display().to_string(),
            reload: Some("/bin/true".into()),
            timeout_s: 60,
            configs: vec!["network".into(), "wireless".into()],
            token: None,
        };
        (s, root)
    }

    #[test]
    fn snapshot_and_restore_including_absent() {
        let (s, _root) = temp_settings("snap");
        let snap = snapshot(&s, "t").unwrap();
        // Mutate: change network, create wireless (absent at snapshot).
        fs::write(s.config_dir.join("network"), "broken\n").unwrap();
        fs::write(s.config_dir.join("wireless"), "new\n").unwrap();
        restore(&s, &snap).unwrap();
        assert!(fs::read_to_string(s.config_dir.join("network")).unwrap().contains("192.168.1.1"));
        assert!(!s.config_dir.join("wireless").exists(), "absent config must be removed");
    }

    #[test]
    fn apply_then_confirm_keeps_change() {
        let _g = ENV_LOCK.lock().unwrap();
        env::set_var("OWRT_CTRL_HEALTH_SIMULATE", "ok");
        let (s, _root) = temp_settings("confirm");
        let p = apply(&s, &["network.lan.ipaddr=192.168.2.1".into()]).unwrap();
        assert!(read_pending(&s).is_some());
        assert!(fs::read_to_string(s.config_dir.join("network")).unwrap()
            .contains("192.168.2.1"));
        confirm(&s).unwrap();
        assert!(read_pending(&s).is_none());
        // Watchdog after confirm must not roll back.
        let msg = watchdog(&s, &p.token, |_| {}).unwrap();
        assert!(msg.contains("confirmed"), "{msg}");
        assert!(fs::read_to_string(s.config_dir.join("network")).unwrap()
            .contains("192.168.2.1"));
        env::remove_var("OWRT_CTRL_HEALTH_SIMULATE");
    }

    #[test]
    fn apply_health_failure_rolls_back_immediately() {
        let _g = ENV_LOCK.lock().unwrap();
        env::set_var("OWRT_CTRL_HEALTH_SIMULATE", "fail");
        let (s, _root) = temp_settings("healthfail");
        let err = apply(&s, &["network.lan.ipaddr=10.0.0.1".into()]).unwrap_err();
        assert!(err.contains("rolled back"), "{err}");
        assert!(read_pending(&s).is_none());
        let net = fs::read_to_string(s.config_dir.join("network")).unwrap();
        assert!(net.contains("192.168.1.1") && !net.contains("10.0.0.1"), "{net}");
        env::remove_var("OWRT_CTRL_HEALTH_SIMULATE");
    }

    #[test]
    fn watchdog_timeout_rolls_back() {
        let _g = ENV_LOCK.lock().unwrap();
        env::set_var("OWRT_CTRL_HEALTH_SIMULATE", "ok");
        let (mut s, _root) = temp_settings("timeout");
        s.timeout_s = 0; // deadline already reached
        let p = apply(&s, &["network.lan.ipaddr=192.168.9.1".into()]).unwrap();
        assert!(fs::read_to_string(s.config_dir.join("network")).unwrap()
            .contains("192.168.9.1"));
        // No confirm arrives; watchdog fires at deadline.
        let msg = watchdog(&s, &p.token, |_| {}).unwrap();
        assert!(msg.contains("timeout"), "{msg}");
        assert!(read_pending(&s).is_none());
        let net = fs::read_to_string(s.config_dir.join("network")).unwrap();
        assert!(net.contains("192.168.1.1") && !net.contains("192.168.9.1"), "{net}");
        env::remove_var("OWRT_CTRL_HEALTH_SIMULATE");
    }

    #[test]
    fn double_apply_rejected_while_pending() {
        let _g = ENV_LOCK.lock().unwrap();
        env::set_var("OWRT_CTRL_HEALTH_SIMULATE", "ok");
        let (s, _root) = temp_settings("double");
        apply(&s, &["network.lan.ipaddr=192.168.2.1".into()]).unwrap();
        assert!(apply(&s, &["network.lan.ipaddr=192.168.3.1".into()]).is_err());
        rollback(&s).unwrap();
        env::remove_var("OWRT_CTRL_HEALTH_SIMULATE");
    }

    // ---- stage 2 parsers: fixed samples, no real /proc ----
    #[test]
    fn parse_uptime_and_loadavg_samples() {
        assert_eq!(parse_uptime("123456.78 98765.43\n"), Some(123456.78));
        assert_eq!(parse_uptime(""), None);
        assert_eq!(parse_uptime("junk"), None);
        assert_eq!(parse_loadavg("0.42 0.35 0.28 2/345 6789\n"), Some([0.42, 0.35, 0.28]));
        assert_eq!(parse_loadavg("0.42 0.35\n"), None);
        assert_eq!(parse_loadavg(""), None);
    }

    #[test]
    fn parse_meminfo_sample_and_missing_available() {
        let text = "MemTotal:         505812 kB\nMemFree:          123456 kB\n\
                    MemAvailable:     345678 kB\nBuffers:            8192 kB\n";
        assert_eq!(parse_meminfo(text), (Some(505812), Some(123456), Some(345678)));
        // Older kernels without MemAvailable: field is None, rest still parses.
        let old = "MemTotal: 262144 kB\nMemFree: 65536 kB\n";
        assert_eq!(parse_meminfo(old), (Some(262144), Some(65536), None));
        assert_eq!(parse_meminfo(""), (None, None, None));
    }

    #[test]
    fn parse_net_dev_sample_skips_headers_and_junk() {
        let text = "Inter-|   Receive                                                |  Transmit\n\
                     face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n\
                       lo: 1234567    8900    0    0    0     0          0         0  1234567    8900    0    0    0     0       0          0\n\
                     eth0: 987654321  765432    0    0    0     0          0         0 123456789  654321    0    0    0     0       0          0\n\
                     wlan0: notanumber 1 2 3 4 5 6 7 8\n\
                     broken line without colon\n";
        let ifs = parse_net_dev(text);
        assert_eq!(ifs.len(), 2, "{ifs:?}");
        assert_eq!(ifs[0], ("lo".into(), 1234567, 1234567));
        assert_eq!(ifs[1], ("eth0".into(), 987654321, 123456789));
        assert!(parse_net_dev("").is_empty());
    }

    #[test]
    fn parse_df_sample() {
        let text = "Filesystem     1K-blocks    Used Available Use% Mounted on\n\
                    overlayfs:/overlay  235520  51234    184286  22% /\n";
        assert_eq!(parse_df(text), Some((235520, 51234, 184286, "/".into())));
        assert_eq!(parse_df(""), None);
        assert_eq!(parse_df("Filesystem 1K-blocks\n"), None);
    }

    #[test]
    fn panel_has_controlled_write_form() {
        // Stage 3 panel: status refresh plus whitelist form posting to
        // /api/apply, confirm/rollback buttons, token in localStorage
        // sent as X-Owrt-Token on writes only.
        assert!(PANEL_HTML.contains("/api/system"));
        assert!(PANEL_HTML.contains("/api/apply"));
        assert!(PANEL_HTML.contains("/api/confirm"));
        assert!(PANEL_HTML.contains("/api/rollback"));
        assert!(PANEL_HTML.contains("X-Owrt-Token"));
        assert!(PANEL_HTML.contains("sessionStorage"));
        assert!(!PANEL_HTML.contains("localStorage"));
        for field in ["hostname", "lan_ip", "ssid"] {
            assert!(PANEL_HTML.contains(field), "missing field {field}");
        }
    }

    // ---- stage 3 whitelist validation ----
    #[test]
    fn whitelist_accepts_valid_values() {
        assert_eq!(whitelist_change("hostname", "my-router1").unwrap(),
            "system.@system[0].hostname=my-router1");
        assert_eq!(whitelist_change("lan_ip", "192.168.1.1").unwrap(),
            "network.lan.ipaddr=192.168.1.1");
        assert_eq!(whitelist_change("ssid", "My WiFi").unwrap(),
            "wireless.@wifi-iface[0].ssid=My WiFi");
        assert!(validate_hostname(&"a".repeat(63)).is_ok());
        assert!(validate_ssid(&"x".repeat(32)).is_ok());
        // 32 bytes of UTF-8 (16 two-byte chars) is exactly at the limit.
        assert!(validate_ssid(&"é".repeat(16)).is_ok());
    }

    #[test]
    fn whitelist_rejects_invalid_values() {
        for bad in ["", "-lead", "trail-", "has space", "under_score",
                    "dot.name", "semi;colon"] {
            assert!(validate_hostname(bad).is_err(), "hostname {bad:?}");
        }
        assert!(validate_hostname(&"a".repeat(64)).is_err());
        for bad in ["", "0.0.0.0", "255.255.255.255", "999.1.1.1",
                    "192.168.1", "192.168.1.1.1", "abc", "192.168.01.1",
                    "::1", "192.168.1.1/24"] {
            assert!(validate_lan_ip(bad).is_err(), "lan_ip {bad:?}");
        }
        assert!(validate_ssid("").is_err());
        assert!(validate_ssid(&"x".repeat(33)).is_err());
        assert!(validate_ssid(&"é".repeat(17)).is_err()); // 34 bytes
        assert!(validate_ssid("bad\nssid").is_err());
        assert!(validate_ssid("bad\tssid").is_err());
    }

    #[test]
    fn whitelist_rejects_unknown_keys() {
        for key in ["network.lan.ipaddr", "firewall", "password", ""] {
            assert!(whitelist_change(key, "x").is_err(), "key {key:?}");
        }
    }

    #[test]
    fn parse_apply_body_form_encoding() {
        let changes = parse_apply_body(
            "hostname=my-router&ssid=My+WiFi%21&lan_ip=10.0.0.1").unwrap();
        assert_eq!(changes, vec![
            "system.@system[0].hostname=my-router".to_string(),
            "wireless.@wifi-iface[0].ssid=My WiFi!".to_string(),
            "network.lan.ipaddr=10.0.0.1".to_string(),
        ]);
        // Unknown key, duplicate key, invalid value, empty body,
        // malformed pair and bad % escape are all rejected up front.
        assert!(parse_apply_body("evil=1").is_err());
        assert!(parse_apply_body("hostname=a&hostname=b").is_err());
        assert!(parse_apply_body("lan_ip=0.0.0.0").is_err());
        assert!(parse_apply_body("").is_err());
        assert!(parse_apply_body("hostname").is_err());
        assert!(parse_apply_body("ssid=%zz").is_err());
        assert!(parse_apply_body("ssid=%ff%fe").is_err()); // not UTF-8
    }

    #[test]
    fn token_gate_logic() {
        // Auth always on: exact match required, trimming allowed.
        assert!(token_ok(Some("s3cret"), "s3cret"));
        assert!(token_ok(Some("  s3cret  "), "s3cret"));
        assert!(!token_ok(None, "s3cret"));
        assert!(!token_ok(Some(""), "s3cret"));
        assert!(!token_ok(Some("s3cre"), "s3cret"));
        assert!(!token_ok(Some("s3crets"), "s3cret"));
        assert!(!token_ok(Some("S3CRET"), "s3cret"));
    }

    #[test]
    fn origin_gate_logic() {
        // No Origin (curl/local) passes; token still required.
        assert!(origin_ok(None, Some("192.168.1.1:8081")));
        assert!(origin_ok(Some(""), Some("192.168.1.1:8081")));
        // Same origin passes (case-insensitive host).
        assert!(origin_ok(Some("http://192.168.1.1:8081"),
            Some("192.168.1.1:8081")));
        assert!(origin_ok(Some("http://Router.LAN:8081"),
            Some("router.lan:8081")));
        // Cross-origin / missing Host rejected.
        assert!(!origin_ok(Some("http://evil.example"),
            Some("192.168.1.1:8081")));
        assert!(!origin_ok(Some("http://192.168.1.1:8081"), None));
    }

    #[test]
    fn uptime_parse_and_seconds_left() {
        assert_eq!(parse_uptime("100.5 200.5"), Some(100.5));
        assert_eq!(parse_uptime("-1 0"), None);
        assert_eq!(parse_uptime("NaN 0"), None);
        assert_eq!(parse_uptime("inf 0"), None);
        assert_eq!(seconds_left(160.0, 100.0), 60);
        assert_eq!(seconds_left(160.2, 100.0), 61); // ceil
        assert_eq!(seconds_left(100.0, 100.0), 0);
        assert_eq!(seconds_left(90.0, 100.0), 0);
    }

    #[test]
    fn resolve_token_generates_persists_0600() {
        let (s, _root) = temp_settings("token");
        let t1 = resolve_token(&s).unwrap();
        assert_eq!(t1.len(), 64);
        assert!(t1.bytes().all(|b| b.is_ascii_hexdigit()));
        let path = s.state_dir.join("token");
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "token file mode {mode:o}");
        // Second resolve reuses the persisted token.
        assert_eq!(resolve_token(&s).unwrap(), t1);
        // Configured token wins over the file.
        let mut s2 = s.clone();
        s2.token = Some("configured-token-0123456789abcdef".into());
        assert_eq!(resolve_token(&s2).unwrap(), "configured-token-0123456789abcdef");
    }

    #[test]
    fn restore_preserves_mode_and_removes_absent() {
        let (s, _root) = temp_settings("mode");
        fs::set_permissions(s.config_dir.join("network"),
            fs::Permissions::from_mode(0o640)).unwrap();
        let snap = snapshot(&s, "t").unwrap();
        fs::write(s.config_dir.join("network"), "broken\n").unwrap();
        fs::set_permissions(s.config_dir.join("network"),
            fs::Permissions::from_mode(0o644)).unwrap();
        fs::write(s.config_dir.join("wireless"), "new\n").unwrap();
        restore(&s, &snap).unwrap();
        let mode = fs::metadata(s.config_dir.join("network"))
            .unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o640, "restored mode {mode:o}");
        assert!(!s.config_dir.join("wireless").exists());
    }

    #[test]
    fn boot_recover_rolls_back_on_boot_change_and_legacy() {
        let _g = ENV_LOCK.lock().unwrap();
        env::set_var("OWRT_CTRL_HEALTH_SIMULATE", "ok");
        let (s, root) = temp_settings("bootrec");
        let uptime_file = root.join("uptime");
        let boot_file = root.join("boot_id");
        fs::write(&uptime_file, "1000.0 0\n").unwrap();
        fs::write(&boot_file, "boot-A\n").unwrap();
        env::set_var("OWRT_CTRL_UPTIME_FILE", &uptime_file);
        env::set_var("OWRT_CTRL_BOOT_ID_FILE", &boot_file);
        apply(&s, &["network.lan.ipaddr=192.168.7.1".into()]).unwrap();
        // Same boot, inside window: kept, token returned.
        assert!(boot_recover(&s).unwrap().is_some());
        assert!(read_pending(&s).is_some());
        // Reboot: boot_id changed -> immediate rollback.
        fs::write(&boot_file, "boot-B\n").unwrap();
        assert!(boot_recover(&s).unwrap().is_none());
        assert!(read_pending(&s).is_none());
        let net = fs::read_to_string(s.config_dir.join("network")).unwrap();
        assert!(net.contains("192.168.1.1") && !net.contains("192.168.7.1"), "{net}");
        // Legacy wall-clock pending: expired, rolled back at boot.
        let snap = snapshot(&s, "legacy").unwrap();
        fs::create_dir_all(&s.state_dir).unwrap();
        fs::write(s.pending_file(), format!(
            "snapshot={}\ndeadline=9999999999\ntoken=old\n", snap.display())).unwrap();
        assert!(boot_recover(&s).unwrap().is_none());
        assert!(read_pending(&s).is_none());
        env::remove_var("OWRT_CTRL_UPTIME_FILE");
        env::remove_var("OWRT_CTRL_BOOT_ID_FILE");
        env::remove_var("OWRT_CTRL_HEALTH_SIMULATE");
    }

    #[test]
    fn rollback_without_pending_refused_and_lan_ip_strict() {
        let (s, _root) = temp_settings("nopending");
        assert!(rollback(&s).is_err());
        for bad in ["127.0.0.1","224.0.0.1","169.254.1.1","8.8.8.8","0.0.0.0"] {
            assert!(validate_lan_ip(bad).is_err(), "{bad}");
        }
        // Network/broadcast judged against the actual mask (0.9.1):
        // 192.168.1.0 is broadcast-ish under /24 but a host under /16.
        let m24: std::net::Ipv4Addr = "255.255.255.0".parse().unwrap();
        let m16: std::net::Ipv4Addr = "255.255.0.0".parse().unwrap();
        assert!(check_host_in_subnet("192.168.1.0".parse().unwrap(), m24, "lan_ip").is_err());
        assert!(check_host_in_subnet("192.168.1.255".parse().unwrap(), m24, "lan_ip").is_err());
        assert!(check_host_in_subnet("192.168.1.0".parse().unwrap(), m16, "lan_ip").is_ok());
        assert!(validate_lan_ip("192.168.1.1").is_ok());
    }
    #[test]
    fn confirm_after_expiry_rolls_back() {
        let _g = ENV_LOCK.lock().unwrap();
        env::set_var("OWRT_CTRL_HEALTH_SIMULATE", "ok");
        let (s, _root) = temp_settings("expired");
        let mut p = apply(&s, &["network.lan.ipaddr=192.168.2.1".into()]).unwrap();
        p.deadline_uptime = 0.0;
        write_pending(&s, &p).unwrap();
        assert!(confirm(&s).is_err());
        assert!(read_pending(&s).is_none());
        assert!(!fs::read_to_string(s.config_dir.join("network")).unwrap()
            .contains("192.168.2.1"));
    }
    #[test]
    fn system_json_shape_with_missing_proc() {
        let _g = ENV_LOCK.lock().unwrap();
        env::set_var("OWRT_CTRL_HEALTH_SIMULATE", "ok");
        env::set_var("OWRT_CTRL_PROC_DIR", "/nonexistent-owrt-ctrl-test");
        env::set_var("OWRT_CTRL_DF_CMD", "/bin/false");
        let (s, _root) = temp_settings("sysjson");
        let j = system_json(&s);
        // Unreadable /proc + failing df => nulls, still valid shape.
        assert!(j.contains("\"stage\":9"), "{j}");
        assert!(j.contains("\"uptime_seconds\":null"), "{j}");
        assert!(j.contains("\"loadavg\":null"), "{j}");
        assert!(j.contains("\"total_kb\":null"), "{j}");
        assert!(j.contains("\"disk\":null"), "{j}");
        assert!(j.contains("\"interfaces\":[]"), "{j}");
        assert!(j.contains("\"pending\":null"), "{j}");
        env::remove_var("OWRT_CTRL_PROC_DIR");
        env::remove_var("OWRT_CTRL_DF_CMD");
        env::remove_var("OWRT_CTRL_HEALTH_SIMULATE");
    }
    #[test]
    fn confirm_window_refreshed_after_slow_apply() {
        let _g = ENV_LOCK.lock().unwrap();
        env::set_var("OWRT_CTRL_HEALTH_SIMULATE", "ok");
        let (mut s, root) = temp_settings("window");
        let uptime_file = root.join("uptime");
        let boot_file = root.join("boot_id");
        fs::write(&uptime_file, "1000.0 0\n").unwrap();
        fs::write(&boot_file, "boot-A\n").unwrap();
        env::set_var("OWRT_CTRL_UPTIME_FILE", &uptime_file);
        env::set_var("OWRT_CTRL_BOOT_ID_FILE", &boot_file);
        // Reload "takes" 30s of uptime; window must still be full 60s.
        let slow = root.join("slow-reload");
        fs::write(&slow, format!("#!/bin/sh\necho '1030.0 0' > {}\n",
            uptime_file.display())).unwrap();
        fs::set_permissions(&slow, fs::Permissions::from_mode(0o755)).unwrap();
        s.reload = Some(slow.display().to_string());
        s.timeout_s = 60;
        let p = apply(&s, &["network.lan.ipaddr=192.168.2.1".into()]).unwrap();
        assert_eq!(p.deadline_uptime, 1090.0);
        assert_eq!(read_pending(&s).unwrap().deadline_uptime, 1090.0);
        confirm(&s).unwrap();
        env::remove_var("OWRT_CTRL_UPTIME_FILE");
        env::remove_var("OWRT_CTRL_BOOT_ID_FILE");
        env::remove_var("OWRT_CTRL_HEALTH_SIMULATE");
    }

    #[test]
    fn prune_never_deletes_pending_snapshot() {
        let (s, _root) = temp_settings("prune");
        let pending_snap = snapshot(&s, "apply").unwrap();
        ensure_state_dir(&s).unwrap();
        write_pending(&s, &Pending {
            snapshot: pending_snap.clone(),
            deadline_uptime: 1e12,
            boot_id: "boot-A".into(),
            legacy: false,
            touched: Vec::new(),
            token: "t".into(),
        }).unwrap();
        for _ in 0..14 { snapshot(&s, "manual").unwrap(); }
        assert!(pending_snap.is_dir(), "pending snapshot pruned!");
        let count = fs::read_dir(s.snapshots_dir()).unwrap().count();
        assert_eq!(count, 10, "prune keeps 10 total incl. pending");
    }

    #[test]
    fn lan_check_degrades_to_uci_when_ip_missing() {
        let _g = ENV_LOCK.lock().unwrap();
        env::remove_var("OWRT_CTRL_HEALTH_SIMULATE");
        env::remove_var("OWRT_CTRL_HEALTH_CMD");
        env::remove_var("OWRT_CTRL_GATEWAY");
        env::set_var("OWRT_CTRL_DNS_NAME", "");
        env::set_var("OWRT_CTRL_SERVICES", "");
        env::set_var("OWRT_CTRL_LAN_ADDR_CMD", "/nonexistent/ip -4 addr show br-lan");
        let (s, root) = temp_settings("landegrade");
        let fake_uci = root.join("fake-uci-get");
        fs::write(&fake_uci,
            "#!/bin/sh\nif [ \"$2\" = get ]; then echo 192.168.5.1; exit 0; fi\nexit 0\n").unwrap();
        fs::set_permissions(&fake_uci, fs::Permissions::from_mode(0o755)).unwrap();
        env::set_var("OWRT_CTRL_UCI", &fake_uci);
        let (ok, why) = health_ok_expected(Some("192.168.5.1"));
        assert!(ok && why.contains("degraded") && why.contains("unverified"), "{why}");
        let (ok2, why2) = health_ok_expected(Some("192.168.6.1"));
        assert!(!ok2 && why2.contains("mismatch"), "{why2}");
        // ip present but address absent: real failure, no degrade.
        env::set_var("OWRT_CTRL_LAN_ADDR_CMD", "/bin/echo inet 10.0.0.1/24");
        let (ok3, why3) = health_ok_expected(Some("192.168.5.1"));
        assert!(!ok3 && why3.contains("NOT present"), "{why3}");
        let _ = s;
        env::remove_var("OWRT_CTRL_DNS_NAME");
        env::remove_var("OWRT_CTRL_SERVICES");
        env::remove_var("OWRT_CTRL_LAN_ADDR_CMD");
        env::remove_var("OWRT_CTRL_UCI");
    }

    #[test]
    fn flock_failure_refuses_writes() {
        let _g = ENV_LOCK.lock().unwrap();
        env::set_var("OWRT_CTRL_HEALTH_SIMULATE", "ok");
        let (s, _root) = temp_settings("flockfail");
        ensure_state_dir(&s).unwrap();
        // .lock as a directory: open-for-write fails deterministically.
        fs::create_dir_all(s.state_dir.join(".lock")).unwrap();
        assert!(lock_state(&s).is_err());
        let err = apply(&s, &["network.lan.ipaddr=192.168.2.1".into()]).unwrap_err();
        assert!(err.contains("state lock"), "{err}");
        assert!(read_pending(&s).is_none());
        assert!(!fs::read_to_string(s.config_dir.join("network")).unwrap()
            .contains("192.168.2.1"));
        env::remove_var("OWRT_CTRL_HEALTH_SIMULATE");
    }

    // ---- stage 4 upgrade guard ----
    fn fake_upgrade_env(root: &Path, image_bytes: usize, sysupgrade_script: &str) {
        let image = root.join("owrt-upgrade.bin");
        fs::write(&image, vec![0xA5u8; image_bytes]).unwrap();
        let board = root.join("board_name");
        fs::write(&board, "cudy,tr3000-256mb-v1\n").unwrap();
        let fake = root.join("fake-sysupgrade");
        fs::write(&fake, sysupgrade_script).unwrap();
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
        env::set_var("OWRT_CTRL_UPGRADE_IMAGE", &image);
        env::set_var("OWRT_CTRL_BOARD_FILE", &board);
        env::set_var("OWRT_CTRL_SYSUPGRADE", &fake);
        env::remove_var("OWRT_CTRL_UPGRADE_SHA256");
        env::remove_var("OWRT_CTRL_BOARD");
    }
    fn clear_upgrade_env() {
        for k in ["OWRT_CTRL_UPGRADE_IMAGE", "OWRT_CTRL_BOARD_FILE",
                  "OWRT_CTRL_SYSUPGRADE", "OWRT_CTRL_UPGRADE_SHA256",
                  "OWRT_CTRL_BOOT_ID_FILE"] {
            env::remove_var(k);
        }
    }
    #[test]
    fn sha256_known_vectors() {
        // Empty string.
        assert_eq!(Sha256::new().finish_hex(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        // 56-byte FIPS example: padding spills into a second block.
        let mut h = Sha256::new();
        h.update(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq");
        assert_eq!(h.finish_hex(),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
        let mut h = Sha256::new();
        h.update(b"abc");
        assert_eq!(h.finish_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        let mut h = Sha256::new();
        for _ in 0..1000 { h.update(&[b'a'; 1000]); }
        assert_eq!(h.finish_hex(),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
    }
    #[test]
    fn upgrade_check_rejects_small_and_bad_sha_and_sysupgrade_t() {
        let _g = ENV_LOCK.lock().unwrap();
        let (s, root) = temp_settings("upgcheck");
        // Too small (<1MiB).
        fake_upgrade_env(&root, 1024, "#!/bin/sh\nexit 0\n");
        assert!(upgrade_check(&s, None).unwrap_err().contains("too small"));
        // Right size, wrong expected sha.
        fake_upgrade_env(&root, 1024 * 1024, "#!/bin/sh\nexit 0\n");
        let bad = "0".repeat(64);
        assert!(upgrade_check(&s, Some(&bad)).unwrap_err().contains("sha256 mismatch"));
        // sysupgrade -T rejects.
        fake_upgrade_env(&root, 1024 * 1024,
            "#!/bin/sh\nif [ \"$1\" = -T ]; then exit 1; fi\nexit 0\n");
        assert!(upgrade_check(&s, None).unwrap_err().contains("sysupgrade -T"));
        // Board mismatch.
        fake_upgrade_env(&root, 1024 * 1024, "#!/bin/sh\nexit 0\n");
        fs::write(root.join("board_name"), "other,board\n").unwrap();
        assert!(upgrade_check(&s, None).unwrap_err().contains("board mismatch"));
        clear_upgrade_env();
    }
    #[test]
    fn upgrade_refused_while_pending() {
        let _g = ENV_LOCK.lock().unwrap();
        env::set_var("OWRT_CTRL_HEALTH_SIMULATE", "ok");
        let (s, root) = temp_settings("upgpending");
        fake_upgrade_env(&root, 1024 * 1024, "#!/bin/sh\nexit 0\n");
        apply(&s, &["network.lan.ipaddr=192.168.2.1".into()]).unwrap();
        let err = upgrade(&s, None).unwrap_err();
        assert!(err.contains("pending"), "{err}");
        assert!(!upgrade_marker(&s).exists());
        rollback(&s).unwrap();
        env::remove_var("OWRT_CTRL_HEALTH_SIMULATE");
        clear_upgrade_env();
    }
    #[test]
    fn upgrade_backup_marker_and_spawn() {
        let _g = ENV_LOCK.lock().unwrap();
        let (s, root) = temp_settings("upgok");
        let log = root.join("sysupgrade.log");
        let script = format!(
            "#!/bin/sh\necho \"$@\" >> {log}\n\
             if [ \"$1\" = -b ]; then echo backup-data > \"$2\"; exit 0; fi\n\
             if [ \"$1\" = -T ]; then exit 0; fi\nsleep 5\n",
            log = log.display());
        env::set_var("OWRT_CTRL_UPGRADE_SPAWN_WAIT_MS", "200");
        fake_upgrade_env(&root, 1024 * 1024, &script);
        let info = upgrade_check(&s, None).unwrap();
        assert_eq!(info.size, 1024 * 1024);
        let r = upgrade(&s, Some(&info.sha256)).unwrap();
        assert!(r.backup.is_file() && fs::metadata(&r.backup).unwrap().len() > 0);
        assert!(r.snapshot.join("MANIFEST").is_file());
        assert!(upgrade_marker(&s).is_file());
        // Detached spawn: poll the fake's log for the flash call.
        let mut logged = String::new();
        for _ in 0..50 {
            logged = fs::read_to_string(&log).unwrap_or_default();
            if logged.lines().any(|l| l.ends_with("upgrade.bin")
                && !l.starts_with("-T")) { break; }
            thread::sleep(Duration::from_millis(100));
        }
        assert!(logged.contains("-T "), "{logged}");
        assert!(logged.contains("-b "), "{logged}");
        assert!(logged.lines().any(|l| l.ends_with("upgrade.bin")
            && !l.starts_with('-')), "{logged}");
        // Second upgrade refused by marker.
        assert!(upgrade(&s, None).unwrap_err().contains("marker"));
        assert!(status_json(&s).contains("\"upgrade\""));
        assert!(parse_sha_body("sha256=abc").unwrap().is_some());
        assert!(parse_sha_body("path=/etc/passwd").is_err());
        clear_upgrade_env();
    }
    #[test]
    fn marker_boot_lifecycle_and_backup_prune() {
        let _g = ENV_LOCK.lock().unwrap();
        let (s, root) = temp_settings("markerboot");
        fake_upgrade_env(&root, 1024 * 1024, "#!/bin/sh\nexit 0\n");
        let boot_file = root.join("boot_id");
        fs::write(&boot_file, "boot-A\n").unwrap();
        env::set_var("OWRT_CTRL_BOOT_ID_FILE", &boot_file);
        ensure_state_dir(&s).unwrap();
        // Previous-boot marker: boot_recover auto-clears it.
        fs::write(upgrade_marker(&s), "image=x\nboot_id=boot-OLD\n").unwrap();
        assert!(boot_recover(&s).unwrap().is_none());
        assert!(!upgrade_marker(&s).exists(), "stale marker not cleared");
        // Same-boot marker: kept, upgrade refused.
        fs::write(upgrade_marker(&s), "image=x\nboot_id=boot-A\n").unwrap();
        assert!(boot_recover(&s).unwrap().is_none());
        assert!(upgrade_marker(&s).exists(), "same-boot marker cleared!");
        assert!(upgrade(&s, None).unwrap_err().contains("marker"));
        // Legacy marker without boot_id: never auto-cleared.
        fs::write(upgrade_marker(&s), "image=x\nepoch=1\n").unwrap();
        assert!(boot_recover(&s).unwrap().is_none());
        assert!(upgrade_marker(&s).exists(), "legacy marker auto-cleared!");
        assert!(upgrade(&s, None).unwrap_err().contains("marker"));
        // Unreadable boot_id: upgrade refused even with no marker.
        fs::remove_file(upgrade_marker(&s)).unwrap();
        env::set_var("OWRT_CTRL_BOOT_ID_FILE", root.join("no-such-boot"));
        assert!(upgrade(&s, None).unwrap_err().contains("boot_id unreadable"));
        env::set_var("OWRT_CTRL_BOOT_ID_FILE", &boot_file);
        // upgrade_check reports pending/marker explicitly.
        let info = upgrade_check(&s, None).unwrap();
        assert!(!info.pending && !info.marker);
        fs::write(upgrade_marker(&s), "boot_id=boot-A\n").unwrap();
        assert!(upgrade_check(&s, None).unwrap().marker);
        fs::remove_file(upgrade_marker(&s)).unwrap();
        // Backups prune to newest 3.
        for i in 0..5 {
            fs::write(s.state_dir.join(format!("backup-{i}.tar.gz")), "x").unwrap();
            thread::sleep(Duration::from_millis(20));
        }
        prune_backups(&s, 3, None);
        let left: Vec<_> = fs::read_dir(&s.state_dir).unwrap().flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("backup-"))
            .collect();
        assert_eq!(left.len(), 3);
        assert!(s.state_dir.join("backup-4.tar.gz").exists());
        assert!(!s.state_dir.join("backup-0.tar.gz").exists());
        clear_upgrade_env();
    }

    // ---- stage 5 read-only parsers ----
    #[test]
    fn parse_uci_quotes_lists_comments() {
        let secs = parse_uci(
            "# comment\nconfig interface 'lan'\n\toption proto 'static'\n\
             \toption ipaddr \"192.168.1.1\"\n\tlist dns '223.5.5.5'\n\tlist dns '8.8.8.8'\n\
             config wifi-iface\n\toption ssid 'My WiFi #1'\n\toption key 's3cret'\n");
        assert_eq!(secs.len(), 2);
        assert_eq!(secs[0].name.as_deref(), Some("lan"));
        assert_eq!(secs[0].get("ipaddr"), Some("192.168.1.1"));
        assert_eq!(secs[0].list("dns"), vec!["223.5.5.5", "8.8.8.8"]);
        assert_eq!(secs[1].get("ssid"), Some("My WiFi #1"));
        assert!(secs[1].has_secret());
    }
    #[test]
    fn wifi_json_never_leaks_key() {
        let (s, root) = temp_settings("s5wifi");
        fs::write(s.config_dir.join("wireless"),
            "config wifi-device 'radio0'\n\toption channel '6'\n\
             config wifi-iface\n\toption device 'radio0'\n\toption ssid 'Home'\n\
             \toption encryption 'psk2'\n\toption key 's3cret-pass'\n").unwrap();
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        env::set_var("OWRT_CTRL_IW_CMD", "");
        let j = wifi_json(&s);
        env::remove_var("OWRT_CTRL_IW_CMD");
        assert!(j.contains("\"stage\":9"), "{j}");
        assert!(j.contains("\"key_present\":true"), "{j}");
        assert!(!j.contains("s3cret"), "key leaked: {j}");
        let _ = fs::remove_dir_all(&root);
    }
    #[test]
    fn leases_gateway_stations_logs_parsers() {
        let leases = parse_leases("1893456000 aa:bb:cc:dd:ee:ff 192.168.1.100 phone 01:aa\njunk\n");
        assert_eq!(leases.len(), 1);
        assert_eq!(leases[0].hostname, "phone");
        assert_eq!(parse_default_gateway("default via 192.168.1.1 dev eth0 proto dhcp\n").as_deref(),
                   Some("192.168.1.1"));
        // /proc/net/route gateway hex LE: 0101A8C0 = 192.168.1.1
        assert_eq!(parse_default_gateway(
            "Iface Destination Gateway Flags\neth0 00000000 0101A8C0 0003\n").as_deref(),
            Some("192.168.1.1"));
        let st = parse_stations(
            "Station aa:bb:cc:dd:ee:ff (on wlan0)\n\tsignal: -52 dBm\n\
             \trx bitrate: 433.3 MBit/s\n\ttx bitrate: 390.0 MBit/s\n\
             \tconnected time: 3600 seconds\n");
        assert_eq!(st.len(), 1);
        assert_eq!(st[0].signal_dbm, Some(-52));
        assert_eq!(st[0].connected_seconds, Some(3600));
        let logs = parse_logs("a key=abc123 b\nline2\n", 100);
        assert!(!logs[0].contains("abc123"), "{logs:?}");
        assert_eq!(parse_logs("1\n2\n3\n", 2), vec!["2".to_string(), "3".to_string()]);
    }
    #[test]
    fn stage5_json_degrades_without_files() {
        let (s, root) = temp_settings("s5degrade");
        for f in ["network", "wireless", "firewall", "dhcp", "system"] {
            let _ = fs::remove_file(s.config_dir.join(f));
        }
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        env::set_var("OWRT_CTRL_IW_CMD", "");
        env::set_var("OWRT_CTRL_LOG_CMD", "");
        env::set_var("OWRT_CTRL_LEASES_FILE", root.join("no-leases").to_str().unwrap());
        for j in [net_json(&s), wifi_json(&s), dhcp_json(&s), firewall_json(&s), logs_json()] {
            assert!(j.contains("\"stage\":9"), "{j}");
            assert!(j.contains("\"available\":false"), "{j}");
        }
        env::remove_var("OWRT_CTRL_IW_CMD");
        env::remove_var("OWRT_CTRL_LOG_CMD");
        env::remove_var("OWRT_CTRL_LEASES_FILE");
        let _ = fs::remove_dir_all(&root);
    }
    #[test]
    fn panel_has_stage5_cards_textcontent() {
        for id in ["ro_net", "ro_wifi", "ro_dhcp", "ro_firewall", "ro_logs"] {
            assert!(PANEL_HTML.contains(id), "missing {id}");
        }
        assert!(PANEL_HTML.contains("/api/\"+name"));
        assert!(PANEL_HTML.contains("textContent"));
        // Stage 7 UI: no HTML-string injection anywhere.
        assert!(!PANEL_HTML.contains("innerHTML"));
    }

    // ---- stage 6 low-risk writes ----
    #[test]
    fn stage6_whitelist_accepts_and_rejects() {
        assert_eq!(whitelist_changes("timezone", "Asia/Shanghai").unwrap(),
            vec!["system.@system[0].zonename=Asia/Shanghai".to_string(),
                 "system.@system[0].timezone=CST-8".to_string()]);
        assert_eq!(whitelist_changes("ntp_server", "ntp.aliyun.com").unwrap(),
            vec!["!del system.ntp.server".to_string(),
                 "!addlist system.ntp.server=ntp.aliyun.com".to_string()]);
        assert_eq!(whitelist_change("wifi_channel", "auto").unwrap(),
            "wireless.@wifi-device[0].channel=auto");
        assert_eq!(whitelist_change("wifi_channel", "36").unwrap(),
            "wireless.@wifi-device[0].channel=36");
        assert_eq!(whitelist_change("wifi_txpower", "20").unwrap(),
            "wireless.@wifi-device[0].txpower=20");
        assert_eq!(whitelist_change("wifi_encryption", "sae").unwrap(),
            "wireless.@wifi-iface[0].encryption=sae");
        assert!(whitelist_change("wifi_key", "correct horse").is_ok());
        for (k, v) in [("timezone", "../etc"), ("timezone", "Asia//Shanghai"),
                       ("timezone", "Asia/Shang hai"), ("ntp_server", "-bad-.com"),
                       ("ntp_server", "a..b"), ("wifi_channel", "15"),
                       ("wifi_channel", "0"), ("wifi_channel", "abc"),
                       ("wifi_txpower", "31"), ("wifi_txpower", "-1"),
                       ("wifi_encryption", "none"), ("wifi_encryption", "wep"),
                       ("wifi_key", "short"), ("wifi_key", "bad\tkey123"),
                       ("lease_name", "printer")] {
            assert!(whitelist_changes(k, v).is_err(), "{k}={v:?}");
        }
        assert!(validate_wifi_key(&"x".repeat(64)).is_err());
    }
    #[test]
    fn timezone_writes_zonename_and_posix_pair() {
        // Known zones: both options, DST rules included.
        for (zone, posix) in [
            ("Asia/Shanghai", "CST-8"), ("Asia/Chongqing", "CST-8"),
            ("Asia/Hong_Kong", "HKT-8"), ("Asia/Taipei", "CST-8"),
            ("Asia/Tokyo", "JST-9"), ("Asia/Seoul", "KST-9"),
            ("Asia/Singapore", "SGT-8"), ("Asia/Kolkata", "IST-5:30"),
            ("Europe/London", "GMT0BST,M3.5.0/1,M10.5.0"),
            ("Europe/Paris", "CET-1CEST,M3.5.0,M10.5.0/3"),
            ("Europe/Berlin", "CET-1CEST,M3.5.0,M10.5.0/3"),
            ("America/New_York", "EST5EDT,M3.2.0,M11.1.0"),
            ("America/Chicago", "CST6CDT,M3.2.0,M11.1.0"),
            ("America/Denver", "MST7MDT,M3.2.0,M11.1.0"),
            ("America/Los_Angeles", "PST8PDT,M3.2.0,M11.1.0"),
            ("Australia/Sydney", "AEST-10AEDT,M10.1.0,M4.1.0/3"),
            ("UTC", "UTC0"),
        ] {
            assert_eq!(whitelist_changes("timezone", zone).unwrap(), vec![
                format!("system.@system[0].zonename={zone}"),
                format!("system.@system[0].timezone={posix}"),
            ], "{zone}");
        }
        // Unknown but well-formed zones: rejected, never half-written.
        for zone in ["Asia/Nowhere", "Europe/Nowhere", "Mars/Olympus",
                     "Asia/Urumqi", "CST-8"] {
            let e = whitelist_changes("timezone", zone).unwrap_err();
            assert!(e.contains("not in supported list"), "{zone}: {e}");
        }
        // Illegal input still rejected by format validation.
        for zone in ["../etc", "Asia//Shanghai", "Asia/Shang hai",
                     "", "Asia/Shanghai;reboot"] {
            assert!(whitelist_changes("timezone", zone).is_err(), "{zone:?}");
        }
        // Table sanity: unique keys, POSIX values shell/space-free
        // (they travel as one `uci set` argument).
        let mut seen = std::collections::HashSet::new();
        for (zone, posix) in TIMEZONES {
            assert!(seen.insert(zone), "duplicate {zone}");
            assert!(validate_zonename(zone).is_ok(), "{zone}");
            assert!(!posix.is_empty() && !posix.contains(char::is_whitespace),
                "{zone} -> {posix:?}");
        }
        assert!(TIMEZONES.len() >= 60);
    }
    #[test]
    fn stage6_lease_group() {
        let c = parse_apply_body(
            "lease_name=my-printer&lease_mac=AA:BB:CC:DD:EE:FF&lease_ip=192.168.1.50").unwrap();
        assert_eq!(c, vec![
            "dhcp.host_my_printer=host".to_string(),
            "dhcp.host_my_printer.name=my-printer".to_string(),
            "dhcp.host_my_printer.mac=aa:bb:cc:dd:ee:ff".to_string(),
            "dhcp.host_my_printer.ip=192.168.1.50".to_string(),
            "!del dhcp.host_my_printer.duid".to_string(),
            "!del dhcp.host_my_printer.leasetime".to_string(),
            "!del dhcp.host_my_printer.hostid".to_string(),
        ]);
        assert!(parse_apply_body("lease_name=x&lease_ip=192.168.1.50").is_err());
        assert!(parse_apply_body(
            "lease_name=x&lease_mac=01:00:5e:00:00:01&lease_ip=192.168.1.50").is_err());
        assert!(parse_apply_body(
            "lease_name=x&lease_mac=aa:bb:cc:dd:ee:ff&lease_ip=0.0.0.0").is_err());
        // Mixed with a simple key keeps input order.
        let c = parse_apply_body("timezone=UTC&lease_name=a&lease_mac=aa:bb:cc:dd:ee:01&lease_ip=10.0.0.9").unwrap();
        assert_eq!(c[0], "system.@system[0].zonename=UTC");
        assert_eq!(c[1], "system.@system[0].timezone=UTC0");
        assert_eq!(c.len(), 9);
    }
    #[test]
    fn stage6_panel_fields_and_key_write_only() {
        for f in ["timezone","ntp_server","wifi_channel","wifi_txpower",
                  "wifi_encryption","wifi_key","lease_name","lease_mac","lease_ip"] {
            assert!(PANEL_HTML.contains(&format!("f_{f}")), "missing {f}");
        }
        assert!(PANEL_HTML.contains("只写不回显"));
        assert!(PANEL_HTML.contains("type=\"password\""));
    }

    // ---- stage 7 network writes + UI + fixes ----
    #[test]
    fn stage7_whitelist_accepts_and_rejects() {
        let c = whitelist_changes("wan_proto", "dhcp").unwrap();
        assert_eq!(c[0], "network.wan.proto=dhcp");
        assert!(c.contains(&"!del network.wan.password".to_string()));
        assert_eq!(whitelist_change("lan_netmask", "255.255.255.0").unwrap(),
            "network.lan.netmask=255.255.255.0");
        assert_eq!(whitelist_change("dhcp_start", "100").unwrap(),
            "dhcp.lan.start=100");
        assert_eq!(whitelist_change("dhcp_leasetime", "12h").unwrap(),
            "dhcp.lan.leasetime=12h");
        assert_eq!(whitelist_change("zone_wan_input", "REJECT").unwrap(),
            "!zone wan input=REJECT");
        for (k, v) in [("wan_proto", "static"), ("wan_proto", "pppoe"),
                       ("lan_netmask", "255.255.0.255"),
                       ("lan_netmask", "255.255.255.254"),
                       ("dhcp_start", "0"),
                       ("dhcp_limit", "0"),
                       ("dhcp_leasetime", "12x"), ("dhcp_leasetime", "0h"),
                       ("dhcp_leasetime", "h"),
                       ("zone_lan_input", "accept"),
                       ("zone_wan_forward", "ALLOW"),
                       ("wan_ip", "1.2.3.4"), ("fwd_name", "nas")] {
            assert!(whitelist_changes(k, v).is_err(), "{k}={v:?}");
        }
    }
    #[test]
    fn stage7_groups() {
        let c = parse_apply_body(
            "wan_ip=203.0.113.10&wan_netmask=255.255.255.0&wan_gateway=203.0.113.1&wan_dns=8.8.8.8").unwrap();
        assert_eq!(c[0], "network.wan.proto=static");
        assert!(c.contains(&"!addlist network.wan.dns=8.8.8.8".to_string()));
        // Gateway outside subnet rejected; partial group rejected.
        assert!(parse_apply_body(
            "wan_ip=203.0.113.10&wan_netmask=255.255.255.0&wan_gateway=198.51.100.1").is_err());
        assert!(parse_apply_body("wan_ip=203.0.113.10&wan_gateway=203.0.113.1").is_err());
        assert!(parse_apply_body("wan_dns=8.8.8.8").is_err());
        // PPPoE group; password never in error text.
        let c = parse_apply_body("wan_username=user@isp&wan_password=s3cret!").unwrap();
        assert_eq!(c[0], "network.wan.proto=pppoe");
        assert!(parse_apply_body("wan_username=user&wan_password=a+b").is_ok());
        let e = parse_apply_body("wan_username=user&wan_password=+abc").unwrap_err();
        assert!(!e.contains("has space"));
        assert!(parse_apply_body("wan_username=only").is_err());
        // WAN modes are exclusive.
        assert!(parse_apply_body(
            "wan_proto=dhcp&wan_username=u&wan_password=p").is_err());
        // Port forward group.
        let c = parse_apply_body(
            "fwd_name=my-nas&fwd_src_dport=8080&fwd_dest_ip=192.168.1.50&fwd_dest_port=80&fwd_proto=tcp").unwrap();
        assert_eq!(c[0], "firewall.fwd_my_nas=redirect");
        assert!(c.contains(&"firewall.fwd_my_nas.target=DNAT".to_string()));
        assert!(parse_apply_body(
            "fwd_name=nas&fwd_src_dport=0&fwd_dest_ip=192.168.1.50&fwd_dest_port=80&fwd_proto=tcp").is_err());
        assert!(parse_apply_body(
            "fwd_name=nas&fwd_src_dport=8080&fwd_dest_ip=8.8.8.8&fwd_dest_port=80&fwd_proto=tcp").is_err());
        assert!(parse_apply_body("fwd_name=nas&fwd_src_dport=8080").is_err());
    }
    #[test]
    fn stage7_panel_fields_and_ui() {
        for f in ["wan_proto","wan_ip","wan_netmask","wan_gateway","wan_dns",
                  "wan_username","wan_password","lan_netmask","dhcp_start",
                  "dhcp_limit","dhcp_leasetime","fwd_name","fwd_src_dport",
                  "fwd_dest_ip","fwd_dest_port","fwd_proto","zone_lan_input",
                  "zone_wan_input","zone_wan_forward"] {
            assert!(PANEL_HTML.contains(&format!("f_{f}")), "missing {f}");
        }
        assert!(PANEL_HTML.contains("prefers-color-scheme"));
        assert!(PANEL_HTML.contains("createElement"));
        assert!(!PANEL_HTML.contains("innerHTML"));
        assert!(PANEL_HTML.contains("0.9.2"));
    }
    #[test]
    fn stage7_logs_query_and_lease_filter() {
        let _g = ENV_LOCK.lock().unwrap();
        let script = env::temp_dir()
            .join(format!("owrt-ctrl-logtest-{}.sh", std::process::id()));
        fs::write(&script,
            "#!/bin/sh\nprintf 'alpha one\\nBeta two\\nalpha three\\n'\n").unwrap();
        fs::set_permissions(&script,
            fs::Permissions::from_mode(0o755)).unwrap();
        env::set_var("OWRT_CTRL_LOG_CMD", format!("sh {}", script.display()));
        let j = logs_json_query("limit=2&filter=ALPHA");
        assert!(j.contains("\"limit\":2"), "{j}");
        assert!(j.contains("alpha three") && !j.contains("Beta"), "{j}"); // parse_logs keeps last N
        let j = logs_json_query("limit=99999");
        assert!(j.contains("\"limit\":500"), "{j}");
        env::remove_var("OWRT_CTRL_LOG_CMD");
        let _ = fs::remove_file(&script);
    }

    // ---- stage 6 fix (0.6.1): secret redaction + reload map ----
    #[test]
    fn stage6fix_error_redacts_secrets() {
        assert_eq!(redact_arg("wireless.@wifi-iface[0].key=hunter2"),
            "wireless.@wifi-iface[0].key=***");
        assert_eq!(redact_arg("network.wan.password=hunter2"),
            "network.wan.password=***");
        assert_eq!(redact_arg("network.lan.ipaddr=192.168.1.1"),
            "network.lan.ipaddr=192.168.1.1");
        let e = run_cmd("false",
            &["set", "wireless.@wifi-iface[0].key=hunter2"]).unwrap_err();
        assert!(!e.contains("hunter2"), "{e}");
        assert!(e.contains("key=***"), "{e}");
    }
    #[test]
    fn stage6fix_reload_mapping() {
        assert_eq!(reload_cmds("dhcp").unwrap(),
            vec!["/etc/init.d/dnsmasq restart".to_string()]);
        assert_eq!(reload_cmds("firewall").unwrap(),
            vec!["/etc/init.d/firewall reload".to_string()]);
        assert!(reload_cmds("system").unwrap().iter()
            .any(|c| c.contains("sysntpd")));
        assert_eq!(reload_cmds("network").unwrap(),
            vec!["/etc/init.d/network reload".to_string()]);
        assert!(reload_cmds("bogus").is_none());
    }

    // ---- stage 8: six fixes + system surface ----
    #[test]
    fn stage8_wan_switch_clears_stale_fields() {
        let dhcp = whitelist_changes("wan_proto", "dhcp").unwrap();
        for f in ["ipaddr", "netmask", "gateway", "dns", "username", "password"] {
            assert!(dhcp.contains(&format!("!del network.wan.{f}")), "{f}");
        }
        let st = wan_static_changes("1.2.3.4", "255.255.255.0", "1.2.3.1",
                                    Some("8.8.8.8")).unwrap();
        assert!(st.contains(&"!del network.wan.username".to_string()));
        assert!(st.contains(&"!del network.wan.password".to_string()));
        let del = st.iter().position(|c| c == "!del network.wan.dns").unwrap();
        assert_eq!(st[del + 1], "!addlist network.wan.dns=8.8.8.8");
        let pp = wan_pppoe_changes("user@isp", "a b c").unwrap();
        for f in ["ipaddr", "netmask", "gateway", "dns"] {
            assert!(pp.contains(&format!("!del network.wan.{f}")), "{f}");
        }
        assert!(wan_pppoe_changes("user", " lead").is_err());
        assert!(wan_pppoe_changes("user", "trail ").is_err());
        assert!(validate_wifi_key(" correcthorse").is_err());
        assert!(validate_wifi_key("correcthorse ").is_err());
        assert!(validate_wifi_key("correct horse").is_ok());
    }
    fn stage8_settings(tag: &str) -> (Settings, PathBuf) {
        let (s, root) = temp_settings(tag);
        fs::write(s.config_dir.join("network"),
            "config interface 'lan'\n option ipaddr '192.168.1.1'\n \
             option netmask '255.255.255.0'\n").unwrap();
        fs::write(s.config_dir.join("dhcp"),
            "config dhcp 'lan'\n option start '100'\n option limit '150'\n")
            .unwrap();
        (s, root)
    }
    #[test]
    fn stage8_dhcp_pool_joint_validation() {
        let (s, _root) = stage8_settings("dhcp-pool");
        // 200..=254 is exactly the last valid pool under /24 (0.9.1
        // off-by-one fix); 200+56 would reach broadcast offset 255.
        assert!(parse_apply_body_settings(&s,
            "dhcp_start=200&dhcp_limit=56").is_err());
        assert!(parse_apply_body_settings(&s,
            "dhcp_start=200&dhcp_limit=55").is_ok());
        // Merged with current limit=150: start alone can overflow.
        assert!(parse_apply_body_settings(&s, "dhcp_start=200").is_err());
        assert!(parse_apply_body_settings(&s, "dhcp_limit=54").is_ok());
    }
    #[test]
    fn stage8_fwd_duplicate_subnet_and_delete() {
        let (s, _root) = stage8_settings("fwd8");
        fs::write(s.config_dir.join("firewall"),
            "config redirect 'fwd_old'\n option name 'old'\n \
             option proto 'tcp'\n option src_dport '8080'\n").unwrap();
        let grp = |name: &str, proto: &str, dip: &str| format!(
            "fwd_name={name}&fwd_src_dport=8080&fwd_dest_ip={dip}\
             &fwd_dest_port=80&fwd_proto={proto}");
        assert!(parse_apply_body_settings(&s,
            &grp("other", "tcp", "192.168.1.50")).is_err());
        assert!(parse_apply_body_settings(&s,
            &grp("other", "tcpudp", "192.168.1.50")).is_err());
        assert!(parse_apply_body_settings(&s,
            &grp("other", "udp", "192.168.1.50")).is_ok());
        assert!(parse_apply_body_settings(&s,
            &grp("other", "udp", "192.168.2.50")).is_err());
        // Same name update is idempotent, not a duplicate.
        assert!(parse_apply_body_settings(&s,
            &grp("old", "tcp", "192.168.1.50")).is_ok());
        let c = parse_apply_body_settings(&s, "fwd_delete=old").unwrap();
        assert_eq!(c, vec!["!delsec firewall.fwd_old".to_string()]);
        assert!(parse_apply_body_settings(&s, "fwd_delete=missing").is_err());
    }
    #[test]
    fn stage8_encryption_needs_key() {
        let (s, _root) = stage8_settings("enc8");
        fs::write(s.config_dir.join("wireless"),
            "config wifi-iface\n option ssid 'x'\n option encryption 'none'\n")
            .unwrap();
        assert!(parse_apply_body_settings(&s, "wifi_encryption=sae").is_err());
        assert!(parse_apply_body_settings(&s,
            "wifi_encryption=sae&wifi_key=correcthorse").is_ok());
        fs::write(s.config_dir.join("wireless"),
            "config wifi-iface\n option ssid 'x'\n option key 'secret123'\n")
            .unwrap();
        assert!(parse_apply_body_settings(&s, "wifi_encryption=sae").is_ok());
    }
    #[test]
    fn stage8_wan_health_necessary_condition() {
        let _g = ENV_LOCK.lock().unwrap();
        env::set_var("OWRT_CTRL_HEALTH_SIMULATE", "ok");
        env::set_var("OWRT_CTRL_WAN_WAIT_S", "0");
        let (s, root) = stage8_settings("wan-health");
        let noaddr = root.join("ip-noaddr");
        fs::write(&noaddr, "#!/bin/sh\necho '2: eth1: <UP>'\n").unwrap();
        fs::set_permissions(&noaddr, fs::Permissions::from_mode(0o755)).unwrap();
        env::set_var("OWRT_CTRL_WAN_ADDR_CMD", noaddr.display().to_string());
        let (ok, why) = wan_address_check(&s);
        assert!(!ok && why.contains("no IPv4"), "{why}");
        // WAN change + no address => immediate rollback, no pending.
        let changes = whitelist_changes("wan_proto", "dhcp").unwrap();
        let err = apply(&s, &changes).unwrap_err();
        assert!(err.contains("rolled back"), "{err}");
        assert!(read_pending(&s).is_none());
        let addr = root.join("ip-addr");
        fs::write(&addr,
            "#!/bin/sh\necho '    inet 203.0.113.5/24 scope global eth1'\n")
            .unwrap();
        fs::set_permissions(&addr, fs::Permissions::from_mode(0o755)).unwrap();
        env::set_var("OWRT_CTRL_WAN_ADDR_CMD", addr.display().to_string());
        assert!(wan_address_check(&s).0);
        apply(&s, &changes).unwrap();
        confirm(&s).unwrap();
        env::remove_var("OWRT_CTRL_WAN_ADDR_CMD");
        env::remove_var("OWRT_CTRL_WAN_WAIT_S");
        env::remove_var("OWRT_CTRL_HEALTH_SIMULATE");
    }
    #[test]
    fn stage8_service_and_reboot_guards() {
        let _g = ENV_LOCK.lock().unwrap();
        let (s, root) = stage8_settings("svc8");
        assert!(service_action(&s, "service=bogus&action=start").is_err());
        assert!(service_action(&s, "service=owrt-ctrl&action=stop").is_err());
        assert!(service_action(&s, "service=owrt-ctrl&action=disable").is_err());
        assert!(service_action(&s, "service=network&action=stop").is_err());
        let init = root.join("init.d");
        fs::create_dir_all(&init).unwrap();
        fs::write(init.join("network"), "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(init.join("network"),
                            fs::Permissions::from_mode(0o755)).unwrap();
        env::set_var("OWRT_CTRL_INIT_DIR", init.display().to_string());
        assert!(service_action(&s, "service=network&action=restart").is_ok());
        assert!(reboot_action(&s, "").is_err());
        env::set_var("OWRT_CTRL_HEALTH_SIMULATE", "ok");
        apply(&s, &["network.lan.ipaddr=192.168.1.2".into()]).unwrap();
        assert!(reboot_action(&s, "confirm=yes").is_err());
        rollback(&s).unwrap();
        env::set_var("OWRT_CTRL_REBOOT_CMD", "/bin/true");
        env::set_var("OWRT_CTRL_REBOOT_DELAY_S", "0");
        assert!(reboot_action(&s, "confirm=yes").is_ok());
        env::remove_var("OWRT_CTRL_INIT_DIR");
        env::remove_var("OWRT_CTRL_REBOOT_CMD");
        env::remove_var("OWRT_CTRL_REBOOT_DELAY_S");
        env::remove_var("OWRT_CTRL_HEALTH_SIMULATE");
    }
    // ---- 0.9.2 reboot marker + CLI reboot regression tests ----
    fn reboot_test_env(root: &Path, boot: &str) -> (PathBuf, PathBuf) {
        let uptime_file = root.join("uptime");
        let boot_file = root.join("boot_id");
        fs::write(&uptime_file, "1000.0 0\n").unwrap();
        fs::write(&boot_file, format!("{boot}\n")).unwrap();
        env::set_var("OWRT_CTRL_UPTIME_FILE", &uptime_file);
        env::set_var("OWRT_CTRL_BOOT_ID_FILE", &boot_file);
        env::set_var("OWRT_CTRL_HEALTH_SIMULATE", "ok");
        (uptime_file, boot_file)
    }
    fn reboot_test_env_clear() {
        for k in ["OWRT_CTRL_UPTIME_FILE", "OWRT_CTRL_BOOT_ID_FILE",
                  "OWRT_CTRL_HEALTH_SIMULATE", "OWRT_CTRL_REBOOT_CMD",
                  "OWRT_CTRL_REBOOT_DELAY_S"] {
            env::remove_var(k);
        }
    }
    fn fake_reboot_cmd(root: &Path, sentinel: &Path) -> PathBuf {
        let fake = root.join("fake-reboot");
        fs::write(&fake, format!("#!/bin/sh\necho ran >> {}\nexit 0\n",
            sentinel.display())).unwrap();
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
        fake
    }

    #[test]
    fn reboot_marker_cross_boot_legacy_corrupt_idempotent() {
        let _g = ENV_LOCK.lock().unwrap();
        let (s, root) = temp_settings("rebootmarker");
        let (_up, boot_file) = reboot_test_env(&root, "boot-A");
        fs::create_dir_all(&s.state_dir).unwrap();
        let marker = reboot_marker(&s);
        // Same boot: kept, boot_recover repeat is safe.
        fs::write(&marker, "boot_id=boot-A\n").unwrap();
        assert!(boot_recover(&s).unwrap().is_none());
        assert!(marker.exists(), "same-boot marker must be kept");
        assert!(boot_recover(&s).unwrap().is_none());
        assert!(marker.exists());
        // Different boot: cleared, repeat with absent marker is safe.
        fs::write(&boot_file, "boot-B\n").unwrap();
        assert!(boot_recover(&s).unwrap().is_none());
        assert!(!marker.exists(), "previous-boot marker must be cleared");
        assert!(boot_recover(&s).unwrap().is_none());
        assert!(!marker.exists());
        // Legacy pre-0.9.2 fixed content "1": cleared.
        fs::write(&marker, "1").unwrap();
        assert!(boot_recover(&s).unwrap().is_none());
        assert!(!marker.exists(), "legacy marker must be cleared");
        // Corrupt content: cleared, never a permanent deadlock.
        for bad in ["garbage!!", "boot_id=boot-B\nextra=1\n",
                    "boot_id=\n", "boot_id=has space\n", ""] {
            fs::write(&marker, bad).unwrap();
            assert!(boot_recover(&s).unwrap().is_none(), "bad={bad:?}");
            assert!(!marker.exists(), "corrupt marker {bad:?} must be cleared");
        }
        // boot_id unreadable: valid marker kept, error surfaced,
        // never treated as cross-boot evidence.
        fs::write(&marker, "boot_id=boot-B\n").unwrap();
        env::set_var("OWRT_CTRL_BOOT_ID_FILE", root.join("no-such-boot-id"));
        assert!(clear_stale_reboot_marker(&s).is_err());
        assert!(marker.exists(), "unjudgeable marker must be kept");
        assert!(boot_recover(&s).unwrap().is_none());
        assert!(marker.exists());
        env::set_var("OWRT_CTRL_BOOT_ID_FILE", &boot_file);
        // Deletion failure: marker is a directory. Error is
        // returned/logged, boot_recover does not pretend success
        // and does not block, marker remains refusing writes.
        fs::remove_file(&marker).unwrap();
        fs::create_dir_all(&marker).unwrap();
        assert!(clear_stale_reboot_marker(&s).is_err());
        assert!(marker.exists());
        assert!(boot_recover(&s).unwrap().is_none());
        assert!(marker.exists(), "failed deletion must not fake success");
        fs::remove_dir_all(&marker).unwrap();
        reboot_test_env_clear();
    }

    #[test]
    fn reboot_sync_cli_executes_delay_and_failure_clears() {
        let _g = ENV_LOCK.lock().unwrap();
        let (s, root) = temp_settings("rebootsync");
        let (_up, boot_file) = reboot_test_env(&root, "boot-A");
        let sentinel = root.join("reboot-ran");
        let fake = fake_reboot_cmd(&root, &sentinel);
        env::set_var("OWRT_CTRL_REBOOT_CMD", fake.display().to_string());
        env::set_var("OWRT_CTRL_REBOOT_DELAY_S", "1");
        // CLI sync path: returns only after delay + command ran.
        let start = std::time::Instant::now();
        let j = reboot_action_mode(&s, "confirm=yes", true).unwrap();
        assert!(start.elapsed() >= Duration::from_secs(1),
            "CLI reboot must wait out the delay: {:?}", start.elapsed());
        assert!(j.contains("\"executed\":true"), "{j}");
        assert!(sentinel.exists(), "fake reboot command must actually run");
        // Success leaves a new-format marker for this boot.
        let marker = reboot_marker(&s);
        assert_eq!(fs::read_to_string(&marker).unwrap(), "boot_id=boot-A\n");
        // Same boot: apply still refused.
        assert!(apply(&s, &["network.lan.ipaddr=192.168.5.1".into()]).is_err());
        // Simulated new boot: boot_recover clears, apply succeeds.
        fs::write(&boot_file, "boot-B\n").unwrap();
        assert!(boot_recover(&s).unwrap().is_none());
        assert!(!marker.exists());
        apply(&s, &["network.lan.ipaddr=192.168.5.1".into()]).unwrap();
        confirm(&s).unwrap();
        // Command failure: Err (not fake success), marker removed.
        env::set_var("OWRT_CTRL_REBOOT_CMD", "/bin/false");
        env::set_var("OWRT_CTRL_REBOOT_DELAY_S", "0");
        let err = reboot_action_mode(&s, "confirm=yes", true).unwrap_err();
        assert!(err.contains("reboot command failed"), "{err}");
        assert!(!marker.exists(), "failed reboot must remove marker");
        // boot_id unreadable: reboot refused, no marker, cmd not run.
        fs::remove_file(&sentinel).unwrap();
        env::set_var("OWRT_CTRL_REBOOT_CMD", fake.display().to_string());
        env::set_var("OWRT_CTRL_BOOT_ID_FILE", root.join("no-such-boot-id"));
        assert!(reboot_action_mode(&s, "confirm=yes", true).is_err());
        assert!(!marker.exists());
        assert!(!sentinel.exists(), "command must not run when refused");
        reboot_test_env_clear();
    }

    #[test]
    fn reboot_panel_async_delay_window_and_full_chain() {
        let _g = ENV_LOCK.lock().unwrap();
        let (s, root) = temp_settings("rebootasync");
        let (_up, boot_file) = reboot_test_env(&root, "boot-A");
        let sentinel = root.join("reboot-ran");
        let fake = fake_reboot_cmd(&root, &sentinel);
        env::set_var("OWRT_CTRL_REBOOT_CMD", fake.display().to_string());
        env::set_var("OWRT_CTRL_REBOOT_DELAY_S", "1");
        // Panel path stays async: returns before the delay elapses.
        let start = std::time::Instant::now();
        let j = reboot_action(&s, "confirm=yes").unwrap();
        assert!(start.elapsed() < Duration::from_millis(900),
            "panel reboot must stay async: {:?}", start.elapsed());
        assert!(j.contains("\"rebooting\":true"), "{j}");
        let marker = reboot_marker(&s);
        assert_eq!(fs::read_to_string(&marker).unwrap(), "boot_id=boot-A\n");
        assert!(!sentinel.exists(), "command runs only after delay");
        // Delay window: apply refused at full strength, and a
        // second reboot is refused too.
        let err = apply(&s, &["network.lan.ipaddr=192.168.6.1".into()])
            .unwrap_err();
        assert!(err.contains("reboot in progress"), "{err}");
        assert!(reboot_action(&s, "confirm=yes").is_err());
        // After the delay the command has run; success keeps marker.
        thread::sleep(Duration::from_millis(1300));
        assert!(sentinel.exists(), "async reboot command must run");
        assert!(marker.exists(), "successful reboot keeps marker till next boot");
        // Full chain: simulated new boot -> apply succeeds.
        fs::write(&boot_file, "boot-B\n").unwrap();
        assert!(boot_recover(&s).unwrap().is_none());
        assert!(!marker.exists());
        apply(&s, &["network.lan.ipaddr=192.168.6.1".into()]).unwrap();
        confirm(&s).unwrap();
        reboot_test_env_clear();
    }
    #[test]
    fn stage8_backup_restore_and_tar_validation() {
        let _g = ENV_LOCK.lock().unwrap();
        let (s, root) = stage8_settings("backup8");
        let fake = root.join("fake-sysupgrade");
        fs::write(&fake, "#!/bin/sh\nif [ \"$1\" = -b ]; then \
            echo backupdata > \"$2\"; fi\nexit 0\n").unwrap();
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
        env::set_var("OWRT_CTRL_SYSUPGRADE", fake.display().to_string());
        let j = backup_create(&s).unwrap();
        assert!(j.contains("backup-"), "{j}");
        let list = list_backups(&s);
        assert_eq!(list.len(), 1);
        let (name, bytes) = backup_download(&s, &list[0].0).unwrap();
        assert_eq!(name, list[0].0);
        assert!(!bytes.is_empty());
        assert!(backup_download(&s, "../etc/passwd").is_err());
        assert!(backup_download(&s, "backup-1.tar.gz/evil").is_err());
        // Prune keeps newest 5.
        for i in 1..=6 {
            fs::write(backups_dir(&s).join(format!("backup-{i}.tar.gz")),
                      "x").unwrap();
        }
        prune_backup_dir(&s, 5, None);
        assert_eq!(list_backups(&s).len(), 5);
        // Tar entry validation.
        assert!(validate_tar_entries("etc/config/network\n").is_ok());
        assert!(validate_tar_entries("./etc/config/network\n").is_ok());
        assert!(validate_tar_entries("../etc/config/network\n").is_err());
        assert!(validate_tar_entries("/etc/config/network\n").is_err());
        assert!(validate_tar_entries("etc/passwd\n").is_err());
        // Restore a real tar.gz with etc/config payload.
        let staging = root.join("staging/etc/config");
        fs::create_dir_all(&staging).unwrap();
        fs::write(staging.join("network"), "config interface 'lan'\n").unwrap();
        let archive = backups_dir(&s).join("backup-424242.tar.gz");
        let st = Command::new("tar")
            .args(["-czf", &archive.display().to_string(),
                   "-C", &root.join("staging").display().to_string(),
                   "etc/config/network"])
            .status().unwrap();
        assert!(st.success());
        assert!(restore_backup(&s, "name=backup-424242.tar.gz").is_err());
        env::set_var("OWRT_CTRL_HEALTH_SIMULATE", "ok");
        let j = restore_backup(&s,
            "name=backup-424242.tar.gz&confirm=yes").unwrap();
        assert!(j.contains("pre-restore") || j.contains("snapshot"), "{j}");
        assert!(j.contains("confirm_within_seconds"), "{j}");
        assert!(latest_snapshot(&s).is_some());
        // Restore is transactional now: confirm keeps it.
        confirm(&s).unwrap();
        env::remove_var("OWRT_CTRL_HEALTH_SIMULATE");
        env::remove_var("OWRT_CTRL_SYSUPGRADE");
    }
    #[test]
    fn stage8_cron_preset_toggle() {
        let _g = ENV_LOCK.lock().unwrap();
        let (s, root) = stage8_settings("cron8");
        let crontab = root.join("crontabs/root");
        fs::create_dir_all(crontab.parent().unwrap()).unwrap();
        fs::write(&crontab, "0 3 * * * /usr/bin/other-job\n").unwrap();
        env::set_var("OWRT_CTRL_CRONTAB", crontab.display().to_string());
        let cron_init = root.join("init.d");
        fs::create_dir_all(&cron_init).unwrap();
        fs::write(cron_init.join("cron"), "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(cron_init.join("cron"),
            fs::Permissions::from_mode(0o755)).unwrap();
        env::set_var("OWRT_CTRL_INIT_DIR", cron_init.display().to_string());
        assert!(cron_set(&s, "cron_reboot_daily=25:00").is_err());
        cron_set(&s, "cron_reboot_daily=04:30").unwrap();
        let text = fs::read_to_string(&crontab).unwrap();
        assert!(text.contains("30 4 * * * /sbin/reboot # owrt-ctrl:daily-reboot"),
                "{text}");
        assert!(text.contains("other-job"), "{text}");
        assert!(PathBuf::from(format!("{}.bak", crontab.display())).exists());
        assert!(cron_json().contains("\"daily_reboot\":\"04:30\""));
        cron_set(&s, "cron_reboot_daily=off").unwrap();
        let text = fs::read_to_string(&crontab).unwrap();
        assert!(!text.contains("daily-reboot") && text.contains("other-job"),
                "{text}");
        let rows = parse_cron("0 3 * * * run password=hunter2 now\n# comment\n");
        assert_eq!(rows.len(), 1);
        assert!(!rows[0].1.contains("hunter2"), "{:?}", rows);
        env::remove_var("OWRT_CTRL_CRONTAB");
        env::remove_var("OWRT_CTRL_INIT_DIR");
    }
    #[test]
    fn stage8_panel_system_card() {
        assert!(PANEL_HTML.contains("0.9.2"));
        assert!(PANEL_HTML.contains("sys_services"));
        assert!(PANEL_HTML.contains("btn_backup"));
        assert!(PANEL_HTML.contains("btn_reboot"));
        assert!(PANEL_HTML.contains("f_fwd_delete"));
        assert!(PANEL_HTML.contains("log_filter"));
        assert!(!PANEL_HTML.contains("innerHTML"));
        let (s, _root) = stage8_settings("panel8");
        assert!(services_json(&s).contains("\"stage\":9"));
        assert!(backup_list_json(&s).contains("\"stage\":9"));
    }

    // ---- stage 9: LuCI removal surface + WARP ----
    const WARP_PUB: &str = "YAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
    fn warp_body(extra: &str) -> String {
        format!("warp_enabled=1&warp_peer_pubkey={}&warp_endpoint=\
                 engage.cloudflareclient.com:2408&warp_address4=\
                 172.16.0.2/32{extra}", url_encode(WARP_PUB))
    }
    fn url_encode(s: &str) -> String {
        s.replace('+', "%2B").replace('/', "%2F").replace('=', "%3D")
    }
    #[test]
    fn stage9_warp_validation() {
        let (s, _root) = stage8_settings("warp9val");
        // No private key anywhere -> refuse before transaction.
        assert!(parse_apply_body_settings(&s, &warp_body("")).is_err());
        // With pasted private key: full change set.
        let c = parse_apply_body_settings(&s,
            &warp_body(&format!("&warp_private_key={}", url_encode(WARP_PUB))))
            .unwrap();
        for want in ["network.warp=interface",
                     "network.warp.proto=wireguard",
                     "network.warp.disabled=0",
                     "network.warp_peer=wireguard_warp",
                     "firewall.warp_killswitch.target=DROP",
                     "firewall.warp_fwd.dest=warp",
                     "firewall.warp_v6block.family=ipv6",
                     "dhcp.@dnsmasq[0].noresolv=1"] {
            assert!(c.contains(&want.to_string()), "{want} in {c:?}");
        }
        assert!(c.iter().any(|x| x.starts_with("network.warp.private_key=")));
        // Bad pubkey / endpoint / address / reserved / mtu.
        let bad = |b: String| parse_apply_body_settings(&s, &b).is_err();
        assert!(bad(warp_body("").replace(
            &url_encode(WARP_PUB), "not-base64")));
        assert!(bad(format!("warp_enabled=1&warp_peer_pubkey={}\
            &warp_endpoint=noport&warp_address4=172.16.0.2/32",
            url_encode(WARP_PUB))));
        assert!(bad(format!("warp_enabled=1&warp_peer_pubkey={}\
            &warp_endpoint=engage.cloudflareclient.com:2408\
            &warp_address4=172.16.0.2/24", url_encode(WARP_PUB))));
        assert!(bad(warp_body("&warp_reserved=1,2,300")));
        assert!(bad(warp_body("&warp_mtu=9000")));
        assert!(bad(warp_body("&warp_address6=2606:4700::2/64")));
        // Partial group and arbitrary config text refused.
        assert!(bad(format!("warp_enabled=1&warp_peer_pubkey={}",
                            url_encode(WARP_PUB))));
        assert!(bad("warp_config=%5BInterface%5D".into()));
        assert!(bad("warp_enabled=2".into()));
        assert!(bad("warp_enabled=1".into())); // not configured
        assert!(bad("warp_enabled=0".into())); // nothing to disable
        // v6 address present -> no v6 block rule.
        let c6 = parse_apply_body_settings(&s, &warp_body(&format!(
            "&warp_private_key={}&warp_address6=2606:4700:110::2/128",
            url_encode(WARP_PUB)))).unwrap();
        assert!(c6.contains(&"!delsec? firewall.warp_v6block".to_string()));
        assert!(!c6.contains(
            &"firewall.warp_v6block.family=ipv6".to_string()));
    }
    #[test]
    fn stage9_warp_genkey_and_toggle() {
        let _g = ENV_LOCK.lock().unwrap();
        env::set_var("OWRT_CTRL_HEALTH_SIMULATE", "ok");
        env::set_var("OWRT_CTRL_WARP_WAIT_S", "0");
        let (s, root) = stage8_settings("warp9gen");
        // Fake wg: genkey/pubkey/handshake from files.
        let wg = root.join("wg");
        fs::write(&wg, format!(
            "#!/bin/sh\ncase \"$1\" in\n genkey) echo '{WARP_PUB}';;\n \
             pubkey) cat >/dev/null; echo '{WARP_PUB}';;\n \
             show) echo \"peerkey 1700000000\";;\nesac\n")).unwrap();
        fs::set_permissions(&wg, fs::Permissions::from_mode(0o755)).unwrap();
        env::set_var("OWRT_CTRL_WG_CMD", wg.display().to_string());
        // Fake uci that records into config files is overkill; use
        // the test uci stub pattern: apply writes via s.uci.
        let j = warp_genkey(&s, "").unwrap();
        assert!(j.contains("public_key"), "{j}");
        assert!(!j.contains("private_key\":\""), "{j}");
        confirm(&s).unwrap();
        // Fake uci only appends comments; simulate stored key.
        fs::write(s.config_dir.join("network"), format!(
            "config interface 'warp'\n option proto 'wireguard'\n\
             option private_key '{WARP_PUB}'\n")).unwrap();
        // Overwrite needs confirm.
        assert!(warp_genkey(&s, "").is_err());
        warp_genkey(&s, "confirm=yes").unwrap();
        rollback(&s).unwrap();
        // Handshake check passes with fake wg, fails with zero.
        assert!(warp_handshake_check(0, None).0);
        let wg0 = root.join("wg0");
        fs::write(&wg0, "#!/bin/sh\necho 'peerkey 0'\n").unwrap();
        fs::set_permissions(&wg0, fs::Permissions::from_mode(0o755)).unwrap();
        env::set_var("OWRT_CTRL_WG_CMD", wg0.display().to_string());
        assert!(!warp_handshake_check(0, None).0);
        env::remove_var("OWRT_CTRL_WG_CMD");
        env::remove_var("OWRT_CTRL_WARP_WAIT_S");
        env::remove_var("OWRT_CTRL_HEALTH_SIMULATE");
    }
    #[test]
    fn stage9_warp_json_never_leaks_private_key() {
        let (s, _root) = stage8_settings("warp9json");
        fs::write(s.config_dir.join("network"), format!(
            "config interface 'lan'\n option ipaddr '192.168.1.1'\n\
             config interface 'warp'\n option proto 'wireguard'\n\
             option private_key '{WARP_PUB}'\n option disabled '0'\n\
             list addresses '172.16.0.2/32'\n\
             config wireguard_warp 'warp_peer'\n\
             option public_key '{WARP_PUB}'\n\
             option endpoint_host 'engage.cloudflareclient.com'\n\
             option endpoint_port '2408'\n")).unwrap();
        let j = warp_json(&s);
        assert!(j.contains("\"configured\":true"), "{j}");
        assert!(j.contains("\"private_key_present\":true"), "{j}");
        // Public key may show; the private value must not appear
        // under a private_key field (same test value, check shape).
        assert!(!j.contains("\"private_key\":\""), "{j}");
        let n = net_json(&s);
        assert!(n.contains("\"private_key_present\":true"), "{n}");
        assert!(!n.contains("\"private_key\":\""), "{n}");
        // Disable now allowed (configured), enable alone allowed.
        assert!(parse_apply_body_settings(&s, "warp_enabled=0").is_ok());
        assert!(parse_apply_body_settings(&s, "warp_enabled=1").is_ok());
        let off = parse_apply_body_settings(&s, "warp_enabled=0").unwrap();
        assert!(off.contains(&"network.warp.disabled=1".to_string()));
        assert!(off.contains(
            &"!delsec? firewall.warp_killswitch".to_string()));
    }
    #[test]
    fn stage9_panel_warp_card_no_luci() {
        assert!(PANEL_HTML.contains("0.9.2"));
        assert!(PANEL_HTML.contains("btn_warp_on"));
        assert!(PANEL_HTML.contains("btn_warp_genkey"));
        assert!(PANEL_HTML.contains("f_warp_private_key"));
        assert!(!PANEL_HTML.contains("LuCI"));
        assert!(!PANEL_HTML.contains("innerHTML"));
        assert!(!SERVICE_WHITELIST.contains(&"uhttpd"));
        assert!(SERVICE_WHITELIST.contains(&"cron"));
        assert!(SERVICE_WHITELIST.contains(&"dropbear"));
    }

    // ---- 0.9.1 thorough-fix regression tests ----
    #[test]
    fn fix091_unknown_prefix_keys_rejected() {
        assert!(parse_apply_body("lease_foo=1").is_err());
        assert!(parse_apply_body("warp_foo=1").is_err());
        assert!(parse_apply_body("warp_enabled=1&warp_foo=1").is_err());
        assert!(parse_apply_body("dhcp_leasetime=12é").is_err());
        assert!(validate_leasetime("12é").is_err());
    }
    #[test]
    fn fix091_corrupt_pending_and_manifest_rejected() {
        let (s, _root) = temp_settings("corrupt091");
        ensure_state_dir(&s).unwrap();
        fs::write(s.pending_file(), "snapshot=/x\n").unwrap();
        assert!(read_pending_strict(&s).is_err());
        assert!(apply(&s, &["network.lan.ipaddr=192.168.2.1".into()]).is_err());
        fs::remove_file(s.pending_file()).unwrap();
        let snap = snapshot(&s, "t").unwrap();
        fs::write(snap.join("MANIFEST"),
            "present network 644\npresent ../../etc/shadow 644\n").unwrap();
        assert!(restore(&s, &snap).is_err());
        fs::write(snap.join("MANIFEST"), "present network 7777\n").unwrap();
        assert!(restore(&s, &snap).is_err()); // missing wireless entry
    }
    #[test]
    fn fix091_fwd_router_and_static_overlap_and_lease_dup() {
        let (s, _root) = stage8_settings("cross091");
        // Forward to router itself refused.
        assert!(parse_apply_body_settings(&s,
            "fwd_name=x&fwd_src_dport=8081&fwd_dest_ip=192.168.1.1\
             &fwd_dest_port=8081&fwd_proto=tcp").is_err());
        // Static WAN overlapping LAN refused.
        assert!(parse_apply_body_settings(&s,
            "wan_ip=192.168.1.10&wan_netmask=255.255.255.0\
             &wan_gateway=192.168.1.254").is_err());
        // wan_ip == gateway refused.
        assert!(parse_apply_body_settings(&s,
            "wan_ip=203.0.113.10&wan_netmask=255.255.255.0\
             &wan_gateway=203.0.113.10").is_err());
        // Lease duplicate MAC/IP and outside subnet.
        fs::write(s.config_dir.join("dhcp"),
            "config dhcp 'lan'\n option start '100'\n option limit '150'\n\
             config host 'host_old'\n option name 'old'\n\
             option mac 'aa:bb:cc:dd:ee:ff'\n option ip '192.168.1.50'\n")
            .unwrap();
        assert!(parse_apply_body_settings(&s,
            "lease_name=new&lease_mac=aa:bb:cc:dd:ee:ff\
             &lease_ip=192.168.1.51").is_err());
        assert!(parse_apply_body_settings(&s,
            "lease_name=new&lease_mac=aa:bb:cc:dd:ee:01\
             &lease_ip=192.168.1.50").is_err());
        assert!(parse_apply_body_settings(&s,
            "lease_name=new&lease_mac=aa:bb:cc:dd:ee:01\
             &lease_ip=192.168.2.50").is_err());
        assert!(parse_apply_body_settings(&s,
            "lease_name=new&lease_mac=aa:bb:cc:dd:ee:01\
             &lease_ip=192.168.1.51").is_ok());
    }
    #[test]
    fn fix091_wifi_device_band() {
        let (s, _root) = stage8_settings("wifi091");
        fs::write(s.config_dir.join("wireless"),
            "config wifi-device 'radio0'\n option channel '6'\n\
             config wifi-device 'radio1'\n option channel '36'\n\
             config wifi-iface\n option device 'radio0'\n option ssid 'a'\n\
             config wifi-iface\n option device 'radio1'\n option ssid 'b'\n")
            .unwrap();
        let c = parse_apply_body_settings(&s,
            "wifi_device=1&wifi_channel=44&ssid=FiveG").unwrap();
        assert!(c.contains(
            &"wireless.@wifi-device[1].channel=44".to_string()), "{c:?}");
        assert!(c.contains(
            &"wireless.@wifi-iface[1].ssid=FiveG".to_string()), "{c:?}");
        // 2.4G channel on 5G radio refused and vice versa.
        assert!(parse_apply_body_settings(&s,
            "wifi_device=1&wifi_channel=6").is_err());
        assert!(parse_apply_body_settings(&s,
            "wifi_device=0&wifi_channel=36").is_err());
        assert!(parse_apply_body_settings(&s,
            "wifi_device=2&wifi_channel=6").is_err());
    }
    #[test]
    fn fix091_warp_forwarding_disable_and_dns_save_restore() {
        let (s, _root) = stage8_settings("warp091");
        fs::write(s.config_dir.join("firewall"),
            "config zone\n option name 'lan'\n\
             config zone\n option name 'wan'\n\
             config zone\n option name 'guest'\n\
             config forwarding 'lan_wan'\n option src 'lan'\n\
             option dest 'wan'\n").unwrap();
        fs::write(s.config_dir.join("dhcp"),
            "config dhcp 'lan'\n option start '100'\n option limit '150'\n\
             list dhcp_option '3,192.168.1.1'\n\
             config dnsmasq\n list server '9.9.9.9'\n").unwrap();
        fs::write(s.config_dir.join("network"), format!(
            "config interface 'lan'\n option ipaddr '192.168.1.1'\n\
             option netmask '255.255.255.0'\n\
             config interface 'warp'\n option proto 'wireguard'\n\
             option private_key '{WARP_PUB}'\n option disabled '1'\n\
             list addresses '172.16.0.2/32'\n list dns '1.0.0.1'\n\
             config wireguard_warp 'warp_peer'\n\
             option public_key '{WARP_PUB}'\n\
             option endpoint_host 'engage.cloudflareclient.com'\n\
             option endpoint_port '2408'\n")).unwrap();
        let on = parse_apply_body_settings(&s, "warp_enabled=1").unwrap();
        assert!(on.contains(&"firewall.lan_wan.enabled=0".to_string()),
            "{on:?}");
        assert!(on.contains(&"firewall.warp_fwd.enabled=1".to_string()));
        assert!(on.iter().any(|x| x.contains("warp_zoneblock0.src=guest")),
            "{on:?}");
        assert!(on.contains(
            &"!addlist dhcp.warp_saved.dhcp_option=3,192.168.1.1".to_string()),
            "{on:?}");
        assert!(on.contains(
            &"!addlist dhcp.warp_saved.server=9.9.9.9".to_string()));
        assert!(on.contains(&"dhcp.lan.ra_dns=0".to_string()));
        // Existing DNS (1.0.0.1) preserved on toggle-on.
        assert!(on.contains(
            &"!addlist dhcp.lan.dhcp_option=6,1.0.0.1".to_string()), "{on:?}");
        // Disable restores forwarding + saved DNS.
        fs::write(s.config_dir.join("dhcp"),
            "config dhcp 'lan'\n option start '100'\n option limit '150'\n\
             list dhcp_option '6,1.0.0.1'\n\
             config dnsmasq\n option noresolv '1'\n\
             config owrt_saved 'warp_saved'\n\
             list dhcp_option '3,192.168.1.1'\n list server '9.9.9.9'\n")
            .unwrap();
        let off = parse_apply_body_settings(&s, "warp_enabled=0").unwrap();
        assert!(off.contains(&"firewall.lan_wan.enabled=1".to_string()),
            "{off:?}");
        assert!(off.contains(
            &"!addlist dhcp.lan.dhcp_option=3,192.168.1.1".to_string()),
            "{off:?}");
        assert!(off.contains(
            &"!addlist dhcp.@dnsmasq[0].server=9.9.9.9".to_string()));
    }
    #[test]
    fn fix091_download_token_single_use_and_expiry() {
        let (s, _root) = stage8_settings("dltok091");
        let dir = ensure_backups_dir(&s).unwrap();
        fs::write(dir.join("backup-123.tar.gz"), "x").unwrap();
        let tok = issue_download_token(&s, "backup-123.tar.gz").unwrap();
        assert!(consume_download_token(&s, "backup-123.tar.gz", &tok).is_ok());
        // Reuse refused.
        assert!(consume_download_token(&s, "backup-123.tar.gz", &tok).is_err());
        // Expired refused.
        let tok2 = issue_download_token(&s, "backup-123.tar.gz").unwrap();
        let path = s.state_dir.join("download.token");
        let text = fs::read_to_string(&path).unwrap();
        let mut lines: Vec<&str> = text.lines().collect();
        lines[1] = "1";
        fs::write(&path, lines.join("\n")).unwrap();
        assert!(consume_download_token(&s, "backup-123.tar.gz", &tok2).is_err());
        // Permissions.
        assert_eq!(fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700);
    }
    #[test]
    fn fix091_service_disable_critical_and_auto_recover() {
        let _g = ENV_LOCK.lock().unwrap();
        let (s, root) = stage8_settings("svc091");
        assert!(service_action(&s, "service=dropbear&action=disable").is_err());
        assert!(service_action(&s, "service=network&action=disable").is_err());
        assert!(service_action(&s, "service=firewall&action=disable").is_err());
        assert!(service_action(&s, "service=cron&action=stop&bogus=1").is_err());
        let init = root.join("init.d");
        fs::create_dir_all(&init).unwrap();
        let log = root.join("svc.log");
        fs::write(init.join("dnsmasq"), format!(
            "#!/bin/sh\necho \"$1\" >> {}\nexit 0\n", log.display())).unwrap();
        fs::set_permissions(init.join("dnsmasq"),
            fs::Permissions::from_mode(0o755)).unwrap();
        env::set_var("OWRT_CTRL_INIT_DIR", init.display().to_string());
        env::set_var("OWRT_CTRL_SERVICE_RECOVER_S", "1");
        let j = service_action(&s, "service=dnsmasq&action=stop").unwrap();
        assert!(j.contains("auto_recover_seconds"), "{j}");
        // Wait for auto-recovery start.
        let mut recovered = false;
        for _ in 0..30 {
            thread::sleep(Duration::from_millis(200));
            if fs::read_to_string(&log).unwrap_or_default()
                .lines().any(|l| l == "start") { recovered = true; break; }
        }
        assert!(recovered, "dnsmasq not auto-recovered");
        // confirm_stop prevents recovery.
        fs::write(&log, "").unwrap();
        service_action(&s, "service=dnsmasq&action=stop").unwrap();
        service_action(&s, "service=dnsmasq&action=confirm_stop").unwrap();
        thread::sleep(Duration::from_millis(1600));
        assert!(!fs::read_to_string(&log).unwrap_or_default()
            .lines().any(|l| l == "start"));
        env::remove_var("OWRT_CTRL_INIT_DIR");
        env::remove_var("OWRT_CTRL_SERVICE_RECOVER_S");
    }
    #[test]
    fn fix091_restore_timeout_rolls_back() {
        let _g = ENV_LOCK.lock().unwrap();
        env::set_var("OWRT_CTRL_HEALTH_SIMULATE", "ok");
        let (mut s, root) = stage8_settings("restore091");
        s.timeout_s = 0;
        let fake = root.join("fake-sysupgrade");
        fs::write(&fake, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
        env::set_var("OWRT_CTRL_SYSUPGRADE", fake.display().to_string());
        let staging = root.join("staging/etc/config");
        fs::create_dir_all(&staging).unwrap();
        fs::write(staging.join("network"),
            "config interface 'lan'\n option ipaddr '10.9.9.1'\n").unwrap();
        let dir = ensure_backups_dir(&s).unwrap();
        let archive = dir.join("backup-777.tar.gz");
        assert!(Command::new("tar")
            .args(["-czf", &archive.display().to_string(), "-C",
                   &root.join("staging").display().to_string(),
                   "etc/config/network"]).status().unwrap().success());
        let before = fs::read_to_string(s.config_dir.join("network")).unwrap();
        restore_backup(&s, "name=backup-777.tar.gz&confirm=yes").unwrap();
        let p = read_pending(&s).unwrap();
        let msg = watchdog(&s, &p.token, |_| {}).unwrap();
        assert!(msg.contains("timeout"), "{msg}");
        assert_eq!(fs::read_to_string(s.config_dir.join("network")).unwrap(),
            before);
        env::remove_var("OWRT_CTRL_SYSUPGRADE");
        env::remove_var("OWRT_CTRL_HEALTH_SIMULATE");
    }
    #[test]
    fn fix091_tar_verbose_validation() {
        let ok = "-rw-r--r-- root/root 100 2026-01-01 00:00 etc/config/network\n";
        assert!(validate_tar_listing(ok, true).is_ok());
        let link = "lrwxrwxrwx root/root 0 2026-01-01 00:00 etc/config/x -> /etc\n\
                    -rw-r--r-- root/root 1 2026-01-01 00:00 etc/config/network\n";
        assert!(validate_tar_listing(link, true).is_err());
        let evil = "-rw-r--r-- root/root 1 2026-01-01 00:00 etc/init.d/evil\n\
                    -rw-r--r-- root/root 1 2026-01-01 00:00 etc/config/network\n";
        assert!(validate_tar_listing(evil, true).is_err());
        let suid = "-rwsr-xr-x root/root 1 2026-01-01 00:00 etc/config/network\n";
        assert!(validate_tar_listing(suid, true).is_err());
    }
    #[test]
    fn fix091_auth_rate_limit_and_panel() {
        let ip = "203.0.113.99";
        for _ in 0..5 { auth_rate_record(ip, false); }
        assert!(!auth_rate_check(ip));
        auth_rate_record(ip, true);
        assert!(auth_rate_check(ip));
        assert!(!PANEL_HTML.to_ascii_lowercase().contains("luci"));
        assert!(PANEL_HTML.contains("sessionStorage"));
        assert!(!PANEL_HTML.contains("localStorage"));
        assert!(PANEL_HTML.contains("f_wifi_device"));
    }
    #[test]
    fn fix091_http_integration() {
        let (s, _root) = temp_settings("http091");
        let run_req = |req: &str| -> String {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let s2 = s.clone();
            let th = thread::spawn(move || {
                let (stream, _) = listener.accept().unwrap();
                handle_http(&s2, stream);
            });
            let mut c = TcpStream::connect(addr).unwrap();
            c.write_all(req.as_bytes()).unwrap();
            let mut out = String::new();
            c.read_to_string(&mut out).unwrap();
            th.join().unwrap();
            out
        };
        let r = run_req("GET / HTTP/1.1\r\nHost: x\r\n\r\n");
        assert!(r.contains("200 OK"), "{r}");
        assert!(r.contains("X-Frame-Options: DENY"), "{r}");
        assert!(r.contains("frame-ancestors 'none'"), "{r}");
        // No token -> 401 with security headers.
        let r = run_req("GET /api/system HTTP/1.1\r\nHost: x\r\n\r\n");
        assert!(r.contains("401"), "{r}");
        // Duplicate header -> 400.
        let r = run_req("GET / HTTP/1.1\r\nHost: x\r\nHost: y\r\n\r\n");
        assert!(r.contains("400"), "{r}");
        // Truncated body -> 400, handler must not execute.
        let r = run_req("POST /api/confirm HTTP/1.1\r\nHost: x\r\n\
                         Content-Length: 10\r\n\r\nab");
        assert!(r.contains("400"), "{r}");
        // Bad content-length -> 400.
        let r = run_req("POST /api/confirm HTTP/1.1\r\nHost: x\r\n\
                         Content-Length: abc\r\n\r\n");
        assert!(r.contains("400"), "{r}");
    }
    #[test]
    fn fix091_handshake_stale_and_genkey_enabled() {
        let _g = ENV_LOCK.lock().unwrap();
        let (s, root) = stage8_settings("hs091");
        let wg = root.join("wg");
        fs::write(&wg, "#!/bin/sh\necho 'peerkey 1700000000'\n").unwrap();
        fs::set_permissions(&wg, fs::Permissions::from_mode(0o755)).unwrap();
        env::set_var("OWRT_CTRL_WG_CMD", wg.display().to_string());
        env::set_var("OWRT_CTRL_WARP_WAIT_S", "0");
        // Stale handshake (before enable time) refused.
        assert!(!warp_handshake_check(1800000000, None).0);
        assert!(warp_handshake_check(1600000000, None).0);
        // Peer mismatch refused.
        assert!(!warp_handshake_check(0, Some("otherpeer")).0);
        env::remove_var("OWRT_CTRL_WG_CMD");
        env::remove_var("OWRT_CTRL_WARP_WAIT_S");
        // Genkey while enabled refused.
        fs::write(s.config_dir.join("network"), format!(
            "config interface 'warp'\n option proto 'wireguard'\n\
             option private_key '{WARP_PUB}'\n option disabled '0'\n"))
            .unwrap();
        assert!(warp_genkey(&s, "confirm=yes").is_err());
    }

}
