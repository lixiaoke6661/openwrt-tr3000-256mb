# RustRouter stage 7 (owrt-ctrl 0.7.0) — network writes + UI

Third stage of the full upper-layer Rust replacement. Includes
the 0.6.1 fixes (secret redaction in command errors, reload map).
LuCI stays as fallback until stage 9. Not flashed; real-device
acceptance still pending. All writes go through the same
snapshot -> health -> 60s confirm -> auto-rollback transaction;
validation before any snapshot/pending; unknown/duplicate keys
and partial groups rejected with 400.

New whitelist fields on POST /api/apply:

- `wan_proto=dhcp` — alone only; static/PPPoE use their groups
  (WAN modes are mutually exclusive in one request)
- static group `wan_ip+wan_netmask+wan_gateway` (+ optional
  `wan_dns`, list replaced) — gateway must be in the WAN subnet
- PPPoE group `wan_username+wan_password` — password write-only,
  never echoed in panel/API/errors/logs (0.6.1 redaction)
- `lan_netmask` — contiguous /8-/30
- `dhcp_start` (2-254), `dhcp_limit` (1-253),
  `dhcp_leasetime` (e.g. 12h, 7d, infinite) -> dhcp.lan pool
- port-forward group `fwd_name+fwd_src_dport+fwd_dest_ip+
  fwd_dest_port+fwd_proto` (tcp/udp/tcpudp, dest must be private
  LAN) -> named section firewall.fwd_<name>, src=wan dest=lan
  target=DNAT enabled=1
- `zone_{lan,wan}_{input,output,forward}` = ACCEPT/REJECT/DROP —
  zone section resolved by its name option at apply time
  (internal `!zone` op), never by @zone index guess; missing
  zone refuses the transaction

Panel UI rebuilt: structured cards/tables (no raw JSON), rendered
with textContent/createElement only (no innerHTML anywhere),
light/dark via prefers-color-scheme, responsive grid, grouped
settings fieldsets with selects, sticky pending banner, memory
meter, health dot. Secrets are password inputs cleared on apply.

Read-only fixes: GET /api/logs?limit=1..500&filter=text
(case-insensitive); expired DHCP leases filtered (expiry 0 kept);
firewall zones emit their network list; wifi stations scan every
wlan* interface (station JSON gains `iface`) instead of wlan0.
JSON `stage` is now 7; version 0.7.0 synced everywhere.

Timezone fix (stage 6 review must-fix, folded into 0.7.0 before
upload): `timezone` now writes zonename + POSIX timezone as a
pair from a built-in table (70+ common zones, DST rules included,
e.g. Asia/Shanghai -> CST-8, Europe/London ->
GMT0BST,M3.5.0/1,M10.5.0). Unknown zonenames are rejected with
400 before any transaction — never half-written; use LuCI for
zones not in the table.

Tests: cargo test 47/47. Server simulation (fake uci): 16/16 —
static WAN + port forward + zone-by-name in one apply, PPPoE
apply/confirm, partial group 400, logs filter, expired lease
filtered, zone network emitted, wifi_key absent from forced-
failure error (`key=***`).

Real-device checks: switch WAN dhcp->static->pppoe->dhcp with
confirm and with expiry rollback; port forward reachable from
outside; zone policy change visible in `uci show firewall` and
LuCI; DHCP pool change gives new leases; panel on phone + dark
mode; both radios' stations listed.
