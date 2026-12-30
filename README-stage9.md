# RustRouter stage 9 (owrt-ctrl 0.9.0) — LuCI removed + WARP switch

Final upper-layer stage: LuCI/uhttpd removed from the image,
owrt-ctrl panel (:8081) is the only web UI. dropbear SSH stays
as fallback; dnsmasq/fw4/netifd/hostapd stay official.
wireguard-tools + kmod-wireguard added (official packages).

WARP: whitelist field import only (warp_peer_pubkey,
warp_endpoint, warp_address4 [+address6/reserved/mtu/dns/
private_key]), no arbitrary config text, no third-party
scripts/binaries. Private key generated on-router via
POST /api/warp/genkey (response: public key only) or pasted
write-only; stored in UCI, never echoed. Kill switch DROP
lan->wan, DNS forced into tunnel, IPv6 via tunnel or blocked,
handshake health (30s) with auto-rollback, default off.
Registration is not done on-router (std-only, no TLS client):
parameters come from the user's own WARP client/wgcf.

Risk: no second web UI fallback — verify panel + SSH on first
flash before confirming; sysupgrade keep-config leaves old
LuCI config files harmless. JSON `stage` is 9; version 0.9.0
synced in Makefile/CI/main.rs/Cargo.toml. Not flashed; no
real-device acceptance yet.
