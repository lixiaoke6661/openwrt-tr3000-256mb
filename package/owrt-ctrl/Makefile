# SPDX-License-Identifier: GPL-2.0-only
# RustRouter stage 9 fix2 0.9.2 (reboot-marker + CLI reboot fix over 0.9.1): owrt-ctrl, Rust control plane beside the official
# OpenWrt/ImmortalWrt base for Cudy TR3000 256MB v1 (512MB+256MB,
# profile cudy_tr3000-256mb-v1). Kernel/drivers/procd/netifd/hostapd/
# fw4/dnsmasq/ubus/sysupgrade stay official; Rust only orchestrates via
# uci/ubus/init.d. Stage 1 = transactional UCI config: snapshot ->
# apply -> health probe -> 60s confirm window -> auto-rollback.
include $(TOPDIR)/rules.mk

PKG_NAME:=owrt-ctrl
PKG_VERSION:=0.9.2
PKG_RELEASE:=1
PKG_LICENSE:=GPL-2.0-only
PKG_LICENSE_FILES:=LICENSE
PKG_BUILD_PARALLEL:=1

include $(INCLUDE_DIR)/package.mk
# Canonical Rust build support lives in the core tree (include/rust-package.mk);
# the old packages-feed lang/rust path was removed upstream.
include $(INCLUDE_DIR)/rust-package.mk

# Force static libstd: upstream default is dynamic (CONFIG_RUST_PREFER_DYNAMIC
# defaults y, pulling libstd-rust). Per-package override :=0 makes
# RUST_PKG_DEPENDS drop the libstd-rust dependency and links std statically.
# Must be set before Package/owrt-ctrl DEPENDS is evaluated below.
RUST_PREFER_DYNAMIC:=0

define Package/owrt-ctrl
  SECTION:=utils
  CATEGORY:=Utilities
  TITLE:=RustRouter owrt-ctrl control plane for TR3000 (stage 9 fix2)
  URL:=https://github.com/lixiaoke6661/openwrt-tr3000-256mb
  DEPENDS:=$(RUST_PKG_DEPENDS) +wireguard-tools +kmod-wireguard
endef

define Package/owrt-ctrl/description
  Single std-only Rust daemon beside the official OpenWrt base.
  Transactional UCI changes with snapshot, health probe and 60s
  timed auto-rollback; CLI + HTTP API on :8081 under procd.
  Stage 2 added a read-only status panel (GET /) and GET /api/system.
  Stage 3 adds controlled writes: POST /api/apply for a whitelist
  (hostname/lan_ip/ssid) through the same transaction guardrail,
  Write auth always on: X-Owrt-Token (UCI token or auto-
  generated /etc/owrt-ctrl/token, preserved across sysupgrade).
  Stage 4 adds the upgrade guard: sysupgrade only from the fixed
  /tmp/owrt-upgrade.bin path after size/board/sha256 checks and
  sysupgrade -T, with pre-upgrade snapshot + config backup.
  Stage 5 adds read-only full coverage: token-gated GET
  /api/net|wifi|dhcp|firewall|logs + panel cards + CLI, parsing
  UCI/leases/route/iw/logread, secrets never emitted.
  Stage 9 removes LuCI/uhttpd from the image: this panel on
  :8081 is the only web UI (dropbear SSH fallback), and adds a
  Cloudflare WARP switch on native WireGuard (whitelist field
  import, on-router genkey, kill switch, handshake health).
  0.9.1 thorough-fix: transactional restore, service auto-
  recovery, one-time backup download tokens, kill-switch double
  insurance, strict unknown-key rejection, 401 rate limiting.
  0.9.2: reboot.pending records boot_id and is cleared across
  boots (legacy/corrupt cleared with log); CLI reboot synchronous.
  Does not replace netifd/hostapd/fw4/dnsmasq.
endef

define Package/owrt-ctrl/conffiles
/etc/config/owrt-ctrl
/etc/owrt-ctrl/token
/etc/owrt-ctrl/upgrade.marker
endef
# Note: snapshots/backups/pending under /etc/owrt-ctrl are NOT
# retained across sysupgrade keep-config (documented residual);
# crontabs are retained by sysupgrade defaults.

# Local source tree (package/owrt-ctrl/src = copy of repo rust/).
# No PKG_SOURCE download: source is in-repo and reviewable.
define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) ./src/. $(PKG_BUILD_DIR)/
endef

define Package/owrt-ctrl/install
	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) $(PKG_INSTALL_DIR)/bin/owrt-ctrl $(1)/usr/sbin/owrt-ctrl
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/etc/init.d/owrt-ctrl $(1)/etc/init.d/owrt-ctrl
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/etc/config/owrt-ctrl $(1)/etc/config/owrt-ctrl
endef

$(eval $(call RustBinPackage,owrt-ctrl))
$(eval $(call BuildPackage,owrt-ctrl))
