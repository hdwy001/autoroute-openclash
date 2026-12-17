include $(TOPDIR)/rules.mk

PKG_NAME:=autoroute
PKG_VERSION:=0.1.0-alpha
PKG_RELEASE:=1

PKG_BUILD_DEPENDS:=golang/host
PKG_BUILD_PARALLEL:=1
PKG_BUILD_FLAGS:=no-mips16

GO_PKG:=github.com/hdwy001/autoroute-openclash
GO_PKG_BUILD_PKG:=github.com/hdwy001/autoroute-openclash/cmd/autoroute
GO_PKG_LDFLAGS:=-s -w

include $(INCLUDE_DIR)/package.mk
include $(TOPDIR)/feeds/packages/lang/golang/golang-package.mk

define Package/autoroute
  SECTION:=net
  CATEGORY:=Network
  TITLE:=AutoRoute learning & dynamic rule plugin for OpenClash
  DEPENDS:=$(GO_ARCH_DEPENDS) +ca-bundle
endef

define Package/autoroute/description
  Optional asynchronous learning and dynamic rule provider daemon for OpenClash/Mihomo.
  Installs in safe OFF mode by default and never modifies DNS or OpenClash configs on install.
endef

define Package/autoroute/conffiles
/etc/config/autoroute
endef

define Package/autoroute/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(GO_PKG_BUILD_BIN_DIR)/autoroute $(1)/usr/bin/autoroute

	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) $(CURDIR)/../../files/etc/config/autoroute $(1)/etc/config/autoroute

	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) $(CURDIR)/../../files/etc/init.d/autoroute $(1)/etc/init.d/autoroute
	$(INSTALL_BIN) $(CURDIR)/../../files/etc/init.d/autoroute-watchdog $(1)/etc/init.d/autoroute-watchdog

	$(INSTALL_DIR) $(1)/usr/share/autoroute
	$(INSTALL_BIN) $(CURDIR)/../../scripts/rollback/rollback.sh $(1)/usr/share/autoroute/rollback.sh
	$(INSTALL_BIN) $(CURDIR)/../../scripts/rollback/watchdog-loop.sh $(1)/usr/share/autoroute/watchdog-loop.sh
	$(INSTALL_BIN) $(CURDIR)/../../scripts/doctor/collect-env.sh $(1)/usr/share/autoroute/collect-env.sh
endef

define Package/autoroute/postinst
#!/bin/sh
# Safe default: do NOT enable active routing or modify DNS/OpenClash on install (§10).
exit 0
endef

define Package/autoroute/prerm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
if [ -x /usr/share/autoroute/rollback.sh ]; then
	/bin/sh /usr/share/autoroute/rollback.sh --reason uninstall || true
fi
exit 0
endef

$(eval $(call GoBinPackage,autoroute))
$(eval $(call BuildPackage,autoroute))
