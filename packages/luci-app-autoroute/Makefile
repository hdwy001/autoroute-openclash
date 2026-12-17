include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-autoroute
PKG_VERSION:=0.1.0-alpha
PKG_RELEASE:=1
PKG_ARCH:=all

LUCI_TITLE:=LuCI support for AutoRoute (OpenClash)
LUCI_DEPENDS:=+luci-base +rpcd +rpcd-mod-ucode +autoroute
LUCI_PKGARCH:=all

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
