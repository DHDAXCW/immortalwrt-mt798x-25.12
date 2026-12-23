# SPDX-License-Identifier: GPL-2.0-only
# This overlay is restricted to one feed release and its matching Go ABI.
ifeq ($(CONFIG_TARGET_mediatek_filogic_DEVICE_bananapi_bpi-r4):$(CONFIG_PACKAGE_luci-app-passwall):$(CONFIG_PACKAGE_luci-app-eip197),y:y:y)
MTK_XRAY_DIR := $(TOPDIR)/scripts/mtk-xray
MTK_SHARED := $(TOPDIR)/package/mtk/applications/mihomo-eip197/files
MTK_XRAY := $(PKG_VERSION)-$(PKG_RELEASE)
PKG_PREPARED_DEPENDS += MTK_XRAY
PKG_FILE_DEPENDS += $(MTK_XRAY_DIR) $(MTK_SHARED)
PKG_RELEASE:=3
define MTK/XrayCheck
	@test "$(MTK_XRAY)" = 26.11.9-2 && test "$(PKG_HASH)" = d5a47bed1b85e1cdfe3cb2f88a02e2db7144f0f8bee541d20b84fafa8fdf6c8d || { echo "Review Xray EIP-197 overlay for $(MTK_XRAY)" >&2; exit 1; }
endef
define MTK/XrayPrepare
	$(call MTK/XrayCheck)
	cd "$(PKG_BUILD_DIR)" && sha256sum -c "$(MTK_XRAY_DIR)/sources.sha256"
	LC_ALL=C patch -d "$(PKG_BUILD_DIR)" -p1 -f -F0 < "$(MTK_XRAY_DIR)/mtk-xray.patch"
endef
Hooks/Prepare/Post += MTK/XrayPrepare

define MTK/Xray
	$(call MTK/XrayCheck)
	$(eval GO_PKG_TARGET_VARS+= CGO_ENABLED=0)
	$(eval GO_PKG_DEFAULT_LDFLAGS:=-s -w -linkmode internal)
	$(eval GO_PKG_ENABLE_PIE:=)
	$(eval GO_PKG_INSTALL_ARGS+= -overlay=$(PKG_BUILD_DIR)/mtk-overlay.json)
	cd "$(PKG_BUILD_DIR)" && $(GO_BIN_PATH) $(GO_PKG_BUILD_VARS) sh "$(MTK_XRAY_DIR)/prepare.sh" "$(MTK_SHARED)"
endef
Hooks/Compile/Pre += MTK/Xray

define MTK/XrayVerify
	LC_ALL=C grep -aFq '/var/run/mtk-xray-mode' "$(GO_PKG_BUILD_BIN_DIR)/main"
	LC_ALL=C grep -aFq '/var/run/mtk-xray-stats' "$(GO_PKG_BUILD_BIN_DIR)/main"
endef
Hooks/Compile/Post += MTK/XrayVerify
endif
