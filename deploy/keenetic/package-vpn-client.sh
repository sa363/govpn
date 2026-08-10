#!/usr/bin/env bash
#
# Подготовка OpenWrt-пакета vpn-client внутри Keenetic SDK.
#
# Копирует готовый mipsle-бинарник и файлы интеграции (init-скрипт, конфиг)
# в package/vpn-client каталога SDK, создаёт Makefile пакета. Дальнейшая
# сборка прошивки — штатными средствами SDK (см. deploy/keenetic/README.md).
#
# Использование:
#   ./package-vpn-client.sh [путь-к-keenetic-sdk]
#   # либо переменная окружения:
#   KEENETIC_SDK=/path/to/keenetic-sdk ./package-vpn-client.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

SDK_DIR="${1:-${KEENETIC_SDK:-}}"
if [ -z "$SDK_DIR" ]; then
	echo "usage: $0 <путь-к-keenetic-sdk>" >&2
	exit 2
fi
SDK_DIR="$(cd "$SDK_DIR" && pwd)"
if [ ! -f "$SDK_DIR/rules.mk" ]; then
	echo "error: $SDK_DIR не похож на каталог SDK (нет rules.mk)" >&2
	exit 1
fi

# --- 1. Бинарник ------------------------------------------------------------
BIN="$REPO_ROOT/bin/vpn-client-mipsle"
if [ ! -x "$BIN" ]; then
	echo "info: бинарник не найден, собираю (make build-client-mipsle)..."
	make -C "$REPO_ROOT" build-client-mipsle
fi

# --- 2. Дерево пакета в SDK -------------------------------------------------
PKG_DIR="$SDK_DIR/package/vpn-client"
FILES="$PKG_DIR/files"
rm -rf "$PKG_DIR"
mkdir -p "$FILES/usr/bin" "$FILES/etc/vpn" "$FILES/etc/init.d"

install -m 0755 "$BIN" "$FILES/usr/bin/vpn-client"
install -m 0644 "$SCRIPT_DIR/client.yaml" "$FILES/etc/vpn/client.yaml"
install -m 0755 "$SCRIPT_DIR/vpn-client.init" "$FILES/etc/init.d/vpn-client"

# --- 3. Makefile пакета -----------------------------------------------------
# В define ... endef обязательны табы (требование make).
cat > "$PKG_DIR/Makefile" <<'MAKEFILE'
include $(TOPDIR)/rules.mk

PKG_NAME:=vpn-client
PKG_VERSION:=1.0.0
PKG_RELEASE:=1

include $(INCLUDE_DIR)/package.mk

define Package/vpn-client
  SECTION:=net
  CATEGORY:=Network
  TITLE:=SSL VPN client (mTLS 1.3, Go)
  URL:=https://github.com/your-org/vpn
endef

define Package/vpn-client/description
	SSL VPN client on Go: mTLS 1.3, IP packets over TUN via TCP (TLS 1.3)
	or UDP (QUIC). Prebuilt for MIPS little-endian (softfloat); sources and
	integration files live in the vpn repository (deploy/keenetic/).
endef

# Бинарник приходит уже собранным (deploy/keenetic/package-vpn-client.sh).
define Build/Compile
endef

define Package/vpn-client/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) ./files/usr/bin/vpn-client $(1)/usr/bin/
	$(INSTALL_DIR) $(1)/etc/vpn
	$(INSTALL_DATA) ./files/etc/vpn/client.yaml $(1)/etc/vpn/
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/etc/init.d/vpn-client $(1)/etc/init.d/
endef

$(eval $(call BuildPackage,vpn-client))
MAKEFILE

echo "OK: пакет подготовлен в $PKG_DIR"
echo
echo "Дальнейшие шаги:"
echo "  1) Включить пакет в образ:"
echo "     - make menuconfig -> Network -> vpn-client (Y), либо"
echo "     - добавить vpn-client в DEFAULT_PACKAGES в target/linux/mt7621/KN-3010/target.mk"
echo "  2) Проверить сборку пакета:"
echo "     make package/vpn-client/compile V=s"
echo "  3) Собрать прошивку: make -j\$(nproc) (см. bin/mt7621/*.bin)"
