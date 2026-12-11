#!/usr/bin/env bash
#
# Сборка opkg-пакета vpn-client для OpenWrt (ath79 / TP-Link TL-MR3020 v1).
#
# Пакет собирается на хост-машине без OpenWrt SDK: бинарник кросс-компилируется
# Go-тулчейном (GOARCH=mips, softfloat), файлы упаковываются в формат .ipk
# (data.tar.gz + control.tar.gz + debian-binary внутри tar.gz).
#
# Использование:
#   ./package-vpn-client.sh [архитектура]
#   # архитектура по умолчанию: mips_24kc (ath79, OpenWrt 19.07+)
#   # для старых веток (ar71xx): ./package-vpn-client.sh ar71xx
#   # версия пакета: PKG_VERSION=1.2.3 ./package-vpn-client.sh (по умолчанию 1.0.0)
#
# Результат: vpn-client_<версия>-<release>_<архитектура>.ipk в ./out/
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

ARCH="${1:-mips_24kc}"
PKG_NAME="vpn-client"
# Версию задаёт релизный workflow (тег), локально — по умолчанию 1.0.0.
PKG_VERSION="${PKG_VERSION:-1.0.0}"
PKG_RELEASE="1"
OUT_DIR="$SCRIPT_DIR/out"
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

# --- 1. Бинарник ------------------------------------------------------------
BIN="$REPO_ROOT/bin/vpn-client-mips"
if [ ! -x "$BIN" ]; then
	echo "info: бинарник не найден, собираю (make build-client-mips)..."
	make -C "$REPO_ROOT" build-client-mips
fi
file "$BIN" || true

# --- 2. Дерево данных (data.tar.gz) ----------------------------------------
DATA="$WORK_DIR/data"
mkdir -p "$DATA/usr/bin" "$DATA/etc/vpn/certs" "$DATA/etc/init.d"

install -m 0755 "$BIN" "$DATA/usr/bin/vpn-client"
install -m 0644 "$SCRIPT_DIR/client.yaml.example" "$DATA/etc/vpn/client.yaml"
install -m 0755 "$SCRIPT_DIR/vpn-client.init" "$DATA/etc/init.d/vpn-client"

(
	cd "$DATA"
	tar czf "$WORK_DIR/data.tar.gz" usr etc
)

# --- 3. Control (control.tar.gz) -------------------------------------------
CTRL="$WORK_DIR/control"
mkdir -p "$CTRL"

cat > "$CTRL/control" <<EOF
Package: $PKG_NAME
Version: $PKG_VERSION-$PKG_RELEASE
Architecture: $ARCH
Maintainer: Sergey Anisimov
Section: net
Category: Network
Depends: kmod-tun
Priority: optional
Description: SSL VPN client (mTLS 1.3, Go) - partial tunnel for OpenWrt
 IP packets over TUN via TCP (TLS 1.3) or UDP (QUIC). Prebuilt for
 MIPS big-endian (softfloat, ath79). Sources: vpn repository
 (deploy/openwrt/). Config: /etc/vpn/client.yaml, certs: /etc/vpn/certs/.
EOF

cat > "$CTRL/postinst" <<'EOF'
#!/bin/sh
# Включение сервиса при установке пакета.
/etc/init.d/vpn-client enable
exit 0
EOF
chmod 0755 "$CTRL/postinst"

cat > "$CTRL/prerm" <<'EOF'
#!/bin/sh
# Остановка и отключение сервиса при удалении пакета.
if [ -x /etc/init.d/vpn-client ]; then
	/etc/init.d/vpn-client stop
	/etc/init.d/vpn-client disable
fi
exit 0
EOF
chmod 0755 "$CTRL/prerm"

(
	cd "$CTRL"
	tar czf "$WORK_DIR/control.tar.gz" control postinst prerm
)

# --- 4. Упаковка .ipk ------------------------------------------------------
printf '2.0\n' > "$WORK_DIR/debian-binary"

IPK="$OUT_DIR/${PKG_NAME}_${PKG_VERSION}-${PKG_RELEASE}_${ARCH}.ipk"
mkdir -p "$OUT_DIR"
(
	cd "$WORK_DIR"
	tar czf "$IPK" debian-binary control.tar.gz data.tar.gz
)

echo
echo "OK: $IPK"
echo "Размер: $(du -h "$IPK" | cut -f1)"
echo
echo "Установка на роутер (OpenWrt):"
echo "  scp $IPK root@<роутер>:/tmp/"
echo "  ssh root@<роутер> 'opkg install /tmp/${PKG_NAME}_${PKG_VERSION}-${PKG_RELEASE}_${ARCH}.ipk'"
echo "  ssh root@<роутер> 'ls -l /usr/bin/vpn-client'   # проверка"
echo
echo "Далее: скопировать сертификаты и поправить /etc/vpn/client.yaml"
echo "  ssh root@<роутер> 'mkdir -p /etc/vpn/certs'"
echo "  scp certs/client.crt certs/client.key certs/ca.crt root@<роутер>:/etc/vpn/certs/"
