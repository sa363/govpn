# vpn-client для OpenWrt (TP-Link TL-MR3020 v1)

Установка `vpn-client` (SSL VPN, mTLS 1.3) на OpenWrt-роутер TP-Link TL-MR3020 v1
(SoC AR9331, MIPS 24Kc, big-endian; target ath79). Режим — **частичный туннель**:
через VPN идёт только подсеть VPN-интерфейса (и маршруты из `routes`), default
route не меняется, остальной трафик — напрямую.

> Почему так: роутер уже прошит OpenWrt → пересборка прошивки не нужна, пакет
> ставится штатно через `opkg`. В отличие от Keenetic KN-3010, где SDK-сборка
> была единственным путём (см. `deploy/keenetic/README.md`).

## Содержимое

| Файл | Назначение |
|---|---|
| `vpn-client.init` | init-скрипт (procd): автозапуск, рестарт при падении, опциональный MASQUERADE для LAN в VPN-подсеть |
| `client.yaml.example` | Шаблон конфига (`/etc/vpn/client.yaml`); частичный туннель, транспорт TCP |
| `package-vpn-client.sh` | Сборка `.ipk` на хост-машине без OpenWrt SDK (Go кросс-компиляция) |

## 1. Сборка пакета

На Linux-машине с Go 1.25+ (из корня репозитория):

```bash
./deploy/openwrt/package-vpn-client.sh          # архитектура mips_24kc (по умолчанию)
# для старых веток OpenWrt (18.06 и раньше, target ar71xx):
# ./deploy/openwrt/package-vpn-client.sh ar71xx
```

Результат: `deploy/openwrt/out/vpn-client_1.0.0-1_mips_24kc.ipk`

Версия пакета — `PKG_VERSION` (по умолчанию `1.0.0`):
`PKG_VERSION=1.2.3 ./deploy/openwrt/package-vpn-client.sh` →
`vpn-client_1.2.3-1_mips_24kc.ipk`. Готовый `.ipk` каждого релиза лежит на
странице Releases вместе с `vpn-client-mips`.

Скрипт сам собирает бинарник (`make build-client-mips`), если `bin/vpn-client-mips`
не найден.

## 2. Установка на роутер

```bash
scp deploy/openwrt/out/vpn-client_1.0.0-1_mips_24kc.ipk root@<роутер>:/tmp/
ssh root@<роутер> 'opkg update && opkg install /tmp/vpn-client_1.0.0-1_mips_24kc.ipk'
ssh root@<роутер> 'ls -l /usr/bin/vpn-client && /etc/init.d/vpn-client enabled'
```

Пакет зависит от `kmod-tun` (ядро для TUN-интерфейса) — `opkg` поставит его из
репозитория OpenWrt автоматически. При отсутствии интернета на роутере:

```bash
# скачать kmod-tun на хост: https://downloads.openwrt.org/.../ath79/.../kmod-tun_*.ipk
scp kmod-tun_*.ipk root@<роутер>:/tmp/
ssh root@<роутер> 'opkg install /tmp/kmod-tun_*.ipk'
```

## 3. Сертификаты и конфиг

Секреты в пакет не вшиваются. Кладём сертификаты и правим конфиг:

```bash
ssh root@<роутер> 'mkdir -p /etc/vpn/certs'
scp certs/client.crt certs/client.key certs/ca.crt root@<роутер>:/etc/vpn/certs/
ssh root@<роутер> 'vi /etc/vpn/client.yaml'   # сервер, транспорт, маршруты
```

Шаблон конфига уже установлен в `/etc/vpn/client.yaml` и ссылается на
`/etc/vpn/certs/`. Не забудьте поменять `server_addr` на адрес вашего
VPN-сервера.

## 4. Запуск и проверка

```bash
ssh root@<роутер>
/etc/init.d/vpn-client start
logread | grep vpn-client      # старт туннеля
ip a | grep tun                # интерфейс (имя назначает ядро: tun0, tun1, ...)
ip route | grep 10.0.0.0       # маршрут в VPN-подсеть через туннель
ping -c 3 10.0.0.1             # сервер туннеля
# перезагрузка роутера → туннель поднимается автоматически (procd)
```

Частичный туннель: внешний IP роутера остаётся IP провайдера; в VPN-подсеть
ход идёт через туннель. LAN-клиенты ходят в VPN-подсеть через роутер только
при `VPN_NAT_ENABLED=1` в `/etc/init.d/vpn-client` (MASQUERADE `tun+`).

## Ограничения

- **Flash TL-MR3020 v1 — 4MB.** Бинарь Go с QUIC+netlink после `-s -w`
  занимает ~8.2MB, `.ipk` — ~2.9MB (+ `kmod-tun` ~0.5MB). Штатный overlay
  (~1.5–2.5MB свободно на 4MB прошивке) — **на грани**: пакет может не
  влезть. Варианты: (а) отключить QUIC build tag'ом и пересобрать (минус
  ~2–3MB, см. ниже), (б) ставить на extroot/USB-накопитель,
  (в) пересобрать прошивку с расширенным rootfs (SquashFS+JFFS2 не помогут —
  4MB предел чипа).
- **Уменьшить размер (отключить QUIC):** клиент на роутере ходит по TCP
  (`transport: tcp`), QUIC не используется, но quic-go вшит в бинарь и
  добавляет ~2–3MB. Сборка без QUIC — build tag в `internal/transport` —
  требует небольшого изменения кода (отдельная задача).
- MIPS 24Kc без аппаратного AES: QUIC работает медленнее — в шаблоне
  `transport: tcp` (TLS 1.3, AES-GCM в софте).
- Сертификаты и конфиг хранятся в открытом виде — права на `/etc/vpn/`
  можно ужать (`chmod 700 /etc/vpn/certs`).
- `make check` в корне репозитория — обязательный гейт перед PR; этот пакет
  не меняет Go-код, но не ломайте сборку Windows/Unix веток.

## Связанные файлы

- `Makefile` — target `build-client-mips` (big-endian, softfloat)
- `deploy/keenetic/` — аналогичная интеграция для Keenetic KN-3010 (mipsle)
- `docs/architecture.md` — архитектура туннеля
