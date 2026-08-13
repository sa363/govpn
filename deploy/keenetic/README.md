# Вшивка vpn-client в Keenetic KN-3010 (Keenetic SDK)

Интеграция `vpn-client` (SSL VPN, mTLS 1.3) в прошивку KeeneticOS роутера
Keenetic Speedster KN-3010. Сценарий — весь интернет домашней сети через VPN:
роутер выступает VPN-клиентом, LAN-устройства ходят через него.

> Почему так: у KN-3010 нет USB-порта → Entware/opkg официально невозможен,
> OpenWrt не поддерживает устройство. Официальный путь — пересборка прошивки
> через Keenetic SDK. Подробности и фазы — в `docs/plans/keenetic-kn3010-opkg.md`.

## Содержимое

| Файл | Назначение |
|---|---|
| `vpn-client.init` | init-скрипт (OpenWrt-style, procd): автозапуск, рестарт при падении, MASQUERADE для LAN |
| `client.yaml` | Шаблон конфига для роутера (`/etc/vpn/client.yaml`); полный туннель, исключение маршрута к серверу автоматическое |
| `package-vpn-client.sh` | Скрипт: готовит `package/vpn-client/` внутри SDK (бинарник + файлы + Makefile) |

## Требования

- Linux-машина x64, 8+ ГБ RAM, ~30–40 ГБ диска (сборка занимает часы).
- Docker (сборка SDK изолированно от хост-системы; README SDK рассчитан на
  Debian/Ubuntu).
- Скачанный бэкап текущей прошивки с роутера (веб-интерфейс → «Системные
  файлы» → «Сохранить на компьютер») — нужен `unpack.sh` и для отката.

## 1. Окружение SDK (Docker)

```bash
# Подготовить каталог работы
mkdir -p ~/keenetic && cd ~/keenetic
# положить сюда скачанную прошивку, например current.bin

# Контейнер со всеми зависимостями SDK
docker run -it --rm -v "$PWD":/build ubuntu:24.04 bash
# внутри контейнера:
apt update && apt install -y attr bc bsdmainutils build-essential curl file gawk \
  git gperf jq libhtml-parser-perl libjson-perl libncurses-dev libssl-dev \
  libxml-libxml-perl lzip protobuf-c-compiler python3 subversion unzip zlib1g-dev
cd /build
git clone --depth 1 --branch 4.03 https://github.com/keenetic/keenetic-sdk.git
cd keenetic-sdk
./unpack.sh /build/current.bin      # распаковка базовой прошивки (долго)
```

## 2. Кросс-сборка и пакет

Бинарник для KN-3010 (MT7621, MIPS 1004Kc, softfloat) собирается на хосте:

```bash
make build-client-mipsle    # bin/vpn-client-mipsle
```

Подготовка пакета внутри SDK (из корня этого репозитория):

```bash
./deploy/keenetic/package-vpn-client.sh ~/keenetic/keenetic-sdk
```

Скрипт создаёт `package/vpn-client/` в SDK: `usr/bin/vpn-client`,
`etc/vpn/client.yaml`, `etc/init.d/vpn-client` и Makefile пакета.

## 3. Сборка прошивки

Внутри контейнера (каталог SDK):

```bash
# Включить пакет в образ
make menuconfig    # Network → vpn-client (Y)
# либо добавить vpn-client в DEFAULT_PACKAGES: target/linux/mt7621/KN-3010/target.mk

# Проверить пакет
make package/vpn-client/compile V=s

# Собрать прошивку
make -j$(nproc)
# артефакт: bin/mt7621/<дата>_<время>_KN-3010-<версия>.bin
```

## 4. Сертификаты

В прошивку секреты не вшиваются. После первой прошивки кладём их на
изменяемую ФС роутера (rootfs KeeneticOS — только чтение, пишется overlay):

```bash
scp certs/client.crt certs/client.key certs/ca.crt root@<роутер>:/etc/vpn/certs/
```

Конфиг уже ссылается на `/etc/vpn/certs/`.

## 5. Прошивка

Кастомный `bin` заливается через режим восстановления Keenetic:
Reset + питание → утилита Keenetic Recovery → выбрать
`bin/mt7621/...KN-3010-<версия>.bin`.

## 6. Проверка

```bash
ssh root@<роутер>
logread | grep vpn-client      # старт туннеля
ip a | grep tun                # интерфейс (имя назначает ядро: tun0, tun1, ...)
ip route                       # маршрут в VPN-подсеть через туннель
# с устройства в LAN:
curl ifconfig.me               # внешний IP = IP VPN-сервера
# перезагрузка роутера → туннель поднимается автоматически (rc.common)
```

## Ограничения и откат

- **Обновление KeeneticOS перезапишет вшитое** — после обновления прошивку
  надо собирать и прошивать заново.
- Кастомная прошивка не является штатной: восстановление/откат — только
  утилитой Keenetic Recovery с официальной прошивкой.
- Если `rc.common`/procd в KeeneticOS не подхватывает скрипт — проверить
  наличие `/etc/rc.common`; альтернатива — автозапуск через компонент SDK.
- Сборка всей прошивки требовательна к ресурсам (часы, ~30–40 ГБ диска).

## Связанные файлы

- `docs/plans/keenetic-kn3010-opkg.md` — план с фазами и рисками
- `configs/client.yaml` — базовый конфиг клиента (источник шаблона)
- `Makefile` — target `build-client-mipsle`
- `deploy/vpn-client.service` — systemd-аналог init-скрипта
