# План: вшивка vpn-client в прошивку KeeneticOS для KN-3010 (Keenetic SDK)

**Статус**: утверждён к исполнению (актуализирован 2026-08-10, вечер)
**Статус фаз**: Фаза 2 выполнена; Фаза 3 (частично) — файлы интеграции созданы
в `deploy/keenetic/`
**Дата**: 2026-08-10
**Цель**: `vpn-client` (SSL VPN, mTLS 1.3) вшит в прошивку KeeneticOS роутера
Keenetic Speedster KN-3010; сценарий — весь интернет-трафик домашней сети через
VPN (роутер как VPN-клиент).

> **Почему не opkg**: у KN-3010 нет USB-порта, поэтому Entware (единственный
> opkg-механизм KeeneticOS) официально невозможен; OpenWrt на KN-3010 официально
> не поддерживается. Официальный путь кастомизации — **Keenetic SDK**:
> пересборка прошивки с вшитым компонентом.

## Вводные и ограничения (исследование, 2026-08-10)

| Параметр | Значение |
|---|---|
| KeeneticOS | 4.3.8 (установлена на роутере); SSH включён |
| SoC / платформа | **MediaTek MT7621** → CPU **MIPS 1004Kc** (little-endian, без FPU) |
| Архитектура для Go | `GOOS=linux GOARCH=mipsle GOMIPS=softfloat CGO_ENABLED=0` |
| Ядро | config-4.9 (ядро 4.9 в SDK для mt7621) |
| Keenetic SDK | официальный, OpenWrt-based; **ветка `4.03`** соответствует KeeneticOS 4.3.x |
| KN-3010 в SDK | есть: `target/linux/mt7621/KN-3010/` (`SUBTARGET:=KN-3010`, «Speedster») |
| Пакеты | OpenWrt-style: `package/<name>/Makefile`; либо файлы в `files/` |
| TUN | `/dev/net/tun` в KeeneticOS есть (встроенный OpenVPN) — модуль не нужен |

Проверено: в ветках SDK (`3.08 … 5.00, main`) KN-3010 есть в `4.03` и `5.00`
(target mt7621); ветка `4.03` — под текущую прошивку 4.3.8.

## Фаза 0 — Пререквизиты и риски

- Машина: **Arch Linux** пользователя → сборка SDK изолированно в **Docker**
  (Ubuntu 24.04), чтобы не подбирать Debian-специфичные зависимости под pacman.
- **Прошивка 4.3.8 скачана с роутера** (2026-08-10): `router/
  KN-3010_lts-4.3_4.03.C.8.0-0_firmware.bin` (13.7 МБ) + `default-config.txt`,
  `running-config.txt`. Подсеть LAN: `Bridge0 = 192.168.1.1/24`.
- **Восстановление решено**: у KN-3010 есть утилита восстановления
  (режим recovery: Reset при включении → заливка прошивки утилитой Keenetic).
  Кастомный `bin` заливается через этот режим.

## Фаза 1 — Подготовка окружения и SDK (Docker)

> **Статус: выполнена (2026-08-10)**
> Сборочное окружение — образ `keenetic-sdk` из `deploy/keenetic/Dockerfile.sdk`
> (Ubuntu 24.04, uid хоста, apt-слой в кэше). SDK: `git clone --depth 1
> --branch 4.03` → `./unpack.sh current.bin` — прошивка распознана
> (`hardware_id: KN-3010`), rootfs распакован. Таргет подтверждён:
> `target/linux/mt7621/KN-3010/` (`config-4.9`, `ndwrt.config`, `target.mk`).

```bash
docker build -t keenetic-sdk \
  --build-arg UID=$(id -u) --build-arg GID=$(id -g) \
  -f deploy/keenetic/Dockerfile.sdk deploy/keenetic
# сборка прошивки (в фоне, лог в ~/keenetic/build.log):
docker run -d --name keenetic-build -v ~/keenetic:/build \
  -w /build/keenetic-sdk keenetic-sdk sh -c "make -j\$(nproc) 2>&1 | tee /build/build.log"
```

## Фаза 2 — Кросс-сборка vpn-client (mipsle)

> **Статус: выполнена (2026-08-10)**

1. Target в `Makefile` проекта: `build-client-mipsle`
   (`GOOS=linux GOARCH=mipsle GOMIPS=softfloat CGO_ENABLED=0 go build -trimpath`).
2. Артефакт: `bin/vpn-client-mipsle` — `ELF 32-bit LSB executable, MIPS,
   MIPS32, statically linked` (12 МБ; для вшивки в прошивку можно уменьшить
   `-ldflags "-s -w"` до ~9 МБ).
3. CGO: при `CGO_ENABLED=0` cgo-код не линкуется (`net` → netgo) — чисто.
4. Smoke-тест через `qemu-mipsel` (user-mode):
   - `VPN_CONFIG=/nonexistent.yaml` → `failed to load config` + exit 1 ✅
   - `VPN_CONFIG=configs/client.yaml` → старт, YAML/логгер/TLS-инициализация
     работают; падение только на отсутствии `certs/client.crt` (ожидаемо) ✅

## Фаза 3 — Интеграция в прошивку

> **Статус: выполнена (2026-08-10)** — пакет подготовлен и компилируется
> (`make package/vpn-client/compile` — OK); `DEFAULT_PACKAGES += vpn-client`
> добавлен в `target/linux/mt7621/KN-3010/target.mk` (механизм включения
> пакетов в образ в этом SDK — через `Default-Packages` таргета, не через
> `CONFIG_PACKAGE_*` в `.config`).

Выбран вариант B (пакет) — `package/vpn-client/` в SDK; подготовка дерева
пакета автоматизирована скриптом `deploy/keenetic/package-vpn-client.sh`
(копирует `bin/vpn-client-mipsle`, `client.yaml`, `vpn-client.init` и пишет
Makefile пакета). В прошивке:
```
/usr/bin/vpn-client                # 0755
/etc/vpn/client.yaml               # конфиг (tun, server, пути, без -ipc)
/etc/init.d/vpn-client             # init-скрипт (OpenWrt-style, procd)
```
Сертификаты: в прошивку не вшиваются (секреты). Дефолтный конфиг ссылается на
`/etc/vpn/certs/`; после прошивки сертификаты кладутся в изменяемую ФС (scp,
rootfs KeeneticOS — только чтение, пишется overlay).

## Фаза 4 — Автозапуск и маршрутизация

1. Init-скрипт `vpn-client.init` (procd): старт при загрузке, рестарт при
   падении, рестарт при изменении `/etc/vpn/client.yaml`, `limit nofile`.
2. Полный туннель: в шаблоне `client.yaml` ключ `routes` отсутствует → клиент
   сам ставит default route через `tun0` **и исключает host-маршрут к
   VPN-серверу** (защита от route loop — реализовано в
   `internal/tunnel/interface.go`).
3. NAT для LAN: init-скрипт добавляет
   `iptables -t nat -A POSTROUTING -o tun0 -s 192.168.1.0/24 -j MASQUERADE`
   (переменные `VPN_NAT_ENABLED`, `VPN_NAT_SUBNET`); снимает при остановке.
4. `block_ipv6: true` — туннель IPv4-only, защита от утечки IPv6 мимо VPN.
5. Возможный конфликт с интернет-фильтрами KeeneticOS — решать через политику
   интерфейсов (проверить на практике).

## Фаза 5 — Сборка прошивки

> **Статус: запущена (2026-08-10, контейнер `keenetic-build`, лог
> `~/keenetic/build.log`)**. Ожидаемое время — 1.5–3 часа (host-tools →
> toolchain mipsel-musl → ядро 4.9 → компоненты → образ).

```bash
make -j$(nproc)
# артефакт: bin/mt7621/<дата>_<время>_KN-3010-<версия>.bin
```

## Фаза 6 — Прошивка и тест

1. Прошивка кастомного `bin` через **режим восстановления** (Reset + питание →
   утилита Keenetic Recovery → выбрать `bin/mt7621/...KN-3010-<версия>.bin`).
2. Проверка: `logread`, `ip a`, `ip route`, `ping 8.8.8.8`, `curl ifconfig.me`
   → внешний IP = IP VPN-сервера.
3. Перезагрузка роутера: автостарт туннеля.
4. **Важно**: штатное обновление KeeneticOS перезапишет вшитый компонент —
   после обновления прошивку надо собирать и прошивать заново.

## Фаза 7 — Интеграция в репозиторий

- `Makefile`: target `build-client-mipsle`.
- `deploy/keenetic/`: init-скрипт (`vpn-client.init`), шаблон конфига
  (`client.yaml`), скрипт подготовки пакета (`package-vpn-client.sh`),
  README по SDK-сборке. ✅ создано
- `docs/`: раздел «Keenetic KN-3010 (Keenetic SDK)» (TODO).
- `.gitignore`: `bin/vpn-client-mipsle` (bin/ уже в .gitignore).

## Риски

1. **Прошивка кастомного бина** — выполняется через recovery-режим (утилита
   восстановления Keenetic), откат — той же утилитой с официальной прошивкой.
2. **Сборка всей прошивки** — долго (часы), требовательна к ресурсам.
3. **MIPS softfloat на ядре 4.9** — бинарник Go проверить на реальном устройстве.
4. **Обновления KeeneticOS** — стирают вшитое; процесс перепрошивки повторяется.

## Открытые вопросы

- Проверить на практике: recovery-режим KN-3010 принимает кастомный `bin`
  без проверки подписи (по опыту сообщества — да, проверяется на первом прошиве).
- Точный размер и лимиты образа KN-3010 (флеш) — вшиваемый компонент должен
  уложиться в доступное место.

## Связанные файлы

- `cmd/client` — собираемый компонент
- `configs/client.yaml` — базовый конфиг
- `scripts/genclient` — выпуск клиентских сертификатов
- `Makefile`, `docs/INSTALL.md`, `.gitignore` — точки интеграции
- Внешние: `github.com/keenetic/keenetic-sdk` (ветка `4.03`)
