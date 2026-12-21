# AGENTS.md

SSL VPN на Go (module `vpn`): mTLS 1.3, IP-пакеты через TUN поверх TCP/TLS или
QUIC. Сервер — Linux-only, клиент — Linux и Windows (Wintun). Комментарии,
README и docs — на русском.

## Проверки перед коммитом

- Минимум как в CI: `go vet ./...` и `go test ./... -count=1 -race`.
- `make check` = `fmt vet test vet-windows` — строже CI: `make fmt` падает на
  любом неотформатированном файле, а `vet-windows` кросс-компилирует Windows-ветку.
- CI **не** проверяет gofmt, форматирование — на вас (`gofmt -l .`).
- Один тест: `go test ./internal/integration -run TestClientServerPacketFlow -count=1 -race`.
  `TestLoadManyClients` (120 клиентов × 2 транспорта) — самый долгий, запускайте точечно.
- Фаззинг: `go test ./internal/protocol -fuzz FuzzDecompress` (сиды гоняются и в обычном `go test`).
- `make` на Windows-хосте может отсутствовать: выполняйте те же `go`-команды
  напрямую (Makefile — источник истины), но `fmt`/`vet-windows` рассчитаны на Unix-шелл.
- Без `certs/` не запустятся ни сервер/клиент, ни `make e2e`: сначала `make certs`
  (каталог в gitignore — в свежем клоне его нет).

## Платформы и сборка

- `cmd/server` — `//go:build linux`: на Windows `go build ./...`/`go test ./...`
  его не видят. Linux-ветку проверяет только CI-job `linux` (или WSL/Linux-хост).
- Windows-код клиента/tray/ipc/tunnel скрыт build tags и под Linux не тестируется —
  для него есть `make vet-windows` (build + vet + `go test -c`).
- `make build` собирает не только сервер и Linux-клиент: ещё PKI-утилиты,
  `vpn-client.exe` и `vpn-tray.exe`.
- Кросс-сборки под роутеры: `make build-client-mipsle` (Keenetic KN-3010),
  `make build-client-mips` (OpenWrt TL-MR3020); упаковка — `deploy/{keenetic,openwrt}/`.
- Windows-клиенту рядом нужен `wintun.dll` (`make wintun-dll`, curl+unzip);
  портативный tray ищет `vpn-client.exe` рядом с собой и сам запускает его
  с `-ipc`, а если установлена служба `govpn-client` — ничего не запускает
  (см. `internal/winsvc`).
- MSI-установщик клиента: `make installer-windows VERSION=x.y.z`
  (`deploy/windows/build-installer.ps1`, WiX 5: `dotnet tool install
  --global wix` и отдельно расширение `wix extension add -g
  WixToolset.Util.wixext` — на runner'е его нет, workflow ставит сам). В MSI
  попадают только образцы конфига и сертификатов;
  служба ставится с автозапуском, tray — в общий автозапуск.
- Релиз — `.github/workflows/release.yml`: пуш тега `vX.Y.Z` (строго три
  числовых компонента — так требует MSI) → тесты → GitHub Release с архивами,
  MSI, `.ipk` и `SHA256SUMS`, плюс образ `ghcr.io/<владелец>/govpn-server`.
  Ручной запуск на ветке собирает те же файлы артефактами запуска и ничего
  не публикует. Версия `.ipk` передаётся через `PKG_VERSION`.
- `go.mod` требует Go 1.27; CI и Docker-образы (`deploy/docker`, `e2e`) —
  тоже 1.27, локальный toolchain может быть новее.
- Ручной запуск: `sudo VPN_CONFIG=configs/server.yaml go run ./cmd/server`
  (Linux, root) и `VPN_CONFIG=configs/client.yaml go run ./cmd/client`;
  портативный Windows-клиент — от Администратора (Wintun), служба
  `govpn-client` работает от LocalSystem.

## Структура

- `cmd/{server,client,tray}` — тонкие точки входа; логика в `internal/`.
- `internal/`: `config` (YAML), `protocol` (кадры/LZ4/фрагментация),
  `transport` (TCP/QUIC), `tls` (mTLS, CRL, `CertStore`), `auth` (сертификаты,
  пул IP), `server`/`client` (туннельные циклы), `router`, `tunnel` (TUN, NAT,
  firewall), `ipc` (JSON-lines для tray), `winsvc` (служба Windows).
- `pkg/`: `crypto` (PKI), `logger` (slog, файл с ротацией). `scripts/`:
  `genca`, `genserver`, `genclient`, `revoke`.
- `configs/*.example` — единственные конфиги в git; реальные `*.yaml` в gitignore.
- `deploy/windows/` — MSI-установщик (WiX), образец конфига и README службы.
- `deploy/` — systemd, Docker-образ и Helm-чарт сервера (`deploy/helm`),
  HAProxy L4-проброс, пакеты/init для OpenWrt и Keenetic; `e2e/` — Linux
  Docker; `docs/plans/` — планы крупных работ (Keenetic и т.п.).
- В gitignore: `certs/`, `configs/*.yaml`, `deploy/keenetic/client.yaml`,
  `deploy/openwrt/out/`, `bin/`, `router/`, `.opencode/`.

## Ловушки, которые легко пропустить

- Имя TUN назначает ядро (первый свободный `tunN`). `tunnel.device_name` и
  `client.tun_device` **не поддерживаются** (встречаются в README и старых
  конфигах) — не «чините» это как баг.
- Конфиг парсится обычным `yaml.Unmarshal` без `KnownFields`: опечатка в ключе
  молча игнорируется. Сверяйтесь с `configs/*.example` и `internal/config`.
- `client.local_addr` — только запрос; фактический адрес выдаёт сервер
  (`MsgAssignIP`) из пула `network.subnet`.
- Транспорт: сервер `tcp|quic|dual` (пусто = `dual`), клиент `tcp|quic|auto`
  (пусто = `auto`). `auto` переключается QUIC→TCP **только** при ошибке
  dial/handshake; ошибки mTLS/CRL и обрыв установленного соединения fallback не дают.
- QUIC: клиент сразу после connect шлёт hello (`SendKeepAlive`), иначе серверный
  `AcceptStream` блокируется до первого IP-пакета.
- IPv6 в туннеле включается только на сервере: `network.subnet6` +
  `network.gateway6` (задаются вместе). Адрес приходит клиенту в том же
  `MsgAssignIP` (`ip6`/`mask6`, omitempty — обратная совместимость), NAT66 —
  `ip6tables`. Адреса серверов исключаются из туннеля `/128` (и `/32`),
  иначе маршрут `::/0` в туннель рвёт соединение при IPv6-транспорте.
- Несколько серверов: `client.server_addrs` перебираются **строго по
  порядку** после `server_addr` (в каждом цикле переподключения), первый
  доступный — рабочий. Имя сертификата берётся из адреса, с которым
  соединяемся, или из `tls.server_name`. Из туннеля исключаются host-маршруты
  **всех** адресов: если исключить только основной, переключение на резервный
  в full-tunnel уведёт его трафик в туннель (route loop). Старый бинарь
  `server_addrs` молча игнорирует (конфиг без `KnownFields`) — это не «не
  работает новая фича», а старый клиент.
- Маскировка TLS включена по умолчанию: ALPN `["h2"]` (отключается явным
  `tls.alpn: []`), паддинг keep-alive 64 байта и джиттер интервала ±20%.
  `tls.fingerprint` (uTLS: chrome/firefox/safari/random) — только TCP:
  с `transport: quic` это ошибка конфига; в `auto` QUIC пробуется первым,
  а отпечаток применяется к TCP-fallback.
- Обмен ключами: `CurvePreferences` задан явно в `baseConfig` (`hybrid` по
  умолчанию — X25519MLKEM768, RFC 10024; `classical` — только классика).
  Порядок списка `crypto/tls` игнорирует, важен только состав: не добавляйте
  туда P-384/P-521, иначе в `classical` первым окажется P-384. Режим нужно
  прокидывать в пересборки конфига (сервер — на каждый handshake, клиент —
  на каждый dial); путь с отпечатком берёт его из `CurvePreferences`. В
  пресетах uTLS `firefox`/`safari` ML-KEM нет. Не возвращайте `random` к
  весам uTLS 1.8.2: с ними примерно 3 рукопожатия из 4 срываются (ClientHello
  без TLS 1.3, ML-KEM без key share). uTLS подменяет `MinVersion` минимумом
  пресета, поэтому на пути с отпечатком `tls.min_version` проверяется после
  handshake.
- Публичный сертификат: клиент проверяет сервер по `tls.server_ca`
  (`""` — pinned по `ca_file`, `"system"` — системные корни, путь — PEM),
  mTLS при этом не меняется. Для ACME-сертификата на сервере
  `cert_auto_renew: false` (иначе сервер перевыпустит лист от приватного CA);
  перечитывание файлов по mtime и `cert_push` клиентских листов остаются.
  `client.ip_family` (`auto`/`ipv4`/`ipv6`) фиксирует семейство для
  подключения: ошибка `x509 ... verification failure` без handshake в логе
  сервера означает, что клиент ушёл на перехваченный путь (обычно IPv4).
- Windows-служба (`vpn-client service`, `internal/winsvc`) стартует **в
  паузе**: соединения нет, Wintun-адаптера нет, маршруты не меняются. TUN
  создаётся лениво при первом `connect` из tray — иначе настройка адаптера
  (с default-маршрутом) увела бы весь трафик машины в пустой туннель.
  `client.Lazy` читает конфиг при первом connect (установщик кладёт только
  образцы): замена `client.yaml` у подключённого клиента применяется после
  перезапуска службы.
- Канал службы (`ipc.ListenService`, `ServiceSDDL`) открыт интерактивным
  пользователям: под LocalSystem ACL текущего пользователя ограничивал бы
  его SYSTEM и администраторами. Команда `shutdown` в этом режиме
  отклоняется — службу останавливает только `sc stop govpn-client`.
- Перед установкой MSI завершите портативный `vpn-client.exe`: имя канала
  `\\.\pipe\vpn-client` одно, и служба не стартует, пока оно занято.
- `C:\ProgramData\govpn` доступен на запись только SYSTEM и администраторам:
  `network.post_up` из конфига служба выполняет от SYSTEM.
- MSI (`deploy/windows`): `MajorUpgrade Schedule="afterInstallInitialize"`
  (иначе удаление старой версии сносит уже созданную службу) и
  `Condition="NOT UPGRADINGPRODUCTCODE"` на компонентах данных (иначе
  обновление удалит `client.yaml`, сертификаты и логи). Восстановление
  службы — `util:ServiceConfig`: встроенный `ServiceConfigFailureActions`
  WiX сам помечает как ненадёжный.
- k3s/Helm (`deploy/helm/govpn-server`): под с `hostNetwork` и TUN, на шлюзе
  нужен листенер `protocol: TLS`, `tls.mode: Passthrough` — `HTTPS/Terminate`
  обрывает mTLS. HUG 1.1.2 **не смешивает** passthrough и HTTPS на одном
  порту: остальные Gateway выпадают с `All listeners are conflicting`.
  На vdska поэтому `gateway.enabled=false`, а SNI-маршрут
  `v1.kurtc.ru → 127.0.0.1:9444` живёт в системном haproxy.
- QUIC снаружи: HUG UDPRoute не поддерживает, HAProxy 2.4 без `mode udp` —
  `443/udp` заворачивается на `9444/udp` через iptables REDIRECT
  (`deploy/govpn-udp443.service`). В `auto` клиент пробует QUIC первым,
  uTLS-отпечаток применяется только к TCP-fallback.
- Ротация: сервер следит за `server.crt`/`ca.crt` (`cert_watch_interval`, по
  умолчанию 10m) и **сам продлевает** свои и клиентские листы по `NotAfter`
  (за треть срока), для чего нужен `ca.key`; `cert_push` (включён по
  умолчанию) доставляет их подключённым клиентам. Внешний cron не нужен.
  Серверные листы живут 24ч, клиентские — **30 дней** (`client_leaf_validity`):
  клиент может быть офлайн до месяца; уже истёкшим нужен разовый перевыпуск.
  Не отключайте ротацию «для простоты».
- Ошибки NAT/firewall/маршрутов нефатальны: сервер/клиент пишет warning и
  продолжает. Успешный E2E (там `nat: false`) не доказывает работу NAT.

## Тесты и E2E

- `internal/integration/` — реальный mTLS + `mockTUN` в памяти, без root и Docker:
  обмен пакетами TCP/QUIC (`dual`↔`auto`), fallback на TCP, отказ чужому CA,
  ротация (`rotation_test.go`) и самопродление по сроку (`renew_test.go`).
- Обмен ключами: `internal/transport/keyexchange_test.go` — согласование
  X25519MLKEM768/X25519 на TCP, QUIC и с отпечатками, стабильность `random`
  (200 рукопожатий на режим) и отказ от TLS ниже `min_version`; наборы групп
  и разбор `tls.key_exchange` — `internal/tls/keyexchange_test.go`.
- Жизненный цикл клиента: `internal/client/lazy_tun_test.go` (старт в паузе,
  ленивый TUN, пауза во время создания адаптера) и `lazy_test.go` (конфиг
  при первом connect); служба — `internal/winsvc` (StartPending→Running,
  Stop, коды ошибок) и `cmd/client` (обработчик IPC, канал целиком).
- `make e2e` (`bash e2e/run-e2e-docker.sh`) — Linux + Docker с `/dev/net/tun` и
  `NET_ADMIN`; монтирует `certs/` и сам сертификаты не генерирует. На Windows не запускается.
- На Windows-хосте `go test ./...` выполняет и windows-файлы; часть
  интеграционных тестов может не забиндить случайный UDP-порт, если он
  попал в зарезервированный Hyper-V/WSL диапазон
  (`netsh interface ipv4 show excludedportrange protocol=udp`) — это среда,
  а не баг: перезапустите тест.

## Стиль, VCS, безопасность

- Только `gofmt`; экспортируемые идентификаторы — с doc-комментарием (`docs/api.md`).
- Коммиты коротко, с префиксом области: `client:`, `server:`, `protocol:`, `tls:`,
  `tunnel:`, `docs:`, `ci:`, `deploy:`.
- Перед первым коммитом: `pre-commit install` (`make hooks`); gitleaks-хук и
  CI-джоб блокируют коммит/push при утечке секретов.
- Не ослабляйте `tls.client_auth: require_and_verify` и CRL-проверку; не логируйте
  ключи, пароли и содержимое сертификатов.
- Архитектурные решения — в `docs/architecture.md`; изменения протокола или
  транспорта сверяйте с ним.
