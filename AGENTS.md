# AGENTS.md

Руководство для контрибьюторов SSL VPN на Go (модуль `vpn`). Туннель с взаимной
аутентификацией mTLS 1.3, передача IP-пакетов через TUN поверх TCP (TLS 1.3)
или UDP (QUIC).

## Структура проекта и организация модулей

- `cmd/server/`, `cmd/client/`, `cmd/tray/` — точки входа; тонкие обёртки, вся логика в `internal/`
- `internal/` — приватные пакеты: `config/` (загрузка/валидация YAML), `protocol/`
  (кадры, LZ4, фрагментация), `transport/` (абстракция TCP/QUIC), `tls/` (mTLS, CRL,
  ротация `cert_push`), `client/` и `server/` (туннельные циклы), `router/`
  (распределение пакетов), `tunnel/` (TUN: Linux `/dev/net/tun`, Windows Wintun),
  `auth/` (проверка клиентских сертификатов), `ipc/` (JSON-lines управление
  демоном из tray: named pipe / unix socket)
- `cmd/tray/` — системный трей Windows (`vpn-tray.exe`, systray без CGO);
  сам запускает `vpn-client -ipc` и управляет им через IPC; Linux — заглушка
- `pkg/` — переиспользуемые: `crypto/` (генерация CA/сертификатов), `logger/` (slog)
- `scripts/` — утилиты PKI: `genca`, `genserver`, `genclient`, `revoke`
- `configs/` — примеры YAML; `certs/` — сертификаты и `crl.json` (в gitignore)
- `docs/` — `architecture.md`, `api.md`, `INSTALL.md`, `troubleshooting.md`, `tray.md`
- `e2e/` — Docker-тесты; `deploy/` — systemd-юниты
- Особенность кроссплатформенности: файлы `hook_unix.go`/`hook_windows.go`,
  `interface.go`/`interface_windows.go`, `pipe_unix.go`/`pipe_windows.go`,
  `tray_linux.go`/`tray_windows.go` — build tags по ОС

## Команды сборки, тестирования и разработки

```bash
make build                       # bin/vpn-server + bin/vpn-client
make build-client-windows        # кросс-сборка vpn-client.exe (без CGO)
make wintun-dll                  # скачать официальный wintun.dll 0.14.1 в bin/
make test                        # go test ./... -count=1 -race
make vet                         # go vet ./...
make fmt                         # проверка gofmt -l
make check                       # fmt + vet + test
make hooks                       # установить pre-commit хук gitleaks (нужен pre-commit)
make gitleaks                    # скан staged-изменений на секреты (нужен gitleaks в PATH)
make certs                       # CA + серверный + клиентский сертификаты
make e2e                         # Docker E2E (сервер+клиент, ping/iperf3)
make clean                       # удалить bin/
```

Запуск вручную: `sudo VPN_CONFIG=configs/client.yaml go run ./cmd/client`.
Сертификаты: `make server-cert HOST=...`, `make client-cert NAME=alice`,
отзыв — `make revoke SERIAL=<номер>`.

## Стиль кода и правила именования

- Форматирование — только `gofmt` (см. `make fmt`). Комментарии и README — на русском.
- Публичный API пакетов документируется (см. `docs/api.md`); для экспортируемых
  идентификаторов пишите doc-комментарии.
- Тесты рядом с кодом (`*_test.go`), включая фаззинг (`protocol/fuzz_test.go`) и
  интеграционные (`internal/integration/`). Запуск: `go test ./... -count=1 -race`.
- Кроссплатформенный код — разделяйте build tags, не ломайте сборку Windows.

## Рекомендации по VCS: коммиты и пулл-реквесты

- Коммиты — короткие описательные сообщения на русском/английском с префиксом
  области: `client:`, `server:`, `protocol:`, `tls:`, `tunnel:`, `docs:`, `ci:`
  (например, «tls: support cert rotation via cert_push»).
- PR описывает проблему, изменения и как протестировано (обязательно `make check`).
- Ссылайтесь на связанные issues; для изменений CLI/конфигурации прикладывайте
  примеры и скриншоты/вывод при необходимости.
- Перед первым коммитом установите хуки: `pre-commit install` (или `make hooks`).
  Хук `gitleaks` (см. `.pre-commit-config.yaml`) сканирует staged-изменения на
  секреты и блокирует коммит при обнаружении; полный скан — `make gitleaks`.

## Безопасность и архитектура

- Не ослабляйте mTLS/CRL-проверку (`tls/client_auth: require_and_verify`).
- Не логируйте секреты (ключи, пароли).
- Ключевые архитектурные решения — в `docs/architecture.md`; при изменении
  протокола/транспорта согласовывайте с ним.
