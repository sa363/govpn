# Tray-клиент (vpn-tray)

Управление VPN-клиентом из системного трея Windows. Tray — **отдельный
процесс** (`vpn-tray.exe`), который общается с демоном `vpn-client`
через локальный IPC-канал и сам запускает демон при необходимости.

- **Windows** — полноценный tray на `getlantern/systray` (чистый Go,
  без CGO; иконки `.ico`, GUI-подсистема через `-H=windowsgui`).
- **Linux/macOS** — сборка даёт заглушку (systray требует CGO/GTK,
  что противоречит чистой сборке проекта). Управление демоном на Linux
  выполняется через тот же IPC-канал из скриптов/CLI.

## Как это работает

```
┌─────────────┐   JSON-lines    ┌─────────────────┐
│ vpn-tray.exe │ ──────────────► │ vpn-client -ipc │
│  (системный  │   named pipe    │     (демон)      │
│     трей)    │ ◄────────────── │                  │
└─────────────┘   ответы         └─────────────────┘
```

- Tray запускает демон сам, если IPC-канал недоступен: ищет
  `vpn-client.exe` **рядом с собой** (затем в `PATH`) и запускает
  `vpn-client -ipc`.
- Состояние опрашивается каждые 1.5 с и отображается в меню,
  тултипе и цвете иконки (зелёный — connected, жёлтый — connecting,
  красный — disconnected/демон недоступен).
- Команды меню: **Connect/Disconnect** (пауза/возобновление соединения
  без остановки демона) и **Exit** (graceful shutdown демона и выход
  из tray).

## IPC-канал

| Платформа | Канал | Путь по умолчанию |
|---|---|---|
| Windows | named pipe | `\\.\pipe\vpn-client` (ACL — только текущий пользователь + SYSTEM) |
| Linux | unix socket | `~/.vpn/vpn-client.sock` (режим 0700) |

Протокол — JSON-lines: каждый запрос/ответ — одна JSON-строка
(см. `internal/ipc/protocol.go`). Максимальный кадр — 64 КБ.

Команды:

| Команда | Действие |
|---|---|
| `status` | текущее состояние (connected/paused, транспорт, время соединения) |
| `connect` | снять паузу и переустановить соединение |
| `disconnect` | разорвать соединение и остановить переподключение |
| `shutdown` | корректное завершение демона (тот же путь, что и SIGTERM) |

## Сборка и запуск

```bash
# Демон и tray (Windows-кросс-сборка, без CGO)
make build-client-windows build-tray-windows
make wintun-dll                     # wintun.dll для vpn-client.exe

# Распространение: оба exe и wintun.dll кладутся в один каталог
# vpn-client.exe  vpn-tray.exe  wintun.dll
```

На машине с Windows: запуск `vpn-tray.exe` из каталога, где лежит
`vpn-client.exe`; настройки демона — из `VPN_CONFIG` или
`configs/client.yaml` (аргумент `-config` у tray передаётся демону).

Запуск демона вручную (без tray, для скриптов):

```bash
# Linux: unix socket в ~/.vpn/
VPN_CONFIG=configs/client.yaml sudo -E ./bin/vpn-client -ipc

# Windows: named pipe \\.\pipe\vpn-client
vpn-client.exe -ipc
```

Пример управления по IPC (Linux, `socat`):

```bash
printf '{"id":1,"cmd":"status"}\n' | socat - UNIX-CONNECT:~/.vpn/vpn-client.sock
# {"id":1,"ok":true,"status":{"connected":true,...}}
```

## Флаги

`vpn-tray.exe`:

| Флаг | Описание |
|---|---|
| `-config <path>` | путь к конфигу клиента (передаётся демону) |
| `-pipe <name>` | переопределить путь IPC-канала (по умолчанию — пользовательский pipe) |

`vpn-client -ipc`:

| Флаг | Описание |
|---|---|
| `-ipc` | включить IPC-канал (выключен по умолчанию) |
| `-ipc-path <path>` | переопределить путь IPC-канала |

## Безопасность

- Доступ к каналу ограничен **текущим пользователем**: named pipe —
  через SecurityDescriptor (SDDL), unix socket — правами 0700 на
  каталог и сокет. Это критично: команда `shutdown` не должна быть
  доступна другим пользователям.
- Логи демона при запуске из tray пишутся в каталог кеша пользователя
  (`%LOCALAPPDATA%/vpn/vpn-tray.log` на Windows).
- Никаких секретов через IPC не передаётся — только команды и состояние.
