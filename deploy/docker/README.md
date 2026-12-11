# VPN-сервер в Docker

Образ собирается из корня репозитория (multi-stage: Go-сборка → минимальный
runtime с `iptables`/`ip6tables`). Внутри контейнера работает только
`vpn-server`; конфиг и PKI монтируются с хоста.

## Сборка

```bash
# из корня репозитория
docker build -f deploy/docker/Dockerfile -t govpn-server:latest .

# или через Makefile
make docker-build
```

Контекст сборки — корень репозитория; `.dockerignore` исключает `.git`,
`bin/`, `certs/` и реальные `configs/*.yaml` (секреты в образ не попадают).

Готовый образ каждого релиза публикуется в GHCR —
`ghcr.io/sa363/govpn-server:<версия>` и `:latest` (amd64 и arm64). В
multi-arch сборке Go-стадия кросс-компилирует под `TARGETARCH` нативно, под
эмуляцию (QEMU) попадает только установка пакетов в runtime-стадию:

```bash
docker pull ghcr.io/sa363/govpn-server:1.2.3
```

## Запуск

Серверу нужны TUN и сетевое пространство **хоста** — иначе он не сможет
создать интерфейс, настроить NAT и маршруты:

```bash
docker run -d --name vpn-server \
  --network host \
  --device /dev/net/tun:/dev/net/tun \
  --cap-add NET_ADMIN --cap-add NET_RAW \
  -v /etc/vpn:/etc/vpn \
  -e VPN_CONFIG=/etc/vpn/server.yaml \
  --restart unless-stopped \
  govpn-server:latest
```

Форвардинг (`ip_forward`, IPv6 forwarding) включается **на хосте** — см.
раздел «Форвардинг (sysctl)» ниже.

Или через compose:

```bash
cp deploy/docker/docker-compose.example.yml deploy/docker/docker-compose.yml
docker compose -f deploy/docker/docker-compose.yml up -d --build
```

### Почему `--network host`

- TUN-интерфейс создаётся в сетевом пространстве хоста: сервер должен видеть
  реальные `ens18`/`eth0`, чтобы включить `ip_forward`/`MASQUERADE`/NAT66.
- Адрес клиентам выдаётся из подсети сервера; при bridge-сети пакеты из TUN
  не попадут в маршрутизацию хоста.

### Форвардинг (sysctl) на хосте

Docker монтирует `/proc/sys` только для чтения (даже в `--privileged`), а
`--sysctl net.ipv4.ip_forward=1` с `--network host` запрещён:
`sysctl ... not allowed in host network namespace`. Поэтому форвардинг
включается на самом хосте:

```bash
sudo cp deploy/docker/90-vpn.conf /etc/sysctl.d/90-vpn.conf
sudo sysctl --system
```

Файл выставляет `net.ipv4.ip_forward=1`, `net.ipv6.conf.all.forwarding=1`
и `accept_ra=2` на выходном интерфейсе (в примере `ens18` — поправьте под
свой uplink). Сервер проверяет значения при старте: если они уже `1`, он
ничего не перезаписывает; если форвардинг выключен и записать нельзя, в
логе будет `NAT enabled in config but could not be applied` — клиенты не
получат доступ в интернет, пока sysctl не включён на хосте.

Значения sysctl общие для хоста и сохраняются после остановки контейнера.

## Конфиг и сертификаты

- `/etc/vpn/server.yaml` — конфиг (`server.cert_file`, `ca_file` и т.п.
  указывают на пути **внутри** контейнера, обычно `/etc/vpn/certs/...`).
- `/etc/vpn/certs/` монтируется на запись: сервер сам продлевает серверный
  и клиентские листы (`cert_push`), для чего нужен `ca.key`.
- Без `ca.key` автопродление отключится с предупреждением в логе.

Пример:

```yaml
server:
  listen_addr: ":9444"
  cert_file: "/etc/vpn/certs/server.crt"
  key_file: "/etc/vpn/certs/server.key"
  ca_file: "/etc/vpn/certs/ca.crt"
  ca_key_file: "/etc/vpn/certs/ca.key"

network:
  subnet: "10.88.0.0/24"
  gateway: "10.88.0.1"
  subnet6: "fd00:88::/64"      # IPv6 в туннеле (опционально)
  gateway6: "fd00:88::1"
  nat: true
  nat_interface: "ens18"
```

## Проверка

```bash
docker ps --filter name=vpn-server
docker logs -f vpn-server
docker exec vpn-server ip -brief addr show type tun
docker exec vpn-server ip6tables -t nat -S POSTROUTING
```

В логе должны быть строки `NAT enabled for VPN subnet`, при IPv6 —
`NAT66 enabled for VPN IPv6 subnet`, `server listening` и `SSL VPN server
started`. Снаружи проверьте mTLS-подключение клиентом.

## Обновление версии

```bash
git pull
docker build -f deploy/docker/Dockerfile -t govpn-server:latest .
docker rm -f vpn-server && docker run ... govpn-server:latest   # или compose up -d
```

Конфиг и сертификаты не затрагиваются: они на хосте.

## Отличия от systemd-юнита

- Логи — `docker logs` (или journald при `logging.driver: journald`), а не
  `journalctl -u vpn-server`.
- `Restart=on-failure` заменяется политикой `--restart unless-stopped`;
  автозапуск при загрузке — `systemctl enable docker` + политика restart.
- Обновление — заменой контейнера, а не бинарника в `/usr/local/bin`.
- Если сервис раньше работал как systemd-юнит, остановите и отключите его,
  иначе оба процесса будут бороться за порт:

```bash
systemctl disable --now vpn-server
```

## Ограничения

- `--network host` не работает на Docker Desktop для Windows/macOS — нужен
  Linux-хост (или Linux-VM).
- Образ собирается под архитектуру хоста; для ARM соберите на ARM
  (`docker build` без cross-build) или используйте `buildx`.
