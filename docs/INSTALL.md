# Полная инструкция по установке и эксплуатации VPN

Сквозное руководство: от пустого хоста до рабочего VPN-туннеля с mTLS,
NAT и systemd-сервисами. Предполагается Linux (Debian/Ubuntu и
аналогичные); команды требуют `sudo` там, где это указано.

Документы, дополняющие инструкцию:

- `docs/architecture.md` — как устроен проект изнутри
- `docs/api.md` — публичное API пакетов
- `docs/troubleshooting.md` — решение проблем по симптомам

---

## 1. Что вы получите

- Зашифрованный VPN-туннель **TLS 1.3** с взаимной аутентификацией (mTLS):
  клиенты принимаются только с сертификатом, подписанным вашим CA.
- Два транспорта: **TCP (TLS 1.3)** и **UDP (QUIC)**; сервер может слушать
  оба порта сразу, клиент умеет автоматически переключаться с QUIC на TCP
  при ошибке установления соединения.
- Виртуальная подсеть (по умолчанию `10.0.0.0/24`): сервер — `10.0.0.1`,
  клиентам автоматически выдаются уникальные адреса из пула.
- Выход клиентов в интернет через сервер (NAT/MASQUERADE).
- Изоляция: опциональный запрет доступа VPN-клиентов к внутренним сетям
  (`firewall_deny`).
- Клиент ↔ клиент: маршрутизация через сервер.

## 2. Требования

**Сервер и клиенты** — Linux:

- ядро с поддержкой TUN: `/dev/net/tun` (см. шаг 3);
- права root (создание TUN, `ip`, при необходимости `iptables`);
- сервер: открытые TCP- и UDP-порты (по умолчанию `443`; в режиме `tcp`
  достаточно TCP, в `quic` — UDP);

**Для сборки из исходников** — Go 1.27+:

```bash
go version   # >= 1.27
```

**Опционально** — Docker (для сквозного теста `e2e/run-e2e-docker.sh`).

## 3. Шаг 1. Подготовка хоста

### 3.1. Проверить поддержку TUN

```bash
ls -l /dev/net/tun          # должно существовать
# если нет:
sudo mkdir -p /dev/net
sudo mknod /dev/net/tun c 10 200
sudo chmod 600 /dev/net/tun
```

Проверка, что модуль загружен и устройство открывается:

```bash
ip tuntap add dev vpntest mode tun; ip tuntap del dev vpntest mode tun
```

### 3.2. Разрешить форвардинг (только для сервера с NAT)

```bash
sudo sysctl -w net.ipv4.ip_forward=1
# постоянное значение:
echo 'net.ipv4.ip_forward = 1' | sudo tee /etc/sysctl.d/99-vpn.conf
sudo sysctl -p /etc/sysctl.d/99-vpn.conf
```

> Сервер сам включает `ip_forward` при старте, если задан `network.nat: true`
> или `network.firewall_deny`, — шаг необязателен, но полезен как запасной.

## 4. Шаг 2. Сборка

```bash
git clone <репозиторий> vpn && cd vpn

# Собрать бинарники в bin/:
make build
# или вручную:
# go build -o bin/vpn-server ./cmd/server
# go build -o bin/vpn-client ./cmd/client

ls -l bin/          # vpn-server, vpn-client
```

Собрать для другого хоста/архитектуры (например, для сервера на ARM):

```bash
GOOS=linux GOARCH=arm64 make build
```

## 5. Шаг 3. Выпуск сертификатов (PKI)

Корневой CA выдаётся на **1 год** (`genca -validity`, по умолчанию —
`crypto.DefaultCAValidity`), серверные листовые сертификаты — на **24 часа**,
клиентские — на **30 дней** (`client_leaf_validity`, см. шаг 12.4 —
сервер продлевает их автоматически по сроку).
Действия выполняются один раз на доверенной машине; секретные ключи
(`ca.key`, `*.key`) не покидают её без необходимости.

### 5.1. Корневой CA

```bash
go run ./scripts/genca
# создаёт certs/ca.crt и certs/ca.key
```

`ca.key` — главный секрет. Храните в защищённом месте и не распространяйте.

### 5.2. Серверный сертификат

```bash
go run ./scripts/genserver -host vpn.example.com
# SAN: DNS:vpn.example.com (или IP:1.2.3.4)
# создаёт certs/server.crt и certs/server.key
```

`-host` должен совпадать с адресом, по которому клиенты подключаются
(или используйте IP: `-host 1.2.3.4`).

### 5.3. Клиентские сертификаты

```bash
go run ./scripts/genclient alice    # CN = alice
go run ./scripts/genclient bob
# создаёт certs/alice.{crt,key}, certs/bob.{crt,key}
```

### 5.4. Разместить доверенные клиентские сертификаты на сервере

Сервер принимает клиентов, чьи сертификаты лежат в `client_cert_dir`:

```bash
mkdir -p certs/clients
cp certs/alice.crt certs/clients/
cp certs/bob.crt certs/clients/
```

> В каталог кладётся только `.crt` (публичная часть); ключи остаются у
> клиентов. После каждого нового клиента копируйте его `.crt` сюда.

### 5.5. Отзыв сертификата

```bash
go run ./scripts/revoke <serial-number>
# обновляет certs/crl.json
```

Сервер загружает CRL из каталога рядом с `ca.crt` и отклоняет отозванные
сертификаты при следующей аутентификации. Номер серийника можно узнать:

```bash
openssl x509 -in certs/alice.crt -noout -serial
```

## 6. Шаг 4. Конфигурация сервера

Файл по умолчанию — `configs/server.yaml`, путь задаётся переменной
окружения `VPN_CONFIG`. Полный пример для продакшена:

```yaml
server:
  listen_addr: ":443"            # адрес прослушивания (TCP и UDP)
  transport: "dual"              # tcp | quic | dual (по умолчанию dual)
  cert_file: "/etc/vpn/certs/server.crt"
  key_file: "/etc/vpn/certs/server.key"
  ca_file: "/etc/vpn/certs/ca.crt"
  # Самопродление серверного листа (по умолчанию true). Для публичного
  # сертификата (ACME) поставьте false — лист обновляет certbot, сервер
  # только перечитывает файлы; клиентские листы продлеваются как обычно.
  # cert_auto_renew: false
  client_cert_dir: "/etc/vpn/certs/clients"   # доверенные клиенты
  max_clients: 100               # лимит одновременных подключений
  default_subnet: "10.0.0.0/24"  # подсеть по умолчанию
  mtu: 1400

tls:
  min_version: "1.3"
  max_version: "1.3"
  # Обмен ключами: "hybrid" (по умолчанию) — X25519MLKEM768 по RFC 10024;
  # "classical" — только классические группы, если на пути оборудование не
  # переваривает ClientHello с долей ML-KEM (+1,2 КБ).
  # key_exchange: "hybrid"
  client_auth: "require_and_verify"  # mTLS
  # ALPN: по умолчанию ["h2"] — handshake выглядит как обычный HTTP/2.
  # Явный пустой список отключает ALPN.
  # alpn: ["h2"]

tunnel:
  mode: "tun"
  mtu: 1400

network:
  subnet: "10.0.0.0/24"
  gateway: "10.0.0.1"
  # IPv6 в туннеле (dual-stack): обе строки вместе. Клиенты получают
  # адрес из subnet6, IPv6-трафик идёт через NAT66.
  # subnet6: "fd00:88::/64"
  # gateway6: "fd00:88::1"
  dns_servers:
    - "8.8.8.8"
    - "8.8.4.4"
  nat: true                       # выход клиентов в интернет (NAT + NAT66)
  # nat_interface: "eth0"         # пусто = интерфейс default-маршрута
  # firewall_deny:                # запретить доступ к сетям
  #   - "10.0.0.0/8"
  #   - "192.168.0.0/16"
  #   - "fc00:f853:ccd:e793::/64"  # IPv6-записи применяются к subnet6

logging:
  level: "info"                   # debug|info|warn|error
  format: "text"                  # text|json
  output: "stderr"
```

### Ключевые параметры

| Параметр | Описание | По умолчанию |
|---|---|---|
| `server.listen_addr` | адрес:порт прослушивания | `:443` |
| `server.transport` | режим транспорта: `tcp`, `quic`, `dual` | `dual` |
| `server.max_clients` | лимит одновременных клиентов (0 = без лимита) | `100` |
| `server.client_cert_dir` | каталог доверенных клиентских сертификатов | — |
| `tls.client_auth` | режим mTLS | `require_and_verify` |
| `network.subnet` / `gateway` | VPN-подсеть и адрес шлюза | `10.0.0.0/24` / `10.0.0.1` |
| `network.subnet6` / `gateway6` | VPN IPv6-подсеть и шлюз (dual-stack; задаются вместе) | — |
| `network.nat` | включить NAT/MASQUERADE (и NAT66 при `subnet6`) | `false` |
| `network.nat_interface` | интерфейс выхода; пусто = авто | авто |
| `network.firewall_deny` | CIDR-сети, запрещённые для VPN-клиентов | — |
| `tunnel.mtu` | MTU туннеля (576–65535) | `1400` |

Режим `dual` слушает TCP **и** UDP на одном `listen_addr` (например,
`:443` + `:443/udp`). Если транспорт не нужен, укажите `tcp` или `quic` —
второй порт открываться не будет. Не забудьте открыть оба порта в файрволе
хоста, если используете `dual`.

## 7. Шаг 5. Конфигурация клиента

Файл по умолчанию — `configs/client.yaml`. Пример для продакшена:

```yaml
client:
  server_addr: "vpn.example.com:443"
  transport: "auto"             # tcp | quic | auto (по умолчанию auto)
  cert_file: "/etc/vpn/certs/alice.crt"
  key_file: "/etc/vpn/certs/alice.key"
  ca_file: "/etc/vpn/certs/ca.crt"
  local_addr: "10.0.0.2"      # адрес TUN клиента (обычно не критичен —
                              # сервер всё равно выдаёт свой из пула)
  remote_addr: "10.0.0.1"     # шлюз (адрес TUN сервера)
  mtu: 1400
  # auto (по умолчанию) | ipv4 | ipv6 — какое семейство использовать для
  # подключения. ip_family фиксирует рабочее, если второй путь сломан или
  # перехвачен (иначе клиент может уйти на него).
  # ip_family: "ipv6"
  # Резервные адреса сервера (необязательно): клиент пробует server_addr,
  # затем их, и подключается к первому доступному. Перебор — строго по
  # порядку в каждом цикле переподключения. У каждого адреса может быть
  # своё имя в сертификате; если сертификат выписан на другое имя (например,
  # подключение по IP), задайте tls.server_name.
  # server_addrs:
  #   - "vpn2.example.com:443"
  #   - "203.0.113.10:443"

tls:
  min_version: "1.3"
  max_version: "1.3"
  # Обмен ключами: "hybrid" (по умолчанию) или "classical" — как на сервере.
  # Несовпадение не мешает подключению: стороны сойдутся на классике,
  # гибрид получается только когда он включён у обеих сторон.
  # key_exchange: "hybrid"
  # ALPN по умолчанию ["h2"]; явный пустой список отключает.
  # alpn: ["h2"]
  # Отпечаток ClientHello (uTLS): chrome | firefox | safari | random.
  # Только TCP: с transport: quic несовместим; в auto QUIC пробуется
  # первым, отпечаток применяется к TCP-fallback.
  # fingerprint: "chrome"
  # Проверка серверного сертификата: "" — pinned по ca_file (по умолчанию),
  # "system" — системные корни (публичный сертификат), "/path" — PEM.
  # server_ca: "system"

tunnel:
  mode: "tun"
  mtu: 1400

network:
  subnet: "10.0.0.0/24"
  gateway: "10.0.0.1"
  dns_servers:
    - "8.8.8.8"
    - "8.8.4.4"
  # routes:
  #   - destination: "10.20.0.0/16"   # статические маршруты через VPN

logging:
  level: "info"
  format: "text"
  output: "stderr"
```

Режим `auto` сначала пробует QUIC (UDP) и только при сбое установления
соединения переключается на TCP — это удобно, когда сервер `dual`, а по пути
UDP режется. Таймаут попытки QUIC ограничен `dial_timeout` (по умолчанию
10 секунд). Если сервер принимает только TCP, укажите `transport: "tcp"` —
подключение будет быстрее.

IPv6-адрес клиенту назначает сервер (если на сервере задан
`network.subnet6`): клиентский конфиг для этого менять не нужно. При полном
туннеле клиент автоматически направляет `::/0` в туннель (`block_ipv6`
включён по умолчанию), и IPv6 идёт через VPN. Если сервер IPv6 не выдаёт,
тот же маршрут работает как защита от утечки IPv6.

Маскировка TLS: по умолчанию обе стороны используют ALPN `h2` (handshake
выглядит как обычный HTTP/2), а keep-alive кадры уходят с паддингом 64
байта и джиттером интервала ±20% — без характерного «пульса». Опция
`tls.fingerprint` (`chrome`, `firefox`, `safari`, `random`) подменяет
ClientHello на браузерный (uTLS) — только для TCP; при `transport: auto`
QUIC пробуется первым, а отпечаток применяется к TCP-fallback. Маскировка не
скрывает mTLS с приватным CA от активного зондирования и не защищает от
блокировки по IP:порту.

Обмен ключами: по умолчанию обе стороны используют гибридный
постквантовый X25519MLKEM768 (RFC 10024) — на TCP и на QUIC; в логе
подключения он виден как `kex=X25519MLKEM768`. `tls.key_exchange:
"classical"` оставляет только классические группы — нужно там, где
промежуточное оборудование не переваривает ClientHello с долей ML-KEM
(+1,2 КБ) и рукопожатие зависает.

### Публичный сертификат, домен и порт 443

Чтобы пассивно трафик не отличался от обычного HTTPS к домену (вместо
«TLS на IP хостера с приватным CA»):

1. Заведите DNS-записи `A`/`AAAA` на домен, например `vpn.example.com`.
2. Выпустите публичный сертификат (Let's Encrypt):

   ```bash
   sudo certbot certonly --standalone -d vpn.example.com
   # файлы: /etc/letsencrypt/live/vpn.example.com/{fullchain,privkey}.pem
   ```

3. В `/etc/vpn/server.yaml`:

   ```yaml
   server:
     listen_addr: ":443"
     cert_file: "/etc/vpn/certs/fullchain.pem"
     key_file: "/etc/vpn/certs/privkey.pem"
     ca_file: "/etc/vpn/certs/ca.crt"      # приватный CA — для клиентов
     ca_key_file: "/etc/vpn/certs/ca.key"  # нужен для cert_push
     cert_auto_renew: false                # лист обновляет certbot
   ```

   `fullchain.pem`/`privkey.pem` скопируйте в `/etc/vpn/certs/` (или
   смонтируйте каталог letsencrypt) — каталог должен быть доступен на
   запись только root.

4. В клиентском конфиге: `server_addr: "vpn.example.com:443"` и
   `tls.server_ca: "system"` (проверка публичного сертификата и hostname).

5. После `certbot renew` сервер сам перечитает изменённые файлы
   (`cert_watch_interval`, по умолчанию 10 минут) — перезапуск не нужен.
   Клиентские листы (`cert_push`) продолжают продлеваться от `ca.key`.

Проверка снаружи:

```bash
openssl s_client -connect vpn.example.com:443 -servername vpn.example.com \
  -alpn h2 </dev/null 2>&1 | grep -E 'subject=|ALPN|Verify return'
```

Ожидается публичная цепочка, `ALPN protocol: h2` и `Verify return code: 0`.
Активная проба всё равно увидит требование клиентского сертификата (mTLS) —
это ограничение метода, а не ошибка настройки.

## 8. Шаг 6. Запуск и проверка

### 8.1. Запуск сервера

```bash
sudo VPN_CONFIG=/etc/vpn/server.yaml /usr/local/bin/vpn-server
# или из исходников:
# sudo go run ./cmd/server
```

Ожидайте в логе:

```
NAT enabled for VPN subnet subnet=10.0.0.0/24
listening on :443
client connected id=alice ip=10.0.0.2 ...
```

### 8.2. Запуск клиента

```bash
sudo VPN_CONFIG=/etc/vpn/client.yaml /usr/local/bin/vpn-client
```

### 8.3. Проверка связности

```bash
# с клиента — пинг шлюза:
ping -I tun0 10.0.0.1

# с сервера — пинг клиента:
ping -I vpn0 10.0.0.2

# с клиента — выход в интернет (если включён NAT):
ping -I tun0 8.8.8.8
curl --interface tun0 https://example.com
```

### 8.4. Что проверить, если пакеты не ходят

```bash
ip addr show tun0        # адрес и состояние UP
ip route                 # маршруты через tun0 (см. шаг 10)
tcpdump -i tun0 -n       # трафик на туннеле
# на сервере:
iptables -t nat -L -n    # MASQUERADE для VPN-подсети
```

Полный разбор симптомов — в `docs/troubleshooting.md`.

## 9. NAT и firewall

### 9.1. NAT (выход клиентов в интернет)

`network.nat: true` на сервере при старте:

1. включает `net.ipv4.ip_forward`;
2. добавляет `iptables -t nat -A POSTROUTING -s <subnet> -j MASQUERADE`
   на интерфейсе `nat_interface` (или интерфейсе default-маршрута);
3. добавляет `FORWARD ACCEPT` для VPN-подсети.

Проверка после старта:

```bash
iptables -t nat -L POSTROUTING -n -v
sysctl net.ipv4.ip_forward
```

> Если NAT не применился (нет прав/iptables), сервер продолжает работать,
> но в логе будет `NAT enabled in config but could not be applied` —
> клиенты не смогут выйти в интернет.

### 9.2. Firewall для VPN-трафика

`network.firewall_deny` ограничивает доступ VPN-клиентов к сетям:

```yaml
network:
  subnet: "10.0.0.0/24"
  nat: true
  firewall_deny:
    - "10.0.0.0/8"      # например, защита собственной внутренней сети
    - "192.168.0.0/16"
```

Сервер ставит `FORWARD DROP` для запрещённых сетей в начало цепочки
(до `FORWARD ACCEPT`), поэтому запрет срабатывает раньше разрешения.

## 10. Маршруты и DNS

### 10.1. Семантика `network.routes` на клиенте

Маршруты задаются **краткой формой** (строка = сеть назначения) или
**полной** (объект с `destination`/`gateway`):

```yaml
# краткая форма — прямой маршрут через tun0
network:
  routes:
    - "10.20.0.0/16"
    - "192.168.10.0/24"

# полная форма — с шлюзом
network:
  routes:
    - destination: "10.20.0.0/16"
      gateway: "10.0.0.1"
```

| Конфигурация | Поведение |
|---|---|
| ключ `routes` отсутствует (`nil`) | **полный туннель**: маршрут по умолчанию через `remote_addr` (весь трафик в VPN); заменяет существующий default-маршрут |
| `routes: []` | **без маршрутов**: VPN только для прямых подключений к VPN-подсети |
| `routes: ["10.20.0.0/16"]` | статические маршруты только в указанные сети |

> Маршруты, конфликтующие с уже существующими (в т.ч. default через eth0),
> **заменяются** маршрутом через туннель — иначе трафик продолжал бы ходить
> мимо VPN.

> **Адреса VPN-серверов всегда исключаются из туннеля**: перед добавлением
> маршрутов клиент создаёт хост-маршрут `/32` (IPv4) или `/128` (IPv6) к
> каждому адресу из `server_addr`/`server_addrs` через **физический**
> интерфейс (интерфейс default-маршрута). Иначе при полном туннеле
> default-маршрут «съедает» трафик к самому серверу и соединение рвётся
> (route loop). Исключаются все адреса: при переключении на резервный его
> трафик тоже должен идти мимо туннеля. Хост-маршрут
> переживает замену default-маршрута (длиннее префикс — приоритетнее).
> Для IPv6 исключение обязательно: маршрут `::/0` в туннель иначе
> разорвал бы соединение с IPv6-сервером.
> Если физический default-маршрут не найден или DNS не разрешился — в логе
> появится warning `cannot exclude server addr from tunnel`, соединение
> продолжится без исключения (риск разрыва при full-tunnel).

#### IPv6 в туннеле и защита от утечки

IPv6 в туннеле включается на сервере парой `network.subnet6` /
`network.gateway6` (например `fd00:88::/64` и `fd00:88::1`). Клиенту
дополнительная настройка не нужна: адрес выдаётся кадром `MsgAssignIP`
вместе с IPv4, а NAT66 (`network.nat`) выпускает IPv6-трафик в интернет.

- IPv6-адрес назначается TUN-интерфейсу клиента; маршрут `::/0` при
  полном туннеле идёт через VPN. Если сервер IPv6 не выдаёт, тот же
  маршрут работает как **защита от утечки**: v6-пакеты уходят в туннель
  и гасятся на сервере (в IPv4-подсети v6-клиентов нет).
- `network.block_ipv6` (по умолчанию `true` при полном туннеле) —
  выключить: `block_ipv6: false` (тогда v6 при отсутствии IPv6 в туннеле
  пойдёт мимо VPN); явное значение применяется при любых маршрутах.
- Без `subnet6` туннель остаётся IPv4-only: IPv6-сайты при активном
  full-tunnel недоступны (соединения зависают до таймаута).

### 10.2. DNS

`network.dns_servers` передаётся клиентам (применяется через хук настройки
интерфейса). Убедитесь, что сервер, раздающий DNS, доступен через туннель,
иначе DNS-запросы будут ходить мимо VPN.

### 10.3. Хуки `post_up` / `post_down` (сервер и клиент)

Выполняются после/до настройки TUN — удобно для дополнительных правил
маршрутизации, DNS-настроек и т.п.:

```yaml
network:
  post_up: "echo 'nameserver 10.0.0.1' > /etc/resolv.conf.vpn"
  post_down: "ip route del default via 10.0.0.1 dev tun0"
```

## 11. Установка как systemd-сервисов

> Альтернативы: запуск сервера в Docker (`make docker-build`, контейнер с
> `--network host`, `/dev/net/tun`, `NET_ADMIN` — см.
> `deploy/docker/README.md`) и в k3s через Helm-чарт
> `deploy/helm/govpn-server` (под с hostNetwork и TUN, публичный
> сертификат от cert-manager, Gateway API в режиме TLS passthrough — см.
> `deploy/helm/govpn-server/README.md`). В обоих случаях форвардинг
> включается на хосте (`deploy/docker/90-vpn.conf`), а не сервером из
> контейнера.

### 11.1. Установка файлов

```bash
make build

sudo install -m 0755 bin/vpn-server /usr/local/bin/vpn-server
sudo install -m 0755 bin/vpn-client /usr/local/bin/vpn-client

# Конфиги и сертификаты
sudo mkdir -p /etc/vpn/certs/clients
sudo install -m 0644 configs/server.yaml /etc/vpn/server.yaml
sudo install -m 0644 configs/client.yaml /etc/vpn/client.yaml
sudo cp certs/ca.crt certs/server.crt certs/server.key /etc/vpn/certs/
sudo cp certs/alice.crt certs/alice.key /etc/vpn/certs/
sudo cp certs/alice.crt /etc/vpn/certs/clients/

# Юниты
sudo install -m 0644 deploy/vpn-server.service /etc/systemd/system/vpn-server.service
sudo install -m 0644 deploy/vpn-client.service /etc/systemd/system/vpn-client.service
sudo systemctl daemon-reload
```

> Поправьте пути в `/etc/vpn/server.yaml` и `/etc/vpn/client.yaml` под свою
> раскладку (в примерах выше — `/etc/vpn/...`).

### 11.2. Запуск

```bash
sudo systemctl enable --now vpn-server
sudo systemctl enable --now vpn-client

sudo systemctl status vpn-server
journalctl -u vpn-server -f
```

Юниты уже содержат `AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW`,
`Restart=on-failure` и переменную `VPN_CONFIG=/etc/vpn/{server,client}.yaml`.

### 11.3. Отключение/удаление

```bash
sudo systemctl disable --now vpn-server
sudo rm /etc/systemd/system/vpn-server.service
sudo systemctl daemon-reload
```

## 12. Эксплуатация

### 12.1. Логи

```bash
journalctl -u vpn-server -f          # сервер
journalctl -u vpn-client -f          # клиент
journalctl -u vpn-server -n 100      # последние записи
```

Уровень — в `logging.level` (для диагностики используйте `debug`).

### 12.2. Наблюдение за подключёнными клиентами

Ключевые события в логе сервера:

```
client connected id=alice ip=10.0.0.2 remote=1.2.3.4:51234
client disconnected ...
client limit reached, rejecting cn=bob
```

Список активных соединений: `ss -tnp | grep :443`.

### 12.3. Обновление версии

```bash
cd vpn && git pull && make build
sudo systemctl stop vpn-server
sudo install -m 0755 bin/vpn-server /usr/local/bin/vpn-server
sudo systemctl start vpn-server
```

### 12.4. Ротация сертификатов (важно!)

Сроки действия: **CA — 1 год** (`crypto.DefaultCAValidity`), серверные
листовые сертификаты — **24 часа** (`crypto.DefaultLeafValidity`),
клиентские — **30 дней** (`crypto.DefaultClientLeafValidity`). Короткий
серверный лист ограничивает ущерб, а длинный клиентский позволяет клиенту
не подключаться месяц (отпуск, выключенный ноутбук). Ротация
автоматизирована и **не требует перезапуска сервисов**: сервер продлевает
сертификаты по сроку и рассылает новые листы подключённым клиентам по
управляющим кадрам внутри защищённого mTLS-соединения (`cert_push`),
клиенты применяют их атомарно и переподключаются.

Конфигурация сервера (`configs/server.yaml`, секция `server:`):

```yaml
server:
  ca_key_file: "certs/ca.key"          # ключ CA — для выпуска листовых при ротации
  cert_push: true                      # доставка новых сертификатов клиентам
  cert_watch_interval: "10m"           # авто-продление: проверка файлов и сроков
  leaf_validity: "24h"                 # срок серверного листа (по умолчанию 24ч)
  client_leaf_validity: "720h"         # срок клиентского листа (по умолчанию 30д)
```

`leaf_validity` задаёт срок **только серверного** листа. Срок клиентских
листов задаётся отдельно (`client_leaf_validity`) и не наследуется от
`leaf_validity`: иначе клиент, офлайн дольше суток, не смог бы подключиться.
Меньший срок уменьшает окно компрометации ключа, но увеличивает риск
«протухшего» офлайн-клиента.

Механизм:

- **Самопродление по сроку (по умолчанию).** Пока включён
  `cert_watch_interval` (по умолчанию 10m) и задан `ca_key_file`, сервер
  на каждом тике проверяет срок листовых: когда до истечения остаётся
  треть срока (`leaf_validity` для серверного, `client_leaf_validity` для
  клиентских; для 24ч — примерно через 16ч работы), он
  перевыпускает собственный `server.crt`/`server.key` от текущего CA с
  прежними CN/SAN и рассылает новые листы подключённым клиентам. Внешний
  cron/таймер для этого **не нужен**: сервер пишет файлы сам (temp +
  fsync + rename) и продолжает работать без перезапуска.
- Клиенту, который подключился с сертификатом, срок которого подходит к
  концу (например, после долгого офлайна), сервер сразу выдаёт новый лист
  по `MsgCertUpdate`, не дожидаясь следующего тика.
- Сервер через `cert_watch_interval` следит и за mtime файлов `ca.crt` /
  `server.crt`; при изменении (или по `SIGUSR1`, или через
  `srv.Rotate()`/`srv.ReloadCerts()`) перечитывает **серверный
  сертификат, CA и CRL** — без перезапуска процесса. Это работает
  и без `cert_push`/`ca_key_file` (нужен только `cert_file`/`key_file`/
  `ca_file` в конфиге).
- При включённом `cert_push` ротация дополнительно выпускает каждому
  подключённому клиенту новый листовой сертификат от текущего CA.
- Новые сертификаты (CA + лист + ключ) рассылаются управляющими кадрами
  `MsgCertUpdate`; клиент валидирует их (подпись листа новым CA, срок
  действия, порядковый номер `iter` против устаревших кадров) и пишет
  атомарно (temp + fsync + rename), затем подтверждает `MsgCertAck`.
- Через 2 секунды сервер шлёт `MsgReconnect`; клиент переподключается с
  новыми сертификатами. Пакетный обмен продолжается без потерь.
- `VerifyPeerCertificate` клиента и `ClientCAs` сервера берутся из
  текущего CA хранилища — после смены `ca.crt` обе стороны доверяют
  новому CA без перезапуска.

Ограничение: клиент, который был офлайн дольше `client_leaf_validity`
(по умолчанию 30 дней), не пройдёт handshake с истёкшим сертификатом и не
сможет получить новый по сети. Таким клиентам нужен ручной перевыпуск
(`scripts/genclient`) либо увеличенный `client_leaf_validity`; штатный
клиент переподключается автоматически и получает новый лист при каждом
возврате в пределах срока.

При обновлении со старой версии уже выданные клиентские листы живут 24ч:
клиенты, не подключавшиеся дольше суток, один раз перевыпускаются вручную
(дальше сервер выдаёт им 30-дневные листы автоматически).

**Ротация только серверного сертификата** (например, смена SAN) без
перезапуска и без `cert_push`:

```bash
# перевыпускаем server.crt/server.key от текущего CA (scripts/genserver)
sudo kill -USR1 $(systemctl show -p MainPID --value vpn-server)
# либо положиться на cert_watch_interval — сервер подхватит сам
```

Полная ручная ротация CA (раз в год, с перевыпуском server.crt):

```bash
make certs        # перевыпускает CA (1 год) + server + клиентские листы
# скопировать новые ca.crt/server.crt/server.key на сервер, затем:
sudo kill -USR1 $(systemctl show -p MainPID --value vpn-server)  # сервер перечитает без рестарта
# при cert_push клиентские листы разойдутся автоматически; иначе —
# обновить листы на клиентах вручную (scripts/genclient + доставка)
```

Ротация листовых вручную (не обязательно — сервер продлевает их сам по
сроку; вариант, если нужен внешний контроль времени):

```bash
# /etc/systemd/system/vpn-renew.service
[Unit]
Description=Renew VPN leaf certificates

[Service]
Type=oneshot
WorkingDirectory=/opt/vpn
ExecStart=/usr/bin/make certs
ExecStart=/usr/bin/cp certs/ca.crt certs/ca.key certs/server.crt certs/server.key /etc/vpn/certs/
ExecStart=/usr/bin/kill -USR1 $(systemctl show -p MainPID --value vpn-server)
```

```bash
# /etc/systemd/system/vpn-renew.timer
[Unit]
Description=Renew VPN leaf certificates daily

[Timer]
OnCalendar=*-*-* 03:00:00
Persistent=true

[Install]
WantedBy=timers.target
```

```bash
sudo systemctl enable --now vpn-renew.timer
```

При перевыпуске **CA** (раз в год) обязательно обновляйте и
`server.crt`/`server.key` — клиенты доверяют новому CA, но сервер должен
предъявлять сертификат, подписанный им. Листовые сертификаты клиентов
при ротации CA перевыпускаются автоматически через `cert_push`.

### 12.5. Бэкап и восстановление

Минимальный набор для восстановления:

- `ca.key` + `ca.crt` (иначе нельзя выпускать/проверять сертификаты);
- `crl.json` (список отозванных);
- конфиги `/etc/vpn/*.yaml`.

Восстановление: положить файлы на место, перевыпустить клиентские/серверные
сертификаты при необходимости, `sudo systemctl restart vpn-server`.

### 12.6. Клиент под Windows

Клиент собирается для **Windows 10 2004+** (x64/ARM64) и использует драйвер
**Wintun** вместо `/dev/net/tun`; адрес/MTU/маршруты настраиваются через
`netsh`/`route`.

#### Установка через MSI (служба) — рекомендуется

Клиент ставится установщиком и работает как служба `govpn-client`
(LocalSystem, автозапуск). Соединение служба не поднимает: оно
устанавливается только командой **Connect** из tray.

```powershell
# Сборка MSI (Go, PowerShell, WiX 5; wintun.dll скачается сам):
dotnet tool install --global wix --version 5.0.2   # один раз
make installer-windows VERSION=1.0.0
# -> bin\govpn-client-setup-1.0.0-x64.msi

# Если make на Windows-хосте нет — напрямую:
pwsh -File deploy/windows/build-installer.ps1 -Version 1.0.0
```

Подробности сборки и раскладки файлов — `deploy/windows/README.md`.

После установки:

1. В `C:\ProgramData\govpn` скопировать `client-sample.yaml` в
   `client.yaml` и вписать адрес сервера и параметры сети.
2. Заменить образцы сертификатов настоящими: `certs\ca.crt`,
   `certs\client.crt`, `certs\client.key` (mTLS).
3. Нажать **Connect** в tray: служба читает конфиг при первой команде
   подключения, перезапуск не нужен.

Установщик создаёт: `C:\Program Files\govpn\{vpn-client.exe,
vpn-tray.exe, wintun.dll}`, каталог `C:\ProgramData\govpn` (образцы, лог),
службу, ярлык в меню Пуск и ярлык автозапуска tray для всех пользователей.

- **Обновление** — запустить MSI новой версии: старая версия снимается до
  установки новой, `C:\ProgramData\govpn` сохраняется.
- **Удаление** — «Приложения и возможности»: служба останавливается и
  удаляется вместе с `C:\ProgramData\govpn` (конфиг, сертификаты, логи).
- Команды connect/disconnect доступны всем локальным и RDP-пользователям;
  остановить службу может только администратор (`sc stop govpn-client`).
- Лог службы — `C:\ProgramData\govpn\log\vpn-client.log` (ротация по
  10 МБ). Замена конфига или сертификатов у подключённого клиента
  применяется после перезапуска службы.

#### Портативный режим (без установки)

```bash
# Кросс-сборка с Linux (без CGO):
make build-client-windows            # -> bin/vpn-client.exe
make build-tray-windows              # -> bin/vpn-tray.exe
make wintun-dll                      # официальный wintun.dll (0.14.1) -> bin/
```

На Windows-машину скопировать:

- `vpn-client.exe`, `vpn-tray.exe` и `wintun.dll` — **рядом друг с
  другом** (драйвер загружается из каталога исполняемого файла);
- `configs/client.yaml`;
- сертификаты: `ca.crt`, `client.crt`, `client.key`.

Создание Wintun-адаптера и команды `netsh` требуют прав администратора —
запускайте tray из консоли «от имени Администратора»: он сам запустит
`vpn-client.exe -ipc` рядом с собой. Конфиг задаётся флагом
`-config <path>` у tray (он передаётся демону) или переменной `VPN_CONFIG`
(по умолчанию `configs/client.yaml`). Остановка — **Exit** в tray.

#### Что происходит при запуске

В режиме службы процесс стартует в ожидании: IPC-канал поднимается сразу
(служба отвечает tray), а Wintun-адаптер и маршруты создаются только при
первой команде **Connect**. В портативном режиме клиент подключается сразу
после старта и создаёт адаптер при этом же подключении. Далее:

1. Создаётся Wintun-адаптер (фиксированное имя `vpn`; Wintun допускает
   несколько адаптеров с одним именем — коллизий нет); при повторном
   запуске существующий адаптер переиспользуется.
2. Через `netsh` назначаются адрес `client.local_addr`, MTU и метрика
   интерфейса (5) — туннельные маршруты получают приоритет над маршрутом
   по умолчанию физического адаптера.
3. Адреса VPN-серверов (`server_addr` и все `server_addrs`) исключаются из
   туннеля: по хост-маршруту `/32` (IPv4) или `/128` (IPv6) на каждый адрес
   через **физический** интерфейс
   (`netsh interface ipv4 show route` / `Get-NetRoute -AddressFamily IPv6`
   → `route add ... IF <физический idx>`). Без этого full-tunnel «съедал» бы
   трафик к самому серверу (route loop), а при переключении на резервный
   сервер соединение рвалось бы сразу.
4. IPv6: при полном туннеле маршрут `::/0` идёт через туннельный интерфейс
   (`netsh interface ipv6 add route prefix=::/0 interface=<idx> metric=5`).
   Если сервер выдал IPv6-адрес (`network.subnet6`), это IPv6 через VPN;
   если нет — защита от утечки (v6 гасится на сервере).
5. Маршруты из `network.routes` добавляются через `route add`; если маршрут
   уже существует — `route change` (аналог `RouteReplace`). Полный туннель —
   это default-маршрут `0.0.0.0/0` через шлюз.
6. Хук `network.post_up` выполняется через `cmd.exe` (переменная `%COMSPEC%`).
7. При завершении адаптер удаляется — адрес и маршруты очищаются
   автоматически (аналог `post_down`).

Ротация сертификатов (`cert_push`, шаг 12.4) работает на Windows так же,
как на Linux.

#### Устранение неполадок

| Симптом | Причина | Решение |
|---|---|---|
| Ошибка загрузки Wintun при старте | `wintun.dll` не найден | положить `wintun.dll` рядом с `vpn-client.exe` |
| `Access is denied` при создании адаптера | запуск не от администратора | запустить консоль «от имени Администратора» |
| Нет доступа в интернет, пакеты не ходят | туннельные маршруты проигрывают по метрике | проверить `route print -4` — VPN-маршруты должны иметь метрику ниже остальных |
| Full-tunnel: соединение рвётся сразу после старта | нет физического default-маршрута — хост-маршрут для адреса сервера не создан (в логе `cannot exclude server addr from tunnel`) | проверить `netsh interface ipv4 show route` — нужен default `0.0.0.0/0` через физический интерфейс |
| IPv6-сайты недоступны при активном VPN | сервер не выдаёт IPv6 (`network.subnet6` не задан) — маршрут `::/0` в туннель работает как защита от утечки | включить IPv6 на сервере (`subnet6`/`gateway6` + `nat`) или `network.block_ipv6: false` (v6 пойдёт мимо VPN) |
| `interface "tun0" not found` | Wintun-адаптер не создан (ошибка была в логах запуска) | проверить лог; имя адаптера в `route print` / `netsh interface ipv4 show interfaces` |
| Служба `govpn-client` не стартует (код 1053/утечка прав) | имя канала занято портативным `vpn-client.exe` | завершить портативный клиент и запустить службу снова |
| tray показывает `Status: Service stopped` | службу остановил администратор | `sc start govpn-client` (или перезагрузка) |
| **Connect** возвращает ошибку про `client.yaml` | конфиг не создан из образца | скопировать `client-sample.yaml` в `client.yaml` и нажать Connect снова |
| Ошибка TLS/сертификатов после установки | в `certs\` остались образцы `*-sample.*` | заменить их настоящими `ca.crt`/`client.crt`/`client.key` и перезапустить службу |

#### Windows-сервис

Служба ставится, обновляется и удаляется установщиком (см. выше); вручную
её можно зарегистрировать так (поведение то же, но без обновления и
чистого удаления):

```bat
sc create govpn-client binPath= "C:\Program Files\govpn\vpn-client.exe service" ^
   start= auto obj= LocalSystem
sc start govpn-client
```

## 13. Чек-лист после установки

- [ ] `/dev/net/tun` существует, `ip tuntap` открывается
- [ ] Сервер в логе: `listening on :443`, `NAT enabled` (если настроен)
- [ ] Клиент в логе: `client connected id=<cn> ip=10.0.0.x`
- [ ] `ping -I tun0 10.0.0.1` — 0% потерь
- [ ] `ping -I tun0 8.8.8.8` — интернет через VPN (при NAT)
- [ ] `curl --interface tun0 https://example.com` — работает
- [ ] Сервис `vpn-server` активен после перезагрузки (`enable`)
- [ ] Сертификаты продлеваются сами (лог `server certificate auto-renewed`,
      `certificates pushed`); внешний таймер нужен только при своей политике

## 14. Тестирование проекта

```bash
make check              # gofmt + go vet + go test -race
go test ./... -count=1 -race
bash e2e/run-e2e-docker.sh    # сквозной тест в Docker (ping в обе стороны + iperf3 throughput)
```

Интеграционные и нагрузочные сценарии — `internal/integration/`
(`TestClientServerPacketFlow` на TCP, QUIC и `dual`↔`auto`,
`TestAutoClientFallsBackToTCP`, `TestMTLSRejectsUnknownCertificate`,
`TestLoadManyClients` — 120 клиентов на обоих транспортах,
`TestCertRotation` — полный цикл ротации: доставка по кадрам,
применение клиентом и переподключение без потери пакетов;
`TestAutoRenewClientCertBeforeExpiry` — самопродление листа по сроку
без внешнего cron).

Docker E2E дополнительно измеряет пропускную способность туннеля
**iperf3**-ом в обоих направлениях (сервер → клиент и клиент → сервер,
по 5 секунд): трафик идёт внутри VPN (`TUN → QUIC/TLS → TUN`), итог
выводится в `Mbits/sec`. Для ручного замера после поднятия пары
контейнеров: `docker exec vpn-server iperf3 -c 10.0.0.2 -t 10`.

## 15. Рекомендации по безопасности

1. **Закрывайте порты сервера файрволом**: только клиентские IP и нужные
   порты. В режиме `dual` VPN-порт (443) должен быть открыт и на TCP, и на
   UDP; `ssh` и т.п. — только из VPN-подсети.
2. **`ca.key` не должен попадать на клиентские машины.** Автоматическое
   продление и `cert_push` требуют `ca_key_file` на сервере (см. шаг 12.4):
   храните его только для root с правами `0600`, не коммитьте в репозиторий
   и не включайте в образы; резервная копия — только в защищённом месте
   (см. 12.5). Если политика запрещает держать ключ CA на сервере —
   отключите `cert_push` и продлевайте листы вручную/внешним таймером вне
   сервера.
3. **Не кладите `client.key` клиента в каталог `client_cert_dir`** —
   туда идут только публичные `.crt`.
4. **Используйте `firewall_deny`** для защиты внутренних подсетей от
   VPN-клиентов.
5. **Листовые сертификаты продлеваются автоматически** по сроку
   (шаг 12.4): серверные (24 часа) и клиентские (30 дней), пока на сервере
   есть `ca_key_file`; внешний таймер нужен, только если ключ CA на сервере
   не хранится или требуется своя политика времени;
   **CA (1 год)** — раз в год перевыпускайте и обновляйте `server.crt`
   на сервере. Следите, чтобы timer не пропускал срабатывания
   (`Persistent=true`).
6. **Логи**: при `logging.format: json` удобнее централизованный сбор.
