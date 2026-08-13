# HAProxy: проброс трафика в VPN-туннель

Публикация сервиса, доступного только внутри VPN-туннеля, наружу через HAProxy
(L4, чистый TCP-проброс без терминации TLS). HAProxy ставится на машину
**VPN-сервера**.

```
внешний клиент ──> HAProxy :8080 ──> tun0 (10.0.0.1) ──> VPN-туннель ──> сервис
                                   (source 10.0.0.1)              (10.0.0.2:8080)
```

## Установка

```bash
apt install haproxy
cp deploy/haproxy/haproxy.cfg.example /etc/haproxy/haproxy.cfg
# отредактировать: внешний порт, адрес сервиса за туннелем
vim /etc/haproxy/haproxy.cfg
haproxy -c -f /etc/haproxy/haproxy.cfg    # проверка конфига
systemctl restart haproxy
systemctl enable haproxy
```

## Логи

HAProxy пишет во `/var/log/haproxy.log` только если rsyslog слушает
`/dev/log` на уровне info:

```bash
cat > /etc/rsyslog.d/49-haproxy.conf <<'EOF'
$AddUnixListenSocket /var/lib/haproxy/dev/log
local0.*  /var/log/haproxy.log
EOF
systemctl restart rsyslog
```

## Проверка

```bash
# с внешней машины:
curl -v http://<внешний_ip>:8080/
# или TCP-соединение:
nc -vz <внешний_ip> 8080

# на VPN-сервере: соединение уходит через tun0:
ss -tnp | grep haproxy
ip route get 10.0.0.2        # маршрут через tun0, source 10.0.0.1
```

## Как это работает

Ключевой параметр — `source 10.0.0.1` в строке `server` бэкенда. Он заставляет
HAProxy исходить из адреса VPN-сервера в туннеле, поэтому:

1. пакеты уходят через `tun0`, а не через default route в интернет;
2. сервис за туннелем отвечает на `10.0.0.1` — адрес, который проходит
   анти-спуфинг vpn-client (клиент принимает пакеты только от выданных
   адресов пула).

## Сервис в LAN клиента

Если сервис живёт не на самом роутере-клиенте (10.0.0.2), а в его LAN
(например `192.168.1.100:8080`), то на роутере нужен DNAT: трафик, пришедший
из туннеля на 10.0.0.2, должен перенаправляться на `192.168.1.100`, иначе
сервис ответит с адреса LAN напрямую (мимо туннеля) и соединение не сложится.

OpenWrt (`/etc/config/firewall`, секция `redirect`):

```
config redirect
	option name 'vpn-service'
	option src 'vpn'            # зона туннеля (tun+)
	option src_dport '8080'
	option dest 'lan'
	option dest_ip '192.168.1.100'
	option dest_port '8080'
	option target 'DNAT'
```

После этого backend в `haproxy.cfg` указывает на `10.0.0.2:8080`, а не на
LAN-адрес.

## Ограничения

- **L4 без терминации**: TLS/сертификаты за HAProxy невидимы — HAProxy
  прозрачен для протокола; для HTTPS-публикации с собственным сертификатом
  нужен `mode http` + `option ssl-hello-chk` (отдельная конфигурация).
- **Через туннель не быстрее туннеля**: пропускная способность ограничена
  mTU туннеля (1400) и CPU AR9331 на клиенте.
- Анти-спуфинг клиента требует, чтобы source-адрес пакетов из туннеля был
  выданным клиенту адресом — не меняйте `10.0.0.1` без понимания последствий.
- Для нескольких сервисов — несколько frontend/backend пар (пример в
  `haproxy.cfg.example`).

## Связанные файлы

- `deploy/haproxy/haproxy.cfg.example` — конфиг
- `docs/architecture.md` — архитектура туннеля, пул адресов
- `deploy/openwrt/` — клиентская часть (роутер TL-MR3020 v1)
