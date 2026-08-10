# Troubleshooting

Справочник по типовым проблемам VPN-сервера/клиента, их симптомам и решениям.

## 1. Клиент не может подключиться

| Симптом в логе сервера | Причина | Решение |
|---|---|---|
| `TLS handshake failed ... certificate required` | Клиентский сертификат не подписан вашим CA | Проверить цепочку: `openssl verify -CAfile ca.crt client.crt`; перевыпустить через `scripts/genclient` |
| `no client certificate presented` | Клиент не передал сертификат (tls.Config без `Certificates`) | Убедиться, что у клиента заданы `cert_file`/`key_file` |
| `authentication failed ... not in CA` | Сертификат от другого CA | Использовать единый CA для сервера и клиентов |
| `authentication failed ... revoked` | Сертификат отозван | Выпустить новый: `scripts/genclient -name <user>` |
| `client limit reached, rejecting` | Достигнут `server.max_clients` | Увеличить лимит или сократить число клиентов |
| (нет лога) соединение закрывается на 30-й секунде | `handshakeTimeout`; клиент не завершил TLS handshake | Проверить доступность порта: `nc -vz <server> <port>`; файрвол на сервере |

Подключение не через `tls.Dial`, а голым TCP-клиентом → `rejecting non-TLS connection`.

**QUIC/UDP:**

- Клиент в режиме `auto` долго висит перед подключением — вероятно, UDP до
  сервера режется файрволом, и клиент ждёт `dial_timeout` (по умолчанию 10s)
  перед переключением на TCP. Проверить: `nc -u -vz <server> <port>`;
  открыть UDP-порт; либо задать `client.transport: "tcp"`.
- Клиент `quic` не подключается, а `auto` подключается только по TCP — сервер
  не слушает UDP (режим `tcp`) или UDP-порт закрыт. Проверить
  `server.transport` и файрвол.
- Сервер `dual`: в логе должна быть строка вида
  `server listening transport=dual addr=:443`. Если сервер слушает только
  один транспорт (transport=tcp/quic) — проверьте `server.transport`.

## 2. Соединение есть, но пакеты не ходят

- **Клиент → сервер, но нет ответа из интернета**: на сервере не включён NAT.
  В логе сервера должно быть `NAT enabled for VPN subnet`. Если вместо этого
  `NAT enabled in config but could not be applied` — нет прав на `iptables`
  или отсутствует netfilter (например, Docker-контейнер без `NET_ADMIN`).
  Решение: запускать сервер с root/CAP_NET_ADMIN, проверить `iptables -t nat -L`.
- **Пакеты есть в обе стороны, но приложение не работает**: не настроены
  маршруты/DNS у клиента. Проверить:
  `ip route` (должен быть маршрут через `tun0`) и `network.dns_servers`.
- **Только внутрисетевое общение**: `firewall_deny` блокирует нужные сети —
  сузить список или убрать.
- **Full-tunnel: соединение рвётся сразу после подключения (route loop)**:
  default-маршрут через туннель «съедает» трафик к самому VPN-серверу.
  Клиент исключает `server_addr` хост-маршрутом `/32` через физический
  интерфейс автоматически; если в логе появилось
  `cannot exclude server addr from tunnel` — исключение не создалось.
  Проверить: `ip route` — должен быть хост-маршрут `<ip сервера> via <шлюз>`
  через физический интерфейс, а не через `tun0`; у системы должен
  существовать физический default-маршрут до запуска клиента.
- **IPv6 уходит мимо VPN**: туннель IPv4-only — по умолчанию при полном
  туннеле клиент блокирует исходящий v6 маршрутом `::/0` через туннель
  (гасится на сервере). Если v6 «протекает» — проверьте, что
  `block_ipv6` не выключен и что full-tunnel активен
  (`ip -6 route` — маршрут `::/0` должен идти через `tun0`).
  Следствие блокировки: IPv6-сайты недоступны, пока VPN активен.
- **Клиенты не видят друг друга**: убедиться, что оба в одной подсети
  (`network.subnet`) и что их IP не совпадают (пул выдаёт уникальные адреса).

## 3. Проблемы с TUN-устройством

| Ошибка | Причина | Решение |
|---|---|---|
| `no such device` / `cannot create TUN` | `/dev/net/tun` не создан | `mkdir -p /dev/net/tun && mknod /dev/net/tun c 10 200` (в контейнере — пробросить `--device /dev/net/tun`) |
| `operation not permitted` | Нет `CAP_NET_ADMIN` | Запускать от root или добавить capability (`deploy/*.service` уже содержат `AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW`) |
| `invalid MTU` | MTU вне диапазона 576–65535 | Проверить `tun.mtu` |

Диагностика: `ip link show <dev>` (должен быть `UP`), `ip addr show <dev>`.

## 4. Сжатие ведёт себя странно

- Флаг сжатия ставится только если сжатые данные короче исходных;
  `Decompress` получает размер из потока LZ4. Если вы видите повреждённые
  пакеты после обновления — несовместимость версий протокола между
  сервером и клиентом: обновлять обе стороны вместе.
- Keep-alive: соединение закрывается по `KeepAliveTimeout` (по умолчанию 30s)
  без кадров. Если клиент за NAT с истёкшим keep-alive — увеличить
  `KeepAliveInterval` на клиенте или исключить устройство из сна.

## 5. Производительность

- **Высокая нагрузка на CPU**: LZ4-сжатие по умолчанию включено (конфиденциальность
  и целостность обеспечивает TLS 1.3/QUIC, не CPU-дорогое шифрование кадров).
  Для метрик: `top -p <pid>`; при необходимости отключить сжатие на стороне
  клиента (`protocol` опции).
- **Пропускная способность**: узкое место обычно TUN-интерфейс и
  single-threaded `sendLoop` на соединение. Замер: `iperf3` через туннель.
- **120+ одновременных клиентов**: эталонный сценарий
  `internal/integration/load_test.go` (`TestLoadManyClients`).

## 6. Сертификаты и отзыв

- Отзыв: `scripts/revoke -serial <SERIAL>` (обновляет CRL; сервер перечитывает
  его при аутентификации). Проверка: `openssl crl -in crl.json -noout -text`.
- Сервер и клиент должны доверять одному CA. Если сертификат сервера
  выпущен другим CA — клиент получит `certificate signed by unknown authority`.
- Срок действия: CA — 1 год, листовые сертификаты — 24 часа (см. `pkg/crypto`).
  Ротация листовых автоматизирована (`cert_push` в конфиге сервера, см.
  `docs/INSTALL.md` раздел 12.4): сервер рассылает новые сертификаты
  подключённым клиентам, перезапуск не требуется.
- Ротация **серверного** сертификата и CA не зависит от `cert_push`: после
  замены `server.crt`/`server.key`/`ca.crt` на диске отправьте серверу
  `SIGUSR1` (или дождитесь авто-ротации при `cert_watch_interval` > 0) —
  store и `auth.ReloadCA()` обновятся без перезапуска процесса.

## 7. Логирование

- Формат — slog (text). Включить уровень DEBUG для диагностики:
  `logging.level: debug` (см. `configs/server.yaml`).
- Полезные сообщения сервера: `client connected (id, ip)`,
  `client disconnected`, `NAT enabled`, `firewall rules applied`.

## 8. Полезные команды

```bash
# Живой трафик на туннеле
tcpdump -i tun0 -n

# Проверить mTLS-конфигурацию (handshake без VPN-протокола)
openssl s_client -connect <server>:<port> -cert client.crt -key client.key -CAfile ca.crt

# Пинг изнутри VPN
ping -I 10.0.0.2 10.0.0.1

# Состояние NAT
iptables -t nat -L -n -v; sysctl net.ipv4.ip_forward
```
