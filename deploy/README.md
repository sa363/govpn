# Systemd unit файлы

Юниты для запуска VPN-сервера и клиента как systemd-сервисов.
Для запуска сервера в Docker см. [docker/README.md](docker/README.md),
в k3s — [helm/govpn-server/README.md](helm/govpn-server/README.md).

## Установка

```bash
# Собрать бинарники
make build

# Установить бинарники и конфиги
sudo install -m 0755 bin/vpn-server /usr/local/bin/vpn-server
sudo install -m 0755 bin/vpn-client /usr/local/bin/vpn-client
sudo install -m 0644 configs/server.yaml /etc/vpn/server.yaml
sudo install -m 0644 configs/client.yaml /etc/vpn/client.yaml

# Установить юниты
sudo install -m 0644 deploy/vpn-server.service /etc/systemd/system/vpn-server.service
sudo install -m 0644 deploy/vpn-client.service /etc/systemd/system/vpn-client.service
sudo systemctl daemon-reload
```

## Запуск

```bash
sudo systemctl enable --now vpn-server
sudo systemctl status vpn-server
journalctl -u vpn-server -f
```

## Требования

- Для создания TUN-интерфейса требуется `/dev/net/tun` на хосте:

```bash
sudo mkdir -p /dev/net
sudo mknod /dev/net/tun c 10 200
sudo chmod 600 /dev/net/tun
```

- При `network.nat: true` серверу также нужны права на `iptables`
  (юнит уже выдаёт `CAP_NET_ADMIN`, `CAP_NET_RAW`).
- Путь к конфигу задаётся через `Environment=VPN_CONFIG`; при необходимости
  правьте его под свою раскладку файлов.

## Отключение

```bash
sudo systemctl disable --now vpn-server
```
