# govpn-server в k3s (Helm)

Чарт запускает VPN-сервер в k3s: под с `hostNetwork`, TUN и `NET_ADMIN`,
публичный TLS-сертификат от cert-manager (ACME), маршрутизация через
Gateway API (HAProxy Unified Gateway, режим **TLS passthrough**).

TLS на шлюзе **не терминируется**: клиентский сертификат и mTLS проверяет
сам VPN-сервер, шлюз видит только SNI.

## Требования

1. **k3s** с Gateway API (CRD `gateway.networking.k8s.io`), HAProxy
   Unified Gateway (`GatewayClass haproxy`) и **cert-manager** с
   `ClusterIssuer` (по умолчанию `letsencrypt-prod`).
2. **Gateway с passthrough-листенером** на 443 (если HUG умеет смешивать
   режимы). HTTPS-листенер (mode `Terminate`) для того же домена не
   подходит — он оборвал бы mTLS. Если на 443 уже есть HTTPS-листенеры
   других Gateway, HUG 1.1.2 их не смешает (см. «Особенности окружения
   vdska»); тогда `gateway.enabled: false`, а маршрут по SNI настраивается
   в системном HAProxy. Пример замены листенера `https` в существующем
   `main-gateway`:

   ```bash
   kubectl -n default patch gateway main-gateway --type=json -p '[
     {"op":"remove","path":"/spec/listeners/1/tls/certificateRefs"},
     {"op":"replace","path":"/spec/listeners/1/protocol","value":"TLS"},
     {"op":"replace","path":"/spec/listeners/1/tls/mode","value":"Passthrough"}
   ]'
   ```

   До патча сохраните копию: `kubectl -n default get gateway main-gateway -o yaml > main-gateway.backup.yaml`.
   HTTP-листенер (порт 80) не трогаем — через него cert-manager решает
   ACME HTTP-01.
3. **DNS**: A/AAAA домена (`gateway.hostname`) указывают на узлы кластера.
4. **Форвардинг на хосте** (под не может писать `/proc/sys`):

   ```bash
   cp deploy/docker/90-vpn.conf /etc/sysctl.d/90-vpn.conf   # поправьте интерфейс
   sysctl --system
   ```

5. **Приватный CA для клиентов** — Secret с `ca.crt` и `ca.key`:

   ```bash
   kubectl -n default create secret generic govpn-pki \
     --from-file=ca.crt=/etc/vpn/certs/ca.crt \
     --from-file=ca.key=/etc/vpn/certs/ca.key
   ```

## Сборка и импорт образа

Образ собирается из корня репозитория (Dockerfile — `deploy/docker/Dockerfile`)
и импортируется в containerd k3s на узле, где будет работать под:

```bash
docker build -f deploy/docker/Dockerfile -t govpn-server:1.0.0 .
docker save govpn-server:1.0.0 | k3s ctr images import -
```

`image.pullPolicy: IfNotPresent` — после пересборки обновите тег (например
`1.0.1`), иначе kubelet возьмёт старый образ.

Для стенда vdska образ берётся готовый из GHCR (`ghcr.io/sa363/govpn-server:<версия>`,
публикуется релизным workflow) — импорт не нужен, достаточно обновить тег.

## Установка

```bash
helm upgrade --install govpn deploy/helm/govpn-server -n default \
  -f deploy/helm/govpn-server/values.vdska.yaml
```

Ключевые значения (см. `values.yaml`):

| Значение | Описание |
|---|---|
| `image.repository/tag` | образ сервера |
| `pki.existingSecret` | Secret с `ca.crt`/`ca.key` (клиентские сертификаты) |
| `tls.secretName` | Secret типа `kubernetes.io/tls` с публичным сертификатом (создаёт cert-manager) |
| `certificate.create` | создать `Certificate` для домена (иначе Secret должен существовать) |
| `certificate.http01ParentRef` | Gateway, через который решается ACME HTTP-01 (порт 80) |
| `gateway.parentRef` | Gateway + `sectionName` passthrough-листенера |
| `gateway.hostname` | домен (`v1.kurtc.ru`) |
| `network.*` | подсети, NAT, `nat_interface`, `firewall_deny` |
| `server.listenAddr` | порт внутри пода/на хосте (9444; наружу — 443 через шлюз) |

## Проверка

```bash
kubectl -n default get pods -l app.kubernetes.io/name=govpn-server
kubectl -n default logs -l app.kubernetes.io/name=govpn-server --tail=30
kubectl -n default get certificate govpn-govpn-server-tls
kubectl -n default get tlsroute
```В логе: `NAT enabled`, `NAT66 enabled`, `server listening`, `SSL VPN server
started`. Снаружи:

```bash
openssl s_client -connect v1.kurtc.ru:443 -servername v1.kurtc.ru \
  -alpn h2 </dev/null 2>&1 | grep -E 'subject=|ALPN|Verify return'
```

Должны быть публичная цепочка Let's Encrypt, `ALPN protocol: h2` и
`Verify return code: 0`.

Клиент: `server_addr: "v1.kurtc.ru:443"`, `tls.server_ca: "system"`,
`tls.fingerprint: "chrome"` (uTLS работает только по TCP).

## Особенности окружения vdska

**HUG 1.1.2 не умеет смешивать режимы на одном порту.** Если добавить в
Gateway листенер `protocol: TLS` (`tls.mode: Passthrough`) на 443 рядом с
HTTPS/Terminate листенерами других Gateway (food.kurtc.ru, tm.kurtc.ru),
все остальные Gateway становятся `NotProgrammed` с сообщением
`All listeners are conflicting`. Поэтому на этом стенде:

- `gateway.enabled: false` — TLSRoute не создаётся;
- 443 для v1.kurtc.ru маршрутизирует системный HAProxy
  (`/etc/haproxy/haproxy.cfg`), который уже слушает `[::]:443`:

  ```
  # frontend tcp (перед use_backend hysteria)
  use_backend govpn if { req.ssl_sni -i v1.kurtc.ru }
  ...
  backend govpn
      mode tcp
      server govpn1 127.0.0.1:9444
  ```

  После правки: `haproxy -c -f /etc/haproxy/haproxy.cfg && systemctl reload haproxy`.
  Бэкап исходного конфига — `/root/haproxy.cfg.backup`.
- Сертификат по-прежнему выпускает cert-manager (`Certificate` в чарте,
  HTTP-01 через `main-gateway` :80) и монтирует в под.

На кластере с одним Gateway на 443 (или без HTTPS-листенеров на этом порту)
можно включить `gateway.enabled: true` и использовать TLSRoute — чарт
поддерживает оба варианта.

### QUIC (UDP/443)

HUG 1.1.2 не поддерживает UDP-листенеры и UDPRoute (`All listeners have
unsupported protocols`), а системный HAProxy 2.4 в Ubuntu 22.04 собран без
`mode udp`. Поэтому внешний `443/udp` заворачивается на VPN-сервер
(`hostNetwork`, `9444/udp`) средствами ядра:

```bash
sudo install -m 0644 deploy/govpn-udp443.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now govpn-udp443
```

Юнит ставит `iptables`/`ip6tables`-правило `REDIRECT --to-ports 9444` для
UDP/443 и снимает его при остановке (идемпотентно, переживает перезагрузку).
Клиент после этого может использовать `transport: "quic"` или `"auto"`;
в `auto` QUIC пробуется первым, а `tls.fingerprint` (uTLS) применяется
только к TCP-fallback.

## Обновление сертификата

cert-manager продлевает `Certificate` и обновляет Secret; kubelet
подкладывает новые файлы в под, сервер перечитывает их по
`cert_watch_interval` (10 минут). Рестарт не нужен. `cert_auto_renew`
в конфиге принудительно `false` — иначе сервер перевыпустил бы
сертификат от приватного CA.

## Ограничения

- Один под на узел: `hostNetwork`, TUN и NAT. Реплики не масштабируются.
- Через Gateway идёт только **TCP (TLS)**. QUIC/UDP на 9444 в шлюз не
  заведён — либо используйте `transport: tcp`, либо открывайте UDP
  отдельно (прямое подключение к порту остаётся видимым снаружи).
- Под должен иметь доступ к `/dev/net/tun`, `NET_ADMIN`, и узел должен
  иметь внешний интерфейс (`nat_interface`).
- Порт 9444 на узле слушает сам сервер; если его нужно скрыть снаружи,
  закройте его файрволом для всех, кроме pod-сети кластера (10.42.0.0/16).

## Удаление

```bash
helm uninstall govpn -n default
```
