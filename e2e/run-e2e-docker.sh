#!/usr/bin/env bash
# E2E-тест SSL VPN в Docker: сервер и клиент в отдельных контейнерах.
# Каждый контейнер имеет собственный сетевой namespace — дубли маршрутов
# и multipath однохостового теста исключены, тест честно проверяет
# направление клиент -> сервер (sendLoop) и сервер -> клиент (readTUN/роутер).
#
# Требования: docker с поддержкой /dev/net/tun и NET_ADMIN.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NET="vpn-e2e-net"
IMG="vpn-e2e:latest"
CERTS="$ROOT/certs"

echo "==> Building image $IMG"
docker build -q -t "$IMG" -f "$ROOT/e2e/Dockerfile" "$ROOT"

echo "==> Cleaning up previous run"
docker rm -f vpn-server vpn-client >/dev/null 2>&1 || true
docker network rm "$NET" >/dev/null 2>&1 || true

echo "==> Creating network $NET"
docker network create "$NET" >/dev/null

cleanup() {
  echo "==> Cleaning up containers and network"
  docker rm -f vpn-server vpn-client >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "==> Starting VPN server container"
docker run -d --name vpn-server --network "$NET" \
  --cap-add NET_ADMIN --device /dev/net/tun \
  -v "$CERTS:/certs:ro" \
  -v "$ROOT/e2e/server.yaml:/etc/vpn/server.yaml:ro" \
  -e VPN_CONFIG=/etc/vpn/server.yaml \
  "$IMG" 'exec vpn-server' >/dev/null

echo "==> Starting VPN client container"
docker run -d --name vpn-client --network "$NET" \
  --cap-add NET_ADMIN --device /dev/net/tun \
  -v "$CERTS:/certs:ro" \
  -v "$ROOT/e2e/client.yaml:/etc/vpn/client.yaml:ro" \
  -e VPN_CONFIG=/etc/vpn/client.yaml \
  "$IMG" 'exec vpn-client' >/dev/null

echo "==> Waiting for VPN connection (up to 15s)"
for i in $(seq 1 30); do
  if docker exec vpn-server ip link show vpn0 >/dev/null 2>&1 \
     && docker exec vpn-client ip link show vpnclient0 >/dev/null 2>&1 \
     && docker logs vpn-server 2>&1 | grep -q "client connected"; then
    break
  fi
  sleep 0.5
done

echo "==> Server interfaces:"
docker exec vpn-server ip -brief addr
echo "==> Client interfaces:"
docker exec vpn-client ip -brief addr

echo "==> Server log:"
docker logs vpn-server 2>&1 | tail -5
echo "==> Client log:"
docker logs vpn-client 2>&1 | tail -5

# --- Тест 1: сервер -> клиент (10.0.0.2), путь readTUN -> роутер -> клиент ---
echo "==> [1] Ping from SERVER container to client 10.0.0.2"
if docker exec vpn-server ping -c 2 -W 2 10.0.0.2; then
  echo "PASS: server -> client"
else
  echo "FAIL: server -> client"
fi

# --- Тест 2: клиент -> сервер (10.0.0.1), путь sendLoop клиента -> сервер ---
echo "==> [2] Ping from CLIENT container to server 10.0.0.1"
if docker exec vpn-client ping -c 2 -W 2 10.0.0.1; then
  echo "PASS: client -> server"
else
  echo "FAIL: client -> server"
fi

# --- Счётчики пакетов (для диагностики, если тест упал) ---
echo "==> [3] Counters after pings:"
echo "--- server vpn0:"
docker exec vpn-server ip -s link show vpn0 | grep -A1 -E '^\s*(RX|TX):'
echo "--- client vpnclient0:"
docker exec vpn-client ip -s link show vpnclient0 | grep -A1 -E '^\s*(RX|TX):'

# --- Тест 4: iperf3 — пропускная способность сервер -> клиент через VPN ---
# iperf3-сервер поднимается на клиенте, iperf3-клиент гонит трафик с сервера
# на 10.0.0.2 — путь vpn0 (сервер) -> QUIC/TLS -> vpnclient0 (клиент).
echo "==> [4] iperf3 throughput SERVER -> CLIENT (via VPN, 5s)"
docker exec -d vpn-client iperf3 -s
sleep 0.5
docker exec vpn-server iperf3 -c 10.0.0.2 -t 5 --format m \
  | grep -E 'sender|receiver' || true

# --- Тест 5: iperf3 — пропускная способность клиент -> сервер через VPN ---
# Обратное направление: iperf3-сервер на vpn-server (10.0.0.1), трафик идёт
# через vpnclient0 -> QUIC/TLS -> vpn0.
echo "==> [5] iperf3 throughput CLIENT -> SERVER (via VPN, 5s)"
docker exec -d vpn-server iperf3 -s
sleep 0.5
docker exec vpn-client iperf3 -c 10.0.0.1 -t 5 --format m \
  | grep -E 'sender|receiver' || true

# --- Тест 6: корректный выход по SIGTERM ---
# Регрессия: TUN.Read был блокирующим, и close(2) не прерывал read(2) —
# Server.Close() висел на wg.Wait() навсегда, процесс зависал после
# "server shutting down". Теперь сервер должен выйти за ≤ 10s.
echo "==> [6] Graceful shutdown: SIGTERM to server (must exit within 10s)"
start=$(date +%s)
docker kill -s SIGTERM vpn-server >/dev/null 2>&1
for i in $(seq 1 40); do
  if [ "$(docker inspect -f '{{.State.Running}}' vpn-server 2>/dev/null)" = "false" ]; then
    break
  fi
  sleep 0.25
done
elapsed=$(( $(date +%s) - start ))
if [ "$(docker inspect -f '{{.State.Running}}' vpn-server 2>/dev/null)" = "false" ]; then
  code=$(docker inspect -f '{{.State.ExitCode}}' vpn-server)
  echo "PASS: server exited cleanly in ${elapsed}s (exit code ${code})"
else
  echo "FAIL: server still running 10s after SIGTERM (TUN close hang)"
fi

echo "==> Done"
