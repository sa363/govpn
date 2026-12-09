# Образ VPN-сервера (Linux).
#
# Сборка (контекст — корень репозитория):
#   docker build -f deploy/docker/Dockerfile -t govpn-server:latest .
#   make docker-build
#
# Запуск требует доступа к TUN и сетевым привилегий на хосте:
#   --network host --device /dev/net/tun --cap-add NET_ADMIN --cap-add NET_RAW
# Подробности — deploy/docker/README.md.
FROM golang:1.26-alpine AS build

WORKDIR /src

# Сначала зависимости — слой кэшируется и не пересобирается при правке кода.
COPY go.mod go.sum ./
RUN go mod download

COPY . .
# CGO не нужен: сборка статическая, версия Go совпадает с CI.
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags "-s -w" \
    -o /out/vpn-server ./cmd/server

FROM debian:bookworm-slim

# iptables/ip6tables нужны для NAT/NAT66 и firewall; iproute2 — для диагностики
# (ip link/addr/route внутри `docker exec`).
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        iptables \
        iproute2 \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=build /out/vpn-server /usr/local/bin/vpn-server

# Конфиг и сертификаты монтируются с хоста (см. README). Каталог должен быть
# доступен на запись: сервер сам продлевает сертификаты (temp+rename).
ENV VPN_CONFIG=/etc/vpn/server.yaml

# 9444 — порт примера; фактический задаётся server.listen_addr в конфиге.
EXPOSE 9444/tcp 9444/udp

ENTRYPOINT ["/usr/local/bin/vpn-server"]
