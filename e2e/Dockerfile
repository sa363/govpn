# E2E-образ для SSL VPN: собирает бинарники сервера и клиента,
# runtime содержит только исполняемые файлы и iproute2 для диагностики.
# Запуск требует: --device /dev/net/tun --cap-add NET_ADMIN
FROM golang:1.25-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -o /out/vpn-server ./cmd/server \
 && CGO_ENABLED=0 go build -o /out/vpn-client ./cmd/client

FROM alpine:3.20
RUN apk add --no-cache iproute2 tcpdump iperf3
COPY --from=build /out/vpn-server /usr/local/bin/vpn-server
COPY --from=build /out/vpn-client /usr/local/bin/vpn-client
ENTRYPOINT ["/bin/sh", "-c"]
