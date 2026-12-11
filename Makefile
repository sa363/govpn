# SSL VPN на Go — вспомогательные цели сборки и проверки.

GO      ?= go
BIN_DIR ?= bin
IMAGE   ?= govpn-server:latest
# Версия MSI-установщика Windows (make installer-windows VERSION=1.2.3).
VERSION ?= 0.0.0

.PHONY: all build build-server build-client build-client-windows build-client-mipsle \
        build-client-mips \
        build-tray-windows \
        docker-build docker-run \
        wintun-dll \
        installer-windows \
        test vet-windows vet fmt check \
        hooks gitleaks \
        certs ca server-cert client-cert revoke \
        e2e clean

all: build

## Сборка бинарников в bin/
build: build-server build-client build-utils build-client-windows build-tray-windows

build-server:
	@mkdir -p $(BIN_DIR)
	$(GO) build -o $(BIN_DIR)/vpn-server ./cmd/server

build-client:
	@mkdir -p $(BIN_DIR)
	$(GO) build -o $(BIN_DIR)/vpn-client ./cmd/client

build-utils:
	@mkdir -p $(BIN_DIR)
	$(GO) build -o $(BIN_DIR)/genca ./scripts/genca
	$(GO) build -o $(BIN_DIR)/genclient ./scripts/genclient
	$(GO) build -o $(BIN_DIR)/genserver ./scripts/genserver
	$(GO) build -o $(BIN_DIR)/revoke ./scripts/revoke

## Кросс-сборка клиента для Windows (без CGO)
build-client-windows:
	@mkdir -p $(BIN_DIR)
	GOOS=windows GOARCH=amd64 $(GO) build -o $(BIN_DIR)/vpn-client.exe ./cmd/client

## Кросс-сборка клиента для Keenetic KN-3010 (MT7621, MIPS 1004Kc, softfloat).
## KeeneticOS 4.x, вшивка в прошивку через Keenetic SDK (см. docs/plans/keenetic-kn3010-opkg.md)
build-client-mipsle:
	@mkdir -p $(BIN_DIR)
	GOOS=linux GOARCH=mipsle GOMIPS=softfloat CGO_ENABLED=0 $(GO) build -trimpath \
		-o $(BIN_DIR)/vpn-client-mipsle ./cmd/client

## Кросс-сборка клиента для OpenWrt на TP-Link TL-MR3020 v1 (AR9331, MIPS 24Kc,
## big-endian, softfloat; target ath79). -s -w: убрать таблицу символов и DWARF
## (12MB → 8.2MB; всё ещё много для 4MB flash — см. deploy/openwrt/README.md).
## Упаковка в .ipk — deploy/openwrt/.
build-client-mips:
	@mkdir -p $(BIN_DIR)
	GOOS=linux GOARCH=mips GOMIPS=softfloat CGO_ENABLED=0 $(GO) build -trimpath \
		-ldflags="-s -w" -o $(BIN_DIR)/vpn-client-mips ./cmd/client

## Кросс-сборка tray для Windows (без CGO, GUI-подпросистема).
## vpn-tray.exe ожидает vpn-client.exe рядом с собой (см. docs/tray.md).
build-tray-windows:
	@mkdir -p $(BIN_DIR)
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 $(GO) build -trimpath \
		-ldflags "-H=windowsgui" -o $(BIN_DIR)/vpn-tray.exe ./cmd/tray

## Сборка образа VPN-сервера (Docker, см. deploy/docker/README.md)
docker-build:
	docker build -f deploy/docker/Dockerfile -t $(IMAGE) .

## Запуск контейнера на Linux-хосте (host network + TUN + net-admin).
## Конфиг и PKI — /etc/vpn; форвардинг — sysctl на хосте (deploy/docker/90-vpn.conf).
docker-run:
	docker run --rm -d --name vpn-server \
		--network host \
		--device /dev/net/tun:/dev/net/tun \
		--cap-add NET_ADMIN --cap-add NET_RAW \
		-v /etc/vpn:/etc/vpn \
		-e VPN_CONFIG=/etc/vpn/server.yaml \
		$(IMAGE)

## Официальный wintun.dll (0.14.1) рядом с vpn-client.exe
## Требует curl и unzip. Запускать после build-client-windows.
## Раскладка архива wintun.net: wintun/bin/amd64/wintun.dll
wintun-dll:
	@mkdir -p $(BIN_DIR)
	@curl -fsSL https://www.wintun.net/builds/wintun-0.14.1.zip -o $(BIN_DIR)/wintun-0.14.1.zip
	@cd $(BIN_DIR) && unzip -o -q wintun-0.14.1.zip && \
		cp wintun/bin/amd64/wintun.dll ./wintun.dll && \
		rm -rf wintun wintun-0.14.1.zip
	@echo "OK: $(BIN_DIR)/wintun.dll (amd64)"

## MSI-установщик Windows-клиента (служба govpn-client + tray).
## Запускать на Windows-хосте: нужны PowerShell, WiX 5 с расширением Util
## (dotnet tool install --global wix; wix extension add -g WixToolset.Util.wixext)
## и wintun.dll (скачивается сам).
## См. deploy/windows/README.md.
installer-windows:
	powershell -NoProfile -ExecutionPolicy Bypass -File deploy/windows/build-installer.ps1 -Version $(VERSION)

## Тесты
test:
	$(GO) test ./... -count=1 -race

## Компиляционный контроль Windows-ветки (код и тесты) без Windows-хоста.
## Windows-файлы полностью пропускаются go test под Linux, поэтому регрессии
## (поломка сигнатуры, опечатки в netsh/route-аргументах) ловятся только здесь.
vet-windows:
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 $(GO) build ./cmd/client ./cmd/tray ./internal/...
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 $(GO) vet ./cmd/client ./cmd/tray ./internal/...
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 $(GO) test -c ./internal/ipc/ -o /dev/null
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 $(GO) test -c ./internal/tunnel/ -o /dev/null
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 $(GO) test -c ./internal/client/ -o /dev/null
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 $(GO) test -c ./internal/winsvc/ -o /dev/null
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 $(GO) test -c ./cmd/client/ -o /dev/null
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 $(GO) test -c ./cmd/tray/ -o /dev/null

## Статический анализ и форматирование
vet:
	$(GO) vet ./...

fmt:
	@out=$$(gofmt -l .); if [ -n "$$out" ]; then \
		echo "Файлы требуют форматирования:"; echo "$$out"; exit 1; \
	fi

check: fmt vet test vet-windows

## Секреты: pre-commit хук gitleaks и локальный скан
hooks:
	pre-commit install

gitleaks:
	gitleaks git --redact --verbose

## Сертификаты (в certs/)
certs: ca server-cert client-cert

ca:
	$(GO) run ./scripts/genca

server-cert:
	$(GO) run ./scripts/genserver -host $(if $(HOST),$(HOST),vpn.example.com)

client-cert:
	$(GO) run ./scripts/genclient $(if $(NAME),$(NAME),alice)

revoke:
	$(GO) run ./scripts/revoke $(SERIAL)

## Сквозной тест в Docker
e2e:
	bash e2e/run-e2e-docker.sh

clean:
	rm -rf $(BIN_DIR)
