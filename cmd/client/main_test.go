package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"vpn/internal/client"
	"vpn/internal/config"
	"vpn/internal/ipc"
	"vpn/internal/tunnel"
	"vpn/pkg/crypto"
)

func discardLog() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// TestConfigPathPrecedence: флаг -config важнее VPN_CONFIG, VPN_CONFIG
// важнее пути по умолчанию.
func TestConfigPathPrecedence(t *testing.T) {
	if got := configPath(""); got != defaultConfigPath {
		t.Fatalf("configPath(\"\") = %q, want %q", got, defaultConfigPath)
	}
	t.Setenv("VPN_CONFIG", "/etc/vpn/client.yaml")
	if got := configPath(""); got != "/etc/vpn/client.yaml" {
		t.Fatalf("configPath(\"\") with VPN_CONFIG = %q", got)
	}
	if got := configPath("/flag/client.yaml"); got != "/flag/client.yaml" {
		t.Fatalf("configPath(flag) = %q, want the flag value", got)
	}
}

// --- клиент из конфигурации ---------------------------------------------------

// writeTestPKI создаёт во временном каталоге клиентский сертификат, ключ и
// CA в PEM — минимальный набор для tls.NewClientConfigWithOptions.
func writeTestPKI(t *testing.T) (certFile, keyFile, caFile string) {
	t.Helper()
	dir := t.TempDir()

	ca, caKey, err := crypto.GenerateCA("test CA")
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	cli, err := crypto.GenerateClientCert(ca, caKey, "test-client")
	if err != nil {
		t.Fatalf("GenerateClientCert: %v", err)
	}
	ecKey, ok := cli.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatalf("client key type = %T, want *ecdsa.PrivateKey", cli.PrivateKey)
	}
	keyDER, err := x509.MarshalECPrivateKey(ecKey)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}

	certFile = filepath.Join(dir, "client.crt")
	keyFile = filepath.Join(dir, "client.key")
	caFile = filepath.Join(dir, "ca.crt")
	write := func(path, blockType string, der []byte) {
		data := pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der})
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}
	write(certFile, "CERTIFICATE", cli.Certificate[0])
	write(keyFile, "EC PRIVATE KEY", keyDER)
	write(caFile, "CERTIFICATE", ca.Raw)
	return certFile, keyFile, caFile
}

// TestNewClientFromConfigMultipleAddresses: клиент собирается из конфига со
// списком адресов; до подключения статус показывает первичный адрес.
func TestNewClientFromConfigMultipleAddresses(t *testing.T) {
	certFile, keyFile, caFile := writeTestPKI(t)
	cfg := &config.Config{
		Client: &config.ClientConfig{
			ServerAddr:  "127.0.0.1:1",
			ServerAddrs: []string{"127.0.0.1:2", "127.0.0.1:3"},
			CertFile:    certFile,
			KeyFile:     keyFile,
			CAFile:      caFile,
			LocalAddr:   "10.0.0.2",
			RemoteAddr:  "10.0.0.1",
		},
		TLS:     &config.TLSConfig{ServerName: "vpn.example.com"},
		Network: &config.NetworkConfig{Subnet: "10.0.0.0/24", Gateway: "10.0.0.1"},
	}

	c, err := newClientFromConfig(cfg, discardLog(), true)
	if err != nil {
		t.Fatalf("newClientFromConfig: %v", err)
	}
	if got := c.Status().Server; got != "127.0.0.1:1" {
		t.Fatalf("status server = %q, want primary address", got)
	}
}

// TestNewClientFromConfigRequiresAddresses: без адресов — понятная ошибка.
func TestNewClientFromConfigRequiresAddresses(t *testing.T) {
	certFile, keyFile, caFile := writeTestPKI(t)
	cfg := &config.Config{
		Client: &config.ClientConfig{
			CertFile:   certFile,
			KeyFile:    keyFile,
			CAFile:     caFile,
			LocalAddr:  "10.0.0.2",
			RemoteAddr: "10.0.0.1",
		},
		Network: &config.NetworkConfig{Subnet: "10.0.0.0/24", Gateway: "10.0.0.1"},
	}
	if _, err := newClientFromConfig(cfg, discardLog(), true); err == nil ||
		!strings.Contains(err.Error(), "server_addr") {
		t.Fatalf("newClientFromConfig = %v, want error about server addresses", err)
	}
}

// --- моки клиента ------------------------------------------------------------

// fakeTunnel — мок tunnel.Tunnel: чтение блокируется до закрытия.
type fakeTunnel struct {
	probe *tunnelProbe
	done  chan struct{}
	once  sync.Once
}

func (t *fakeTunnel) Read(p []byte) (int, error) {
	<-t.done
	return 0, io.EOF
}

func (t *fakeTunnel) Write(p []byte) (int, error) { return len(p), nil }

func (t *fakeTunnel) Close() error {
	t.once.Do(func() {
		t.probe.closed.Add(1)
		close(t.done)
	})
	return nil
}

func (t *fakeTunnel) Name() string { return "fake0" }

func (t *fakeTunnel) MTU() int { return 1400 }

// tunnelProbe — фабрика TUN, считающая созданные и закрытые адаптеры.
type tunnelProbe struct {
	created atomic.Int32
	closed  atomic.Int32
}

func (p *tunnelProbe) factory() (tunnel.Tunnel, error) {
	p.created.Add(1)
	return &fakeTunnel{probe: p, done: make(chan struct{})}, nil
}

// newFakeClient — клиент для тестов обработчика IPC: TUN заменён моком,
// маршруты — моками (тесты не должны трогать netsh/netlink), сервер —
// закрытый локальный порт.
func newFakeClient(t *testing.T, p *tunnelProbe, startPaused bool) *client.Client {
	t.Helper()
	c, err := client.New(&tls.Config{}, client.Options{
		ServerAddr:  "127.0.0.1:1",
		LocalAddr:   "10.0.0.2/24",
		RemoteAddr:  "10.0.0.1",
		Transport:   "tcp",
		TUNFactory:  p.factory,
		StartPaused: startPaused,
		NetworkOps: &client.NetworkOps{
			RemoveRoutes:  func(string, *tunnel.InterfaceConfig) error { return nil },
			ReapplyRoutes: func(string, *tunnel.InterfaceConfig) error { return nil },
		},
	}, discardLog())
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	return c
}

// --- обработчик IPC ----------------------------------------------------------

// TestIPCHandlerShutdownRefused: без обработчика shutdown (служба Windows)
// команда отклоняется — иначе любой пользователь канала остановил бы службу.
func TestIPCHandlerShutdownRefused(t *testing.T) {
	h := newIPCHandler(directClient{c: newFakeClient(t, &tunnelProbe{}, false)}, nil, discardLog())

	resp := h.Handle(ipc.Request{ID: 7, Cmd: ipc.CmdShutdown})
	if resp.Ok || resp.Error == "" {
		t.Fatalf("shutdown without handler = %+v, want an error response", resp)
	}
	if resp.ID != 0 {
		t.Fatalf("handler must not set ID (serveConn does): got %d", resp.ID)
	}
}

// TestIPCHandlerShutdownCancels: с обработчиком shutdown команда отвечает
// успехом и отрабатывает с задержкой — ответ успевает дойти до tray.
func TestIPCHandlerShutdownCancels(t *testing.T) {
	var cancelled atomic.Bool
	h := newIPCHandler(directClient{c: newFakeClient(t, &tunnelProbe{}, false)},
		func() { cancelled.Store(true) }, discardLog())

	resp := h.Handle(ipc.Request{ID: 1, Cmd: ipc.CmdShutdown})
	if !resp.Ok {
		t.Fatalf("shutdown = %+v, want ok", resp)
	}
	if cancelled.Load() {
		t.Fatal("shutdown ran before the response could be written")
	}

	deadline := time.Now().Add(3 * time.Second)
	for !cancelled.Load() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !cancelled.Load() {
		t.Fatal("shutdown handler was not called")
	}
}

// TestIPCHandlerDirectClient: консольный/портативный режим — connect и
// disconnect управляют паузой клиента, status возвращает её.
func TestIPCHandlerDirectClient(t *testing.T) {
	h := newIPCHandler(directClient{c: newFakeClient(t, &tunnelProbe{}, false)}, nil, discardLog())

	do := func(cmd string) ipc.Response {
		resp := h.Handle(ipc.Request{ID: 1, Cmd: cmd})
		if !resp.Ok || resp.Status == nil {
			t.Fatalf("%s = %+v, want ok with status", cmd, resp)
		}
		return resp
	}

	if resp := do(ipc.CmdStatus); resp.Status.Paused {
		t.Fatal("status is paused at start, want active")
	}
	if resp := do(ipc.CmdDisconnect); !resp.Status.Paused {
		t.Fatal("status is not paused after disconnect")
	}
	if resp := do(ipc.CmdConnect); resp.Status.Paused {
		t.Fatal("status is paused after connect")
	}

	if resp := h.Handle(ipc.Request{ID: 1, Cmd: "bogus"}); resp.Ok || resp.Error == "" {
		t.Fatalf("unknown command = %+v, want an error response", resp)
	}
}

// --- канал целиком ------------------------------------------------------------

// testIPCPath — уникальный путь IPC-канала: named pipe на Windows, unix
// socket во временном каталоге.
func testIPCPath(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		return fmt.Sprintf(`\\.\pipe\vpn-client-test-%d-%d`, os.Getpid(), time.Now().UnixNano())
	}
	return filepath.Join(t.TempDir(), "ipc.sock")
}

// TestStartIPCLazyController — сценарий службы через настоящий канал:
// serve отвечает на команды, ещё не имея конфига; ошибка конфига
// возвращается команде connect и видна в status; когда конфиг появляется,
// connect создаёт клиента и TUN, disconnect ставит паузу; shutdown
// недоступен; остановка контекста закрывает канал.
func TestStartIPCLazyController(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var mu sync.Mutex
	initErr := errors.New("open client.yaml: file does not exist") // nil — конфиг появился
	probe := &tunnelProbe{}
	lazy := client.NewLazy(ctx, func(context.Context) (*client.Client, error) {
		mu.Lock()
		err := initErr
		mu.Unlock()
		if err != nil {
			return nil, err
		}
		return newFakeClient(t, probe, true), nil
	}, discardLog())

	path := testIPCPath(t)
	opts := runOptions{ipcPath: path, listen: ipc.Listen} // служба: shutdown == nil
	var ready atomic.Bool
	if err := startIPC(ctx, lazy, opts, func() { ready.Store(true) }, discardLog()); err != nil {
		t.Fatalf("startIPC: %v", err)
	}
	if !ready.Load() {
		t.Fatal("ready was not called after the IPC channel started listening")
	}

	call := func(cmd string, timeout time.Duration) (ipc.Response, error) {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		conn, err := ipc.Dial(ctx, path)
		if err != nil {
			return ipc.Response{}, err
		}
		defer conn.Close()
		return ipc.NewClient(conn).Do(ctx, cmd)
	}
	mustCall := func(cmd string) ipc.Response {
		t.Helper()
		resp, err := call(cmd, 5*time.Second)
		if err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
		return resp
	}

	// До connect — режим ожидания, без ошибок.
	if resp := mustCall(ipc.CmdStatus); !resp.Ok || !resp.Status.Paused || resp.Status.LastError != "" {
		t.Fatalf("status before connect = %+v, want paused without errors", resp)
	}
	if resp := mustCall(ipc.CmdShutdown); resp.Ok {
		t.Fatalf("shutdown in service mode = %+v, want an error response", resp)
	}

	// Конфига нет: connect возвращает ошибку, она видна и в status.
	mu.Lock()
	missing := initErr
	mu.Unlock()
	resp := mustCall(ipc.CmdConnect)
	if resp.Ok || !strings.Contains(resp.Error, missing.Error()) {
		t.Fatalf("connect without config = %+v, want error %q", resp, missing)
	}
	if resp := mustCall(ipc.CmdStatus); !strings.Contains(resp.Status.LastError, missing.Error()) {
		t.Fatalf("status after failed connect = %+v, want LastError %q", resp, missing)
	}
	if probe.created.Load() != 0 {
		t.Fatalf("TUN created without a valid config (%d)", probe.created.Load())
	}

	// Конфиг появился: connect создаёт клиента и адаптер.
	mu.Lock()
	initErr = nil
	mu.Unlock()
	if resp := mustCall(ipc.CmdConnect); !resp.Ok || resp.Status.Paused {
		t.Fatalf("connect with config = %+v, want ok and active", resp)
	}
	deadline := time.Now().Add(3 * time.Second)
	for probe.created.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := probe.created.Load(); got != 1 {
		t.Fatalf("TUN created %d times after connect, want 1", got)
	}

	if resp := mustCall(ipc.CmdDisconnect); !resp.Ok || !resp.Status.Paused {
		t.Fatalf("disconnect = %+v, want ok and paused", resp)
	}

	// Остановка службы закрывает канал и TUN (Run клиента завершается
	// асинхронно — ждём закрытия адаптера).
	cancel()
	deadline = time.Now().Add(5 * time.Second)
	for probe.closed.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := probe.closed.Load(); got != 1 {
		t.Fatalf("TUN closed %d times after shutdown, want 1", got)
	}
	if _, err := call(ipc.CmdStatus, 200*time.Millisecond); err == nil {
		t.Fatal("IPC channel still accepts commands after shutdown")
	}
}
