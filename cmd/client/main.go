package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"vpn/internal/client"
	"vpn/internal/config"
	"vpn/internal/ipc"
	"vpn/internal/tls"
	"vpn/pkg/logger"
)

func main() {
	log := logger.New("info", "text", os.Stderr)

	// IPC-канал управления из tray (vpn-tray): named pipe на Windows,
	// unix socket на Linux. Выключен по умолчанию — для CLI-использования
	// канал не нужен.
	var ipcEnabled bool
	var ipcPath string
	flag.BoolVar(&ipcEnabled, "ipc", false, "enable IPC control channel for vpn-tray")
	flag.StringVar(&ipcPath, "ipc-path", "", "override IPC socket path (default: user-specific; Windows: \\\\.\\pipe\\vpn-client)")
	flag.Parse()

	cfgPath := os.Getenv("VPN_CONFIG")
	if cfgPath == "" {
		cfgPath = "configs/client.yaml"
	}

	cfg, err := config.Load(cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to load config: %v\n", err)
		os.Exit(1)
	}

	if cfg.Client == nil {
		fmt.Fprintln(os.Stderr, "config must define a client section")
		os.Exit(1)
	}

	if ipcEnabled && ipcPath == "" {
		ipcPath, err = ipc.DefaultSocketPath()
		if err != nil {
			fmt.Fprintf(os.Stderr, "resolve ipc path: %v\n", err)
			os.Exit(1)
		}
	}

	log.Info("starting SSL VPN client",
		"server_addr", cfg.Client.ServerAddr,
		"ipc", ipcEnabled,
	)

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	if err := runClient(ctx, cfg, log, ipcEnabled, ipcPath, cancel); err != nil {
		log.Error("client error", "error", err)
		os.Exit(1)
	}
}

func runClient(ctx context.Context, cfg *config.Config, log *slog.Logger, ipcEnabled bool, ipcPath string, cancel context.CancelFunc) error {
	// TLS конфигурация с клиентским сертификатом и поддержкой ротации:
	// хранилище принимает обновления сертификатов от сервера (cert_push).
	// serverName (host из server_addr) участвует в hostname-проверке
	// серверного сертификата.
	serverName, _, err := net.SplitHostPort(cfg.Client.ServerAddr)
	if err != nil {
		return fmt.Errorf("parse server addr %q: %w", cfg.Client.ServerAddr, err)
	}

	// Диапазон версий TLS из секции tls (по умолчанию — строго TLS 1.3).
	var vr tls.VersionRange
	if cfg.TLS != nil {
		var err error
		vr, err = tls.ParseVersionRange(cfg.TLS.MinVersion, cfg.TLS.MaxVersion)
		if err != nil {
			return err
		}
	}

	tlsConfig, certStore, err := tls.NewClientConfigWithOptions(cfg.Client.CertFile, cfg.Client.KeyFile, cfg.Client.CAFile,
		serverName, cfg.ALPNProtos(), tls.ClientVerifyOptions{ServerCA: cfg.ServerCA()}, vr)
	if err != nil {
		return fmt.Errorf("tls config: %w", err)
	}

	// Параметры клиента из конфигурации.
	opts, err := client.OptionsFromConfig(cfg)
	if err != nil {
		return fmt.Errorf("client config: %w", err)
	}
	opts.CertStore = certStore

	c, err := client.New(tlsConfig, opts, log)
	if err != nil {
		return err
	}

	log.Info("SSL VPN client starting",
		"server", opts.ServerAddr,
		"local", opts.LocalAddr,
		"remote", opts.RemoteAddr,
		"alpn", opts.ALPN,
		"fingerprint", opts.Fingerprint,
		"ip_family", opts.IPFamily)

	// IPC-сервер запускается до Run: tray успевает запросить статус
	// сразу после старта демона. Закрывается при ctx.Done.
	if ipcEnabled {
		if err := startIPC(ctx, c, ipcPath, cancel, log); err != nil {
			return err
		}
	}

	// Run блокируется до ctx.Done или фатальной ошибки инициализации TUN.
	return c.Run(ctx)
}

// startIPC создаёт listener, обслуживающий запросы tray, и останавливает
// его вместе с демоном (при отмене ctx закрываются listener и активные
// соединения).
func startIPC(ctx context.Context, c *client.Client, path string, cancel context.CancelFunc, log *slog.Logger) error {
	ln, err := ipc.Listen(path)
	if err != nil {
		return fmt.Errorf("ipc listen %s: %w", path, err)
	}

	srv := ipc.NewServer(ln, newIPCHandler(c, cancel, log), log)
	srv.Start()
	log.Info("IPC control channel listening", "path", path)

	go func() {
		<-ctx.Done()
		srv.Close()
	}()
	return nil
}

// newIPCHandler связывает команды tray с клиентом.
// cancel — отмена корневого контекста демона (для команды shutdown).
func newIPCHandler(c *client.Client, cancel context.CancelFunc, log *slog.Logger) ipc.Handler {
	snapshot := func() *ipc.Status {
		s := c.Status()
		st := &ipc.Status{
			Connected: s.Connected,
			Paused:    s.Paused,
			Transport: s.Transport,
			Server:    s.Server,
			LastError: s.LastError,
		}
		if !s.Since.IsZero() {
			st.Since = s.Since.Format(time.RFC3339)
		}
		return st
	}

	return ipc.HandlerFunc(func(req ipc.Request) ipc.Response {
		switch req.Cmd {
		case ipc.CmdStatus:
			return ipc.Response{Ok: true, Status: snapshot()}

		case ipc.CmdConnect:
			c.SetPaused(false)
			return ipc.Response{Ok: true, Status: snapshot()}

		case ipc.CmdDisconnect:
			c.SetPaused(true)
			return ipc.Response{Ok: true, Status: snapshot()}

		case ipc.CmdShutdown:
			// Ответ отправляется клиенту до завершения процесса: cancel
			// срабатывает с задержкой, чтобы serveConn успел записать
			// ответ до закрытия IPC-канала по ctx.Done.
			go func() {
				time.Sleep(100 * time.Millisecond)
				cancel()
			}()
			return ipc.Response{Ok: true, Status: snapshot()}

		default:
			return ipc.Response{Error: fmt.Sprintf("unknown command %q", req.Cmd)}
		}
	})
}
