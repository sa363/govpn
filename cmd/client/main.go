package main

import (
	"context"
	"errors"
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

// subcommandService — `vpn-client service`: работа под Service Control
// Manager Windows (service_windows.go / service_other.go). Отдельная
// подкоманда, а не флаг: SCM передаёт её в аргументах службы, а консольный
// запуск без аргументов, как и раньше, сразу подключается.
const subcommandService = "service"

// defaultConfigPath — конфиг по умолчанию относительно рабочей папки.
const defaultConfigPath = "configs/client.yaml"

// serviceName — имя службы Windows. Дублирует winsvc.Name, но нужна и там,
// где пакет winsvc недоступен (сообщение IPC на Linux-сборке);
// расхождение ловится в service_windows.go.
const serviceName = "govpn-client"

func main() {
	if len(os.Args) > 1 && os.Args[1] == subcommandService {
		if err := runServiceCommand(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "service: %v\n", err)
			os.Exit(1)
		}
		return
	}

	log := logger.New("info", "text", os.Stderr)

	// IPC-канал управления из tray (vpn-tray): named pipe на Windows,
	// unix socket на Linux. Выключен по умолчанию — для CLI-использования
	// канал не нужен.
	var ipcEnabled bool
	var ipcPath, cfgPath string
	flag.BoolVar(&ipcEnabled, "ipc", false, "enable IPC control channel for vpn-tray")
	flag.StringVar(&ipcPath, "ipc-path", "", "override IPC socket path (default: user-specific; Windows: \\\\.\\pipe\\vpn-client)")
	flag.StringVar(&cfgPath, "config", "", "path to client config (default: VPN_CONFIG or "+defaultConfigPath+")")
	flag.Parse()

	cfgPath = configPath(cfgPath)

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
		"servers", cfg.ServerAddresses(),
		"ipc", ipcEnabled,
	)

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	opts := runOptions{shutdown: cancel, listen: ipc.Listen}
	if ipcEnabled {
		opts.ipcPath = ipcPath
	}
	if err := runClient(ctx, cfg, log, opts); err != nil {
		log.Error("client error", "error", err)
		os.Exit(1)
	}
}

// configPath выбирает путь к конфигу: флаг -config, затем переменная
// окружения VPN_CONFIG, затем configs/client.yaml относительно рабочей
// папки.
func configPath(flagValue string) string {
	if flagValue != "" {
		return flagValue
	}
	if env := os.Getenv("VPN_CONFIG"); env != "" {
		return env
	}
	return defaultConfigPath
}

// runOptions — параметры запуска демона.
type runOptions struct {
	// ipcPath — путь IPC-канала управления (tray). Пусто — канал выключен
	// (консольный режим).
	ipcPath string
	// listen создаёт listener IPC-канала с нужным ACL: ipc.Listen (ACL
	// текущего пользователя) или ipc.ListenService (служба Windows).
	listen func(string) (net.Listener, error)
	// shutdown — обработчик команды shutdown (отмена корневого контекста
	// демона). nil — команда недоступна: службу останавливает только SCM.
	shutdown func()
}

// controller — клиент, которым управляет tray через IPC. В консольном и
// портативном режимах это directClient (клиент создан при старте), в службе
// Windows — *client.Lazy (конфиг читается при первом connect).
type controller interface {
	Status() client.StatusSnapshot
	Connect() error
	Disconnect()
}

// directClient — клиент, созданный при старте процесса: connect и
// disconnect — снятие и постановка паузы (SetPaused), без чтения конфига.
type directClient struct {
	c *client.Client
}

func (d directClient) Status() client.StatusSnapshot { return d.c.Status() }

func (d directClient) Connect() error {
	d.c.SetPaused(false)
	return nil
}

func (d directClient) Disconnect() { d.c.SetPaused(true) }

// runClient создаёт клиента по конфигурации, поднимает IPC-канал (если
// задан) и блокируется в Run до отмены ctx или фатальной ошибки
// инициализации TUN.
func runClient(ctx context.Context, cfg *config.Config, log *slog.Logger, opts runOptions) error {
	c, err := newClientFromConfig(cfg, log, false)
	if err != nil {
		return err
	}

	// IPC-сервер запускается до Run: tray успевает запросить статус
	// сразу после старта демона. Закрывается при ctx.Done.
	if opts.ipcPath != "" {
		if err := startIPC(ctx, directClient{c: c}, opts, nil, log); err != nil {
			return err
		}
	}

	return c.Run(ctx)
}

// newClientFromConfig строит клиента по конфигурации: TLS с клиентским
// сертификатом и поддержкой ротации (хранилище принимает обновления
// сертификатов от сервера, cert_push) и параметры из секций конфига.
// Имя для проверки серверного сертификата — tls.server_name, а если оно не
// задано, hostname первичного адреса: резервные адреса клиент проверяет по
// своим именам, пересобирая TLS-конфиг на каждый dial (CertStore).
func newClientFromConfig(cfg *config.Config, log *slog.Logger, startPaused bool) (*client.Client, error) {
	addrs := cfg.ServerAddresses()
	if len(addrs) == 0 {
		return nil, errors.New("server_addr or server_addrs is required")
	}
	serverName := cfg.ClientServerName()
	if serverName == "" {
		host, _, err := net.SplitHostPort(addrs[0])
		if err != nil {
			return nil, fmt.Errorf("parse server addr %q: %w", addrs[0], err)
		}
		serverName = host
	}

	// Диапазон версий TLS из секции tls (по умолчанию — строго TLS 1.3).
	var vr tls.VersionRange
	if cfg.TLS != nil {
		var err error
		vr, err = tls.ParseVersionRange(cfg.TLS.MinVersion, cfg.TLS.MaxVersion)
		if err != nil {
			return nil, err
		}
	}

	// Обмен ключами из секции tls (по умолчанию — гибридный постквантовый).
	kex, err := tls.ParseKeyExchange(cfg.TLSKeyExchange(), vr)
	if err != nil {
		return nil, err
	}

	tlsConfig, certStore, err := tls.NewClientConfigWithOptions(cfg.Client.CertFile, cfg.Client.KeyFile, cfg.Client.CAFile,
		serverName, cfg.ALPNProtos(), tls.ClientVerifyOptions{ServerCA: cfg.ServerCA(), KeyExchange: kex}, vr)
	if err != nil {
		return nil, fmt.Errorf("tls config: %w", err)
	}

	// Параметры клиента из конфигурации.
	opts, err := client.OptionsFromConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("client config: %w", err)
	}
	opts.CertStore = certStore
	opts.StartPaused = startPaused

	c, err := client.New(tlsConfig, opts, log)
	if err != nil {
		return nil, err
	}

	log.Info("SSL VPN client starting",
		"servers", opts.ServerAddrs,
		"server_name", opts.ServerName,
		"local", opts.LocalAddr,
		"remote", opts.RemoteAddr,
		"alpn", opts.ALPN,
		"fingerprint", opts.Fingerprint,
		"key_exchange", kex,
		"ip_family", opts.IPFamily,
		"start_paused", startPaused,
	)
	return c, nil
}

// startIPC запускает listener, обслуживающий запросы tray, и останавливает
// его вместе с демоном (при отмене ctx закрываются listener и активные
// соединения). Не блокируется. ready вызывается, когда канал начинает
// принимать запросы (служба сообщает об этом SCM).
func startIPC(ctx context.Context, ctl controller, opts runOptions, ready func(), log *slog.Logger) error {
	if opts.listen == nil {
		return fmt.Errorf("ipc: listener is not set")
	}
	ln, err := opts.listen(opts.ipcPath)
	if err != nil {
		return fmt.Errorf("ipc listen %s: %w", opts.ipcPath, err)
	}

	srv := ipc.NewServer(ln, newIPCHandler(ctl, opts.shutdown, log), log)
	srv.Start()
	log.Info("IPC control channel listening", "path", opts.ipcPath)
	if ready != nil {
		ready()
	}

	go func() {
		<-ctx.Done()
		srv.Close()
	}()
	return nil
}

// newIPCHandler связывает команды tray с клиентом.
// shutdown — завершение демона (команда shutdown); nil — команда
// недоступна (см. runOptions.shutdown).
func newIPCHandler(ctl controller, shutdown func(), log *slog.Logger) ipc.Handler {
	snapshot := func() *ipc.Status {
		s := ctl.Status()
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
			if err := ctl.Connect(); err != nil {
				log.Error("connect command failed", "error", err)
				return ipc.Response{Error: err.Error()}
			}
			return ipc.Response{Ok: true, Status: snapshot()}

		case ipc.CmdDisconnect:
			ctl.Disconnect()
			return ipc.Response{Ok: true, Status: snapshot()}

		case ipc.CmdShutdown:
			if shutdown == nil {
				// Службу останавливает только SCM: иначе любой, кому открыт
				// канал (все интерактивные пользователи), мог бы её остановить.
				return ipc.Response{Error: "shutdown is not available in service mode; stop the service instead (sc stop " + serviceName + ")"}
			}
			// Ответ отправляется клиенту до завершения процесса: shutdown
			// срабатывает с задержкой, чтобы serveConn успел записать
			// ответ до закрытия IPC-канала по ctx.Done.
			go func() {
				time.Sleep(100 * time.Millisecond)
				shutdown()
			}()
			return ipc.Response{Ok: true, Status: snapshot()}

		default:
			return ipc.Response{Error: fmt.Sprintf("unknown command %q", req.Cmd)}
		}
	})
}
