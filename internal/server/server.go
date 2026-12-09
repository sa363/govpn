package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	"vpn/internal/auth"
	"vpn/internal/config"
	"vpn/internal/protocol"
	"vpn/internal/router"
	vtls "vpn/internal/tls"
	"vpn/internal/transport"
	"vpn/internal/tunnel"
)

// handshakeTimeout ограничивает время установления TLS-соединения.
const handshakeTimeout = 30 * time.Second

// defaultKeepAliveInterval — период отправки keep-alive кадров.
const defaultKeepAliveInterval = 10 * time.Second

// defaultKeepAliveTimeout — таймаут, после которого соединение считается мёртвым.
const defaultKeepAliveTimeout = 30 * time.Second

// Server принимает mTLS-соединения VPN-клиентов и маршрутизирует
// их трафик через TUN-интерфейс.
type Server struct {
	cfg       *config.ServerConfig
	tlsConfig *tls.Config
	tunnel    tunnel.Tunnel
	auth      auth.Authenticator
	router    *router.Router
	log       *slog.Logger

	// store — хранилище сертификатов (hot-reload). Устанавливается
	// через SetCertStore; используется для автоматической ротации.
	store *vtls.CertStore
	// push — счётчик рассылок сертификатов.
	push pushState
	// reconnectDelay — пауза между рассылкой сертификатов и командой
	// переподключения (переопределяется в тестах).
	reconnectDelay time.Duration
	// renewBefore — за сколько до истечения срока продлевать листовые
	// сертификаты. 0 — вычислить из LeafValidity (треть срока);
	// переопределяется в тестах.
	renewBefore time.Duration

	listeners []transport.Listener // tcp/quic/dual — по числу активных транспортов
	clients   map[string]*clientConn
	mu        sync.Mutex
	wg        sync.WaitGroup // acceptor и TUN reader
	wgConns   sync.WaitGroup // обработчики клиентских соединений
	closed    chan struct{}
	closeOnce sync.Once
}

// clientConn представляет активное клиентское соединение.
type clientConn struct {
	id string
	ip net.IP
	pc *protocol.ProtocolConn

	// certNotAfter — срок действия клиентского сертификата, с которым
	// установлено соединение. По нему сервер решает, пора ли прислать
	// клиенту новый лист (самопродление до истечения 24-часового срока).
	certNotAfter time.Time

	// ackMu защищает ackedIter — порядковый номер последнего
	// подтверждённого обновления сертификатов (MsgCertAck).
	ackMu     sync.Mutex
	ackedIter uint64
}

// New создаёт VPN-сервер. Все зависимости передаются явно.
func New(cfg *config.ServerConfig, tlsConfig *tls.Config, tun tunnel.Tunnel,
	a auth.Authenticator, r *router.Router, log *slog.Logger) (*Server, error) {
	if cfg == nil {
		return nil, errors.New("server: config is nil")
	}
	if tlsConfig == nil {
		return nil, errors.New("server: TLS config is nil")
	}
	if tun == nil {
		return nil, errors.New("server: tunnel is nil")
	}
	if a == nil {
		return nil, errors.New("server: authenticator is nil")
	}
	if r == nil {
		return nil, errors.New("server: router is nil")
	}
	if log == nil {
		log = slog.Default()
	}

	return &Server{
		cfg:            cfg,
		tlsConfig:      tlsConfig,
		tunnel:         tun,
		auth:           a,
		router:         r,
		log:            log,
		clients:        make(map[string]*clientConn),
		closed:         make(chan struct{}),
		reconnectDelay: defaultReconnectDelay,
	}, nil
}

// Start открывает listener(ы) согласно server.transport (tcp|quic|dual)
// и запускает фоновые циклы обработки.
// Не блокируется. Для остановки используйте Close.
func (s *Server) Start() error {
	// Продлеваем листовые сертификаты до истечения срока ещё до приёма
	// клиентов: после долгого простоя server.crt мог истечь, и handshake
	// новых клиентов был бы невозможен до первого тика watcher.
	if s.store != nil && s.cfg.CertWatchInterval > 0 {
		if s.cfg.CAKeyFile == "" {
			s.log.Warn("ca_key_file is not configured: automatic certificate renewal is disabled")
		}
		s.autoRenewCerts()
	}

	lns, err := s.openListeners()
	if err != nil {
		return err
	}
	s.listeners = lns

	s.log.Info("server listening", "transport", transportMode(s.cfg.Transport), "addr", s.listeners[0].Addr().String())

	s.wg.Add(len(s.listeners) + 1)
	for _, ln := range s.listeners {
		go s.acceptLoop(ln)
	}
	go s.readTUN()

	// Автоматическая ротация сертификатов: перечитывает серверный
	// сертификат/CA/CRL независимо от cert_push (достаточно хранилища
	// и интервала). Рассылка клиентских листовых — только при
	// включённом cert_push (см. Rotate).
	if s.store != nil && s.cfg.CertWatchInterval > 0 {
		s.wg.Add(1)
		go s.watchCerts()
		s.log.Info("cert auto-rotation enabled",
			"interval", s.cfg.CertWatchInterval,
			"cert_push", s.cfg.CertPushEnabled(),
			"server_auto_renew", s.cfg.CertAutoRenewEnabled(),
			"leaf_validity", s.cfg.LeafValidity)
	}

	return nil
}

// openListeners создаёт listener'ы для выбранного режима транспорта.
// При режиме dual и listen_addr ":0" UDP слушает тот же порт, что и TCP.
func (s *Server) openListeners() ([]transport.Listener, error) {
	switch transportMode(s.cfg.Transport) {
	case "tcp":
		ln, err := transport.ListenTCP(s.cfg.ListenAddr, s.tlsConfig)
		if err != nil {
			return nil, fmt.Errorf("server: listen tcp on %s: %w", s.cfg.ListenAddr, err)
		}
		return []transport.Listener{ln}, nil

	case "quic":
		ln, err := transport.ListenQUIC(s.cfg.ListenAddr, s.tlsConfig)
		if err != nil {
			return nil, fmt.Errorf("server: listen quic on %s: %w", s.cfg.ListenAddr, err)
		}
		return []transport.Listener{ln}, nil

	case "dual":
		tcpLn, err := transport.ListenTCP(s.cfg.ListenAddr, s.tlsConfig)
		if err != nil {
			return nil, fmt.Errorf("server: listen tcp on %s: %w", s.cfg.ListenAddr, err)
		}
		// Для ":0" берём фактический порт TCP, чтобы оба листенера
		// оказались на одном порту (TCP и UDP — независимые сокеты).
		udpAddr := s.cfg.ListenAddr
		if _, port, perr := net.SplitHostPort(udpAddr); perr == nil && port == "0" {
			udpAddr = tcpLn.Addr().String()
		}
		quicLn, err := transport.ListenQUIC(udpAddr, s.tlsConfig)
		if err != nil {
			_ = tcpLn.Close()
			return nil, fmt.Errorf("server: listen quic on %s: %w", udpAddr, err)
		}
		return []transport.Listener{tcpLn, quicLn}, nil

	default:
		return nil, fmt.Errorf("server: unknown transport %q", s.cfg.Transport)
	}
}

// transportMode нормализует режим транспорта: пустое значение означает dual.
func transportMode(mode string) string {
	if mode == "" {
		return "dual"
	}
	return mode
}

// Addr возвращает фактический адрес первого listener (полезно при
// listen_addr ":0"). Возвращает nil, если сервер не запущен.
func (s *Server) Addr() net.Addr {
	if len(s.listeners) == 0 {
		return nil
	}
	return s.listeners[0].Addr()
}

// Close останавливает сервер: закрывает listener'ы, все клиентские соединения
// и TUN-интерфейс, затем дожидается завершения всех горутин.
// Безопасно вызывать несколько раз.
func (s *Server) Close() error {
	s.closeOnce.Do(func() {
		close(s.closed)
		for _, ln := range s.listeners {
			_ = ln.Close()
		}
		_ = s.tunnel.Close()

		s.mu.Lock()
		for id, c := range s.clients {
			_ = c.pc.Close()
			delete(s.clients, id)
		}
		s.mu.Unlock()
	})

	// Сначала ждём acceptor и TUN reader — после их завершения
	// новые соединения больше не добавляются в wgConns.
	s.wg.Wait()
	s.wgConns.Wait()
	return nil
}

// acceptLoop принимает входящие соединения и обрабатывает их в отдельных горутинах.
func (s *Server) acceptLoop(ln transport.Listener) {
	defer s.wg.Done()

	for {
		accepted, err := ln.Accept()
		if err != nil {
			select {
			case <-s.closed:
				return
			default:
				if errors.Is(err, net.ErrClosed) {
					return
				}
				s.log.Warn("accept failed", "error", err)
				continue
			}
		}

		s.wgConns.Add(1)
		go s.handleConn(accepted)
	}
}

// readTUN читает IP-пакеты из TUN-интерфейса и маршрутизирует их клиентам.
func (s *Server) readTUN() {
	defer s.wg.Done()

	mtu := s.cfg.MTU
	if mtu <= 0 {
		mtu = 1400
	}
	buf := make([]byte, mtu)

	for {
		n, err := s.tunnel.Read(buf)
		if err != nil {
			select {
			case <-s.closed:
				return
			default:
				if errors.Is(err, tunnel.ErrTUNClosed) {
					return
				}
				s.log.Warn("tun read failed", "error", err)
				continue
			}
		}

		if err := s.router.Route(buf[:n]); err != nil {
			// Пакет не адресован ни одному VPN-клиенту — отбрасываем.
			if s.log.Enabled(context.Background(), slog.LevelDebug) {
				s.log.Debug("route drop", "len", n, "ver", pktVersion(buf[:n]), "dst", ipDst(buf[:n]), "error", err)
			}
			continue
		}
		if s.log.Enabled(context.Background(), slog.LevelDebug) {
			s.log.Debug("route deliver", "len", n, "ver", pktVersion(buf[:n]), "dst", ipDst(buf[:n]))
		}
	}
}

// ipString возвращает строковое представление адреса; пустая строка для nil
// (в логах отсутствие IPv6-адреса должно быть явным, а не "[]").
func ipString(ip net.IP) string {
	if ip == nil {
		return ""
	}
	return ip.String()
}

// pktVersion возвращает версию IP-пакета (4, 6 или 0 для нераспознанного).
func pktVersion(pkt []byte) int {
	if len(pkt) < 1 {
		return 0
	}
	return int(pkt[0] >> 4)
}

// ipDst извлекает адрес назначения из IP-пакета.
func ipDst(pkt []byte) string {
	switch pktVersion(pkt) {
	case 4:
		if len(pkt) < 20 {
			return ""
		}
		return net.IP(pkt[16:20]).String()
	case 6:
		if len(pkt) < 40 {
			return ""
		}
		return net.IP(pkt[24:40]).String()
	}
	return ""
}
