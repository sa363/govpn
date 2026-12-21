// Package transport предоставляет транспортный уровень VPN: TLS-over-TCP
// и QUIC (TLS 1.3 поверх UDP). Оба транспорта используют один и тот же
// фрейм-протокол поверх net.Conn-семантики.
package transport

import (
	"context"
	"crypto/tls"
	"net"
	"time"

	"github.com/quic-go/quic-go"
	utls "github.com/refraction-networking/utls"
)

// NegotiatedGroup возвращает механизм обмена ключами, согласованный в TLS
// (X25519MLKEM768, X25519, ...), — для лога подключения. ok=false, если
// соединение не TLS или handshake ещё не завершён. Понимает TLS-over-TCP,
// QUIC-поток и uTLS-соединение с отпечатком браузера.
func NegotiatedGroup(conn net.Conn) (tls.CurveID, bool) {
	switch c := conn.(type) {
	case *tls.Conn:
		state := c.ConnectionState()
		return state.CurveID, state.CurveID != 0
	case *StreamConn:
		state := c.conn.ConnectionState().TLS
		return state.CurveID, state.CurveID != 0
	case *utls.UConn:
		// В ConnectionState у uTLS нет CurveID (только testingOnlyCurveID),
		// поэтому группу берём из ServerHello — доли, выбранной сервером.
		if !c.ConnectionState().HandshakeComplete || c.HandshakeState.ServerHello == nil {
			return 0, false
		}
		group := c.HandshakeState.ServerHello.ServerShare.Group
		return tls.CurveID(group), group != 0
	}
	return 0, false
}

// Accepted — принятое соединение с TLS-состоянием (если доступно сразу).
type Accepted struct {
	Conn net.Conn
	// TLS — состояние TLS после handshake. Для TCP-листенера заполняется
	// вызывающим кодом (handshake отложен до первого обмена); для QUIC
	// доступно сразу после принятия потока.
	TLS *tls.ConnectionState
}

// Listener — серверный слушатель транспортного уровня.
type Listener interface {
	// Accept блокируется до нового соединения. Для QUIC одно принятое
	// соединение — это первый открытый поток нового QUIC-соединения.
	Accept() (Accepted, error)
	Addr() net.Addr
	Close() error
}

// defaultQuicIdleTimeout — время бездействия, после которого QUIC-соединение
// закрывается. Протокольный keep-alive (10s/30s) держит поток активным,
// поэтому таймаут срабатывает только для мёртвых соединений.
const defaultQuicIdleTimeout = 2 * time.Minute

// StreamConn — net.Conn-обёртка над QUIC-потоком. VPN использует один поток
// на соединение, поэтому закрытие потока закрывает и QUIC-соединение.
type StreamConn struct {
	*quic.Stream
	conn *quic.Conn
}

func (s *StreamConn) LocalAddr() net.Addr  { return s.conn.LocalAddr() }
func (s *StreamConn) RemoteAddr() net.Addr { return s.conn.RemoteAddr() }

// Close закрывает поток и QUIC-соединение. Вызывается из ProtocolConn.Close.
func (s *StreamConn) Close() error {
	_ = s.Stream.Close()
	return s.conn.CloseWithError(0, "vpn stream closed")
}

// quicConfig возвращает конфигурацию QUIC, общую для сервера и клиента.
func quicConfig() *quic.Config {
	return &quic.Config{
		MaxIdleTimeout: defaultQuicIdleTimeout,
		// 0-RTT отключён: mTLS-аутентификация не должна обходиться
		// ранними данными от неавторизованных клиентов.
	}
}

// DialQUIC устанавливает QUIC-соединение с mTLS и открывает поток.
// timeout ограничивает установление соединения (важно для fallback на TCP).
//
// Важно: в QUIC сервер узнаёт о потоке только после первого STREAM-фрейма.
// Вызывающий код обязан сразу после открытия потока отправить какой-нибудь
// кадр (например, hello/keep-alive), иначе AcceptStream на сервере будет
// заблокирован до первой полезной записи.
func DialQUIC(ctx context.Context, addr string, tlsConfig *tls.Config, timeout time.Duration) (net.Conn, error) {
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	qconn, err := quic.DialAddr(dctx, addr, tlsConfig, quicConfig())
	if err != nil {
		return nil, err
	}

	stream, err := qconn.OpenStreamSync(dctx)
	if err != nil {
		_ = qconn.CloseWithError(0, "open stream failed")
		return nil, err
	}
	return &StreamConn{Stream: stream, conn: qconn}, nil
}

// setNoDelay включает TCP_NODELAY для TCP-соединений. После перехода
// WriteFrame на двухсегментную запись (header + payload отдельными Write)
// алгоритм Нейгла задерживал бы отправку payload на время ACK-подтверждения
// header'а, удваивая RTT на каждый кадр. Для QUIC-потоков (UDP) не применимо.
func setNoDelay(conn net.Conn) {
	if tc, ok := conn.(*tls.Conn); ok {
		conn = tc.NetConn()
	}
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.SetNoDelay(true)
	}
}

// DialTCP устанавливает TLS-over-TCP соединение.
func DialTCP(addr string, tlsConfig *tls.Config, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout}
	conn, err := tls.DialWithDialer(&d, "tcp", addr, tlsConfig)
	if err != nil {
		return nil, err
	}
	setNoDelay(conn)
	return conn, nil
}

// tcpListener — TLS-over-TCP listener.
type tcpListener struct {
	ln net.Listener
}

// ListenTCP создаёт TLS-over-TCP listener.
func ListenTCP(addr string, tlsConfig *tls.Config) (Listener, error) {
	ln, err := tls.Listen("tcp", addr, tlsConfig)
	if err != nil {
		return nil, err
	}
	return &tcpListener{ln: ln}, nil
}

func (l *tcpListener) Accept() (Accepted, error) {
	conn, err := l.ln.Accept()
	if err != nil {
		return Accepted{}, err
	}
	setNoDelay(conn)
	// TLS-handshake отложен: выполняется в handleConn (Accepted.TLS == nil).
	return Accepted{Conn: conn}, nil
}

func (l *tcpListener) Addr() net.Addr { return l.ln.Addr() }
func (l *tcpListener) Close() error   { return l.ln.Close() }

// quicListener — UDP+QUIC listener. Одно принятое соединение — первый
// открытый поток нового QUIC-соединения.
type quicListener struct {
	ln  *quic.Listener
	ctx context.Context
}

// ListenQUIC создаёт QUIC listener на UDP-адресе.
func ListenQUIC(addr string, tlsConfig *tls.Config) (Listener, error) {
	ln, err := quic.ListenAddr(addr, tlsConfig, quicConfig())
	if err != nil {
		return nil, err
	}
	return &quicListener{ln: ln, ctx: context.Background()}, nil
}

func (l *quicListener) Accept() (Accepted, error) {
	for {
		qconn, err := l.ln.Accept(l.ctx)
		if err != nil {
			return Accepted{}, err
		}
		stream, err := qconn.AcceptStream(l.ctx)
		if err != nil {
			// Клиент не открыл поток — закрываем соединение и ждём следующее.
			_ = qconn.CloseWithError(0, "no stream")
			continue
		}
		state := qconn.ConnectionState().TLS
		return Accepted{
			Conn: &StreamConn{Stream: stream, conn: qconn},
			TLS:  &state,
		}, nil
	}
}

func (l *quicListener) Addr() net.Addr { return l.ln.Addr() }
func (l *quicListener) Close() error   { return l.ln.Close() }
