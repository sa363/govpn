package protocol

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	lz4 "github.com/pierrec/lz4/v4"
)

// ProtocolOptions holds configuration for the protocol connection.
type ProtocolOptions struct {
	// EnableCompression enables LZ4 compression for payloads.
	EnableCompression bool
	// KeepAliveInterval is the interval between keep-alive frames.
	KeepAliveInterval time.Duration
	// KeepAliveTimeout is the timeout after which the connection is considered dead.
	KeepAliveTimeout time.Duration
	// OnControl вызывается для каждого полученного управляющего кадра
	// (FlagControl). Ошибка возврата обрывает ReadIPPacket.
	// Может быть nil, если управляющие сообщения не поддерживаются.
	OnControl func(msgType byte, body []byte) error
	// KeepAlivePadSize — целевой размер payload keep-alive кадра.
	// 0 — значение по умолчанию (defaultKeepAlivePadSize), отрицательное —
	// паддинг отключён. Паддинг скрывает от анализа размеров крошечные
	// записи keep-alive (иначе получается характерный «пульс» из 8-байтных
	// кадров раз в интервал).
	KeepAlivePadSize int
}

// ProtocolConn wraps a net.Conn with VPN protocol framing.
type ProtocolConn struct {
	conn      net.Conn
	options   ProtocolOptions
	keepAlive *KeepAlive
	// readBuf — переиспользуемый буфер payload входящего кадра
	// (вместо аллокации make([]byte, length) на каждый кадр).
	// Безопасен: чтения сериализованы readMu, а Payload кадра
	// действителен только до следующего вызова ReadFrame.
	readBuf []byte
	// decompressBuf — переиспользуемый буфер распаковки (MaxPayloadSize).
	decompressBuf []byte
	// compressBuf — переиспользуемый буфер сжатия (bound от MaxPayloadSize);
	// выделяется лениво под writeMu при первом сжимаемом кадре.
	compressBuf []byte
	readMu      sync.Mutex // serializes frame reads (may block on conn)
	writeMu     sync.Mutex // serializes frame writes
	closed      atomic.Bool
	done        chan struct{} // закрывается один раз в Close()
	doneOnce    sync.Once
}

// NewProtocolConn creates a new ProtocolConn wrapping the given net.Conn.
func NewProtocolConn(conn net.Conn, opts ProtocolOptions) *ProtocolConn {
	pc := &ProtocolConn{
		conn:          conn,
		options:       opts,
		readBuf:       make([]byte, MaxPayloadSize),
		decompressBuf: make([]byte, MaxPayloadSize),
		done:          make(chan struct{}),
	}

	// Инициализируем keep-alive, если задан интервал. Фоновая отправка
	// кадров запускается только явно через StartKeepAliveLoop: неявный
	// старт создавал вторую тикер-горутину на соединение (мёртвый run()),
	// которая вдобавок конкурировала с keepAliveLoop за интервал.
	if opts.KeepAliveInterval > 0 {
		timeout := opts.KeepAliveTimeout
		if timeout == 0 {
			timeout = opts.KeepAliveInterval * 3
		}
		pc.keepAlive = NewKeepAlive(opts.KeepAliveInterval, timeout)
		if opts.KeepAlivePadSize != 0 {
			pc.keepAlive.SetPadSize(opts.KeepAlivePadSize)
		}
	}

	return pc
}

// ReadFrame reads and parses a frame from the connection.
// Использует отдельный readMu: чтение из conn может блокироваться
// сколь угодно долго и не должно блокировать параллельную запись.
//
// Внимание: Payload возвращённого кадра указывает на внутренние
// переиспользуемые буферы соединения и действителен только до следующего
// вызова ReadFrame/ReadIPPacket на том же соединении.
func (p *ProtocolConn) ReadFrame() (*Frame, error) {
	p.readMu.Lock()
	defer p.readMu.Unlock()

	if p.closed.Load() {
		return nil, errors.New("connection is closed")
	}

	// Читаем заголовок в стек-буфер (без аллокации на кадр).
	var header [FrameHeaderSize]byte
	if _, err := io.ReadFull(p.conn, header[:]); err != nil {
		return nil, err
	}

	// Parse header to get payload length
	magic := uint32(header[0])<<24 | uint32(header[1])<<16 | uint32(header[2])<<8 | uint32(header[3])
	if magic != frameMagic {
		return nil, errors.New("invalid magic number")
	}

	length := uint16(header[4])<<8 | uint16(header[5])
	flags := header[6]

	if int(length) > MaxPayloadSize {
		return nil, errors.New("payload length exceeds maximum")
	}

	// Читаем payload в переиспользуемый буфер соединения.
	payload := p.readBuf[:length]
	if length > 0 {
		if _, err := io.ReadFull(p.conn, payload); err != nil {
			return nil, err
		}
	}

	frame := &Frame{
		Header: Header{
			Magic:    magic,
			Length:   length,
			Flags:    flags,
			Reserved: header[7],
		},
		Payload: payload,
	}

	// Обновляем таймер активности на любой полученный кадр.
	if p.keepAlive != nil {
		p.keepAlive.Tick()
	}

	// Handle keep-alive frames
	if frame.IsKeepAlive() {
		return frame, nil
	}

	// Decompress if compressed
	if frame.IsCompressed() {
		decompressed, err := DecompressInto(frame.Payload, p.decompressBuf)
		if err != nil {
			return nil, err
		}
		frame.Payload = decompressed
		frame.Header.Length = uint16(len(decompressed))
		frame.Header.Flags &^= FlagCompressed
	}

	return frame, nil
}

// WriteFrame writes a frame to the connection.
// Использует отдельный writeMu: запись не блокируется на
// параллельном (возможно, долгом) чтении кадра.
//
// Заголовок собирается в стек-буфер и пишется отдельным Write от payload —
// это устраняет аллокацию объединённого буфера и копирование payload
// (см. finding #2: Marshal + двойное копирование).
func (p *ProtocolConn) WriteFrame(frame *Frame) error {
	p.writeMu.Lock()
	defer p.writeMu.Unlock()

	if p.closed.Load() {
		return errors.New("connection is closed")
	}

	if !frame.IsValid() {
		return errors.New("invalid frame: magic number mismatch")
	}

	// Compress if enabled and payload is large enough
	if p.options.EnableCompression && ShouldCompress(frame.Payload) && !frame.IsKeepAlive() {
		// Буфер сжатия выделяется лениво, под writeMu — единожды на соединение.
		if p.compressBuf == nil {
			p.compressBuf = make([]byte, lz4.CompressBlockBound(MaxPayloadSize))
		}
		compressed, err := CompressInto(frame.Payload, p.compressBuf)
		if err != nil {
			return err
		}
		// Флаг ставим только если сжатие действительно уменьшило размер:
		// при n==0 Compress возвращает оригинал, и данные не являются LZ4.
		if len(compressed) < len(frame.Payload) {
			frame.Payload = compressed
			frame.Header.Length = uint16(len(compressed))
			frame.Header.Flags |= FlagCompressed
		}
	}

	// Собираем заголовок в стек-буфер (без аллокации на кадр).
	var header [FrameHeaderSize]byte
	binary.BigEndian.PutUint32(header[0:4], frame.Header.Magic)
	binary.BigEndian.PutUint16(header[4:6], frame.Header.Length)
	header[6] = frame.Header.Flags
	header[7] = frame.Header.Reserved

	if _, err := p.conn.Write(header[:]); err != nil {
		return err
	}
	if len(frame.Payload) > 0 {
		_, err := p.conn.Write(frame.Payload)
		return err
	}
	return nil
}

// ReadIPPacket reads an IP packet from the connection, handling keep-alive
// and control frames.
func (p *ProtocolConn) ReadIPPacket() ([]byte, error) {
	for {
		frame, err := p.ReadFrame()
		if err != nil {
			return nil, err
		}

		// Skip keep-alive frames
		if frame.IsKeepAlive() {
			continue
		}

		// Dispatch control frames; никогда не возвращаются как IP-пакеты.
		if frame.IsControl() {
			if p.options.OnControl == nil {
				continue
			}
			msgType, body, ok := ControlType(frame)
			if !ok {
				continue
			}
			if err := p.options.OnControl(msgType, body); err != nil {
				return nil, err
			}
			continue
		}

		return frame.Payload, nil
	}
}

// WriteIPPacket writes an IP packet with framing.
func (p *ProtocolConn) WriteIPPacket(packet []byte) error {
	frame, err := NewFrame(packet, 0)
	if err != nil {
		return err
	}
	return p.WriteFrame(frame)
}

// Close closes the protocol connection.
func (p *ProtocolConn) Close() error {
	if p.closed.Swap(true) {
		return nil
	}

	p.doneOnce.Do(func() { close(p.done) })

	return p.conn.Close()
}

// Done возвращает канал, закрываемый при закрытии соединения.
// Позволяет фоновым циклам (например, sendLoop клиента) завершаться
// даже если они заблокированы на чтении из TUN-интерфейса.
func (p *ProtocolConn) Done() <-chan struct{} {
	return p.done
}

// IsClosed returns whether the connection is closed.
func (p *ProtocolConn) IsClosed() bool {
	return p.closed.Load()
}

// KeepAlive returns the keep-alive instance if configured.
func (p *ProtocolConn) KeepAlive() *KeepAlive {
	return p.keepAlive
}

// SetReadDeadline sets the read deadline on the underlying connection.
func (p *ProtocolConn) SetReadDeadline(t time.Time) error {
	return p.conn.SetReadDeadline(t)
}

// SetWriteDeadline sets the write deadline on the underlying connection.
func (p *ProtocolConn) SetWriteDeadline(t time.Time) error {
	return p.conn.SetWriteDeadline(t)
}

// SetDeadline sets the read and write deadlines on the underlying connection.
func (p *ProtocolConn) SetDeadline(t time.Time) error {
	return p.conn.SetDeadline(t)
}

// LocalAddr returns the local network address.
func (p *ProtocolConn) LocalAddr() net.Addr {
	return p.conn.LocalAddr()
}

// RemoteAddr returns the remote network address.
func (p *ProtocolConn) RemoteAddr() net.Addr {
	return p.conn.RemoteAddr()
}
