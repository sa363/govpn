package protocol

import (
	"errors"
	"sync"
	"time"
)

// KeepAlive управляет механизмом keep-alive для VPN-соединения.
// Фоновая отправка кадров ведётся одной горутиной — keepAliveLoop,
// запускаемой через ProtocolConn.StartKeepAliveLoop. Сам KeepAlive
// только хранит состояние (счётчик, времена отправки/получения).
type KeepAlive struct {
	interval time.Duration
	timeout  time.Duration
	counter  uint64

	lastReceived time.Time
	lastSent     time.Time
	mu           sync.Mutex
}

// NewKeepAlive creates a new KeepAlive instance with the given interval and timeout.
func NewKeepAlive(interval, timeout time.Duration) *KeepAlive {
	return &KeepAlive{
		interval:     interval,
		timeout:      timeout,
		lastReceived: time.Now(),
		lastSent:     time.Now(),
	}
}

// Reset resets the keep-alive state (called on received data).
func (k *KeepAlive) Reset() {
	k.mu.Lock()
	defer k.mu.Unlock()

	k.lastReceived = time.Now()
}

// IsAlive checks if the connection is still alive based on the timeout.
func (k *KeepAlive) IsAlive() bool {
	k.mu.Lock()
	defer k.mu.Unlock()

	return time.Since(k.lastReceived) < k.timeout
}

// Tick is called on received data to reset the alive timer.
func (k *KeepAlive) Tick() {
	k.Reset()
}

// ShouldSend returns true if a keep-alive frame should be sent.
func (k *KeepAlive) ShouldSend() bool {
	k.mu.Lock()
	defer k.mu.Unlock()

	return time.Since(k.lastSent) >= k.interval
}

// GenerateFrame generates a keep-alive frame.
func (k *KeepAlive) GenerateFrame() *Frame {
	k.mu.Lock()
	defer k.mu.Unlock()

	k.counter++
	k.lastSent = time.Now()

	// Keep-alive frames have no payload, just the header with FlagKeepAlive.
	// Payload nil — ошибки NewFrame быть не может.
	f, _ := NewFrame(nil, FlagKeepAlive)
	return f
}

// Counter returns the current keep-alive counter value.
func (k *KeepAlive) Counter() uint64 {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.counter
}

// Interval returns the keep-alive interval.
func (k *KeepAlive) Interval() time.Duration {
	return k.interval
}

// Timeout returns the keep-alive timeout.
func (k *KeepAlive) Timeout() time.Duration {
	return k.timeout
}

// SendKeepAlive немедленно отправляет keep-alive кадр.
// Для QUIC-транспорта это обязательно: сервер узнаёт о существовании
// потока только после получения первого STREAM-фрейма, поэтому без
// hello-кадра AcceptStream на сервере заблокировался бы до первого
// IP-пакета клиента.
func (p *ProtocolConn) SendKeepAlive() error {
	if p.keepAlive == nil {
		return errors.New("protocol: keep-alive is not enabled")
	}
	return p.WriteFrame(p.keepAlive.GenerateFrame())
}

// StartKeepAliveLoop запускает фоновую отправку keep-alive кадров
// и контроль живости соединения. Возвращает функцию остановки.
// Возвращает ошибку, если keep-alive не был включён в опциях.
func (p *ProtocolConn) StartKeepAliveLoop() (func(), error) {
	if p.keepAlive == nil {
		return nil, errors.New("protocol: keep-alive is not enabled")
	}

	stop := make(chan struct{})
	go p.keepAliveLoop(stop)
	return func() { close(stop) }, nil
}

// keepAliveLoop периодически отправляет keep-alive кадры и закрывает
// соединение, если оно перестало отвечать.
func (p *ProtocolConn) keepAliveLoop(stop <-chan struct{}) {
	ka := p.keepAlive
	ticker := time.NewTicker(ka.Interval())
	defer ticker.Stop()

	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			if ka.ShouldSend() {
				if err := p.WriteFrame(ka.GenerateFrame()); err != nil {
					// Соединение не удалось — разрываем чтение.
					_ = p.Close()
					return
				}
			}
			if !ka.IsAlive() {
				_ = p.Close()
				return
			}
		}
	}
}
