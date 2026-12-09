package protocol

import (
	crand "crypto/rand"
	"errors"
	mrand "math/rand/v2"
	"sync"
	"time"
)

// defaultKeepAlivePadSize — размер payload keep-alive кадра по умолчанию.
// Вместо 8-байтного кадра (только заголовок) уходит ~72 байта: на фоне
// обычного TLS-трафика такие записи не выделяются в отдельный «пульс».
const defaultKeepAlivePadSize = 64

// keepAliveJitter — относительное отклонение интервала keep-alive
// (0.2 = ±20%). Убирает строгую периодичность, по которой поток легко
// опознать по временным меткам.
var keepAliveJitter = 0.2

// randFloat — источник случайности для джиттера (подменяется в тестах).
var randFloat = mrand.Float64

// nextKeepAliveDelay возвращает следующий интервал keep-alive с джиттером
// в диапазоне [interval*(1-jitter), interval*(1+jitter)].
func nextKeepAliveDelay(interval time.Duration, jitter float64) time.Duration {
	if interval <= 0 || jitter <= 0 {
		return interval
	}
	f := 1 - jitter + 2*jitter*randFloat()
	return time.Duration(float64(interval) * f)
}

// KeepAlive управляет механизмом keep-alive для VPN-соединения.
// Фоновая отправка кадров ведётся одной горутиной — keepAliveLoop,
// запускаемой через ProtocolConn.StartKeepAliveLoop. Сам KeepAlive
// только хранит состояние (счётчик, времена отправки/получения).
type KeepAlive struct {
	interval time.Duration
	timeout  time.Duration
	counter  uint64
	// padSize — размер payload keep-alive кадра (паддинг).
	padSize int

	lastReceived time.Time
	lastSent     time.Time
	mu           sync.Mutex
}

// NewKeepAlive creates a new KeepAlive instance with the given interval and timeout.
func NewKeepAlive(interval, timeout time.Duration) *KeepAlive {
	return &KeepAlive{
		interval:     interval,
		timeout:      timeout,
		padSize:      defaultKeepAlivePadSize,
		lastReceived: time.Now(),
		lastSent:     time.Now(),
	}
}

// SetPadSize задаёт размер payload keep-alive кадра (0 — без паддинга,
// отрицательное значение — тоже без паддинга).
func (k *KeepAlive) SetPadSize(n int) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if n < 0 {
		n = 0
	}
	k.padSize = n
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

// GenerateFrame generates a keep-alive frame with a padded payload.
// Получатель содержимое keep-alive не читает (ReadIPPacket пропускает
// такие кадры), поэтому случайные байты паддинга ни на что не влияют.
func (k *KeepAlive) GenerateFrame() *Frame {
	k.mu.Lock()
	defer k.mu.Unlock()

	k.counter++
	k.lastSent = time.Now()

	var payload []byte
	if k.padSize > 0 {
		payload = make([]byte, k.padSize)
		if _, err := crand.Read(payload); err != nil {
			// Энтропия недоступна — отправляем кадр без паддинга:
			// keep-alive важнее маскировки.
			payload = nil
		}
	}

	// Payload не превышает MaxPayloadSize (padSize задаётся константой),
	// ошибки NewFrame быть не может.
	f, _ := NewFrame(payload, FlagKeepAlive)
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
// соединение, если оно перестало отвечать. Интервал каждого тика
// джиттерится (±20%), чтобы поток не имел строгой периодичности.
func (p *ProtocolConn) keepAliveLoop(stop <-chan struct{}) {
	ka := p.keepAlive
	timer := time.NewTimer(nextKeepAliveDelay(ka.Interval(), keepAliveJitter))
	defer timer.Stop()

	for {
		select {
		case <-stop:
			return
		case <-timer.C:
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
			timer.Reset(nextKeepAliveDelay(ka.Interval(), keepAliveJitter))
		}
	}
}
