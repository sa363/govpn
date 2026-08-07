package server

import (
	"errors"
	"log/slog"
	"sync/atomic"

	"vpn/internal/protocol"
)

// packetQueueSize — вместимость очереди исходящих пакетов одного клиента.
// Медленный клиент (не успевающий читать из сети) начинает терять пакеты
// только после заполнения очереди; остальные клиенты не задерживаются.
const packetQueueSize = 1024

// queuedWriter буферизует IP-пакеты для одного клиента и записывает их
// в ProtocolConn из отдельной горутины (FIFO). WriteIPPacket никогда не
// блокируется на сетевой записи: при переполнении очереди пакет
// отбрасывается. Это устраняет head-of-line blocking — медленный клиент
// больше не тормозит раздачу пакетов остальным (finding #7).
//
// Пакеты копируются: вызывающий код (readTUN) передаёт переиспользуемый
// буфер, который будет перезаписан следующим чтением из TUN.
type queuedWriter struct {
	log   *slog.Logger
	pc    *protocol.ProtocolConn
	queue chan []byte
	drop  atomic.Uint64 // счётчик отброшенных пакетов (тесты/метрики)
}

// newQueuedWriter создаёт буферизующий writer и запускает его горутину.
// Остановка — автоматическая: при закрытии соединения канал pc.Done()
// закрывается, и writerLoop завершается.
func newQueuedWriter(pc *protocol.ProtocolConn, log *slog.Logger) *queuedWriter {
	w := &queuedWriter{
		log:   log,
		pc:    pc,
		queue: make(chan []byte, packetQueueSize),
	}
	go w.writerLoop()
	return w
}

// WriteIPPacket реализует router.PacketWriter. Неблокирующая: возвращается
// сразу после помещения пакета в очередь. При переполнении пакет
// отбрасывается (дроп — не ошибка маршрутизации).
func (w *queuedWriter) WriteIPPacket(packet []byte) error {
	if w.pc.IsClosed() {
		return errors.New("queued writer: connection closed")
	}
	pkt := append([]byte(nil), packet...)
	select {
	case w.queue <- pkt:
		return nil
	case <-w.pc.Done():
		return errors.New("queued writer: connection closed")
	default:
		n := w.drop.Add(1)
		if n == 1 || n%1000 == 0 {
			w.log.Warn("client queue overflow, dropping packet", "dropped", n)
		}
		return nil
	}
}

// writerLoop — единственная горутина, пишущая в pc (порядок FIFO).
// Сетевая запись может блокироваться, но это не влияет на других клиентов.
func (w *queuedWriter) writerLoop() {
	for {
		select {
		case pkt := <-w.queue:
			if err := w.pc.WriteIPPacket(pkt); err != nil {
				return
			}
		case <-w.pc.Done():
			return
		}
	}
}

// dropped возвращает число отброшенных пакетов (для тестов и метрик).
func (w *queuedWriter) dropped() uint64 { return w.drop.Load() }

// queued возвращает текущее число пакетов в очереди (для тестов и метрик).
func (w *queuedWriter) queued() int { return len(w.queue) }
