package server

import (
	"bytes"
	"io"
	"log/slog"
	"net"
	"sync"
	"testing"

	"vpn/internal/protocol"
)

// newPipePair создаёт пару ProtocolConn поверх net.Pipe.
func newPipePair(t *testing.T) (*protocol.ProtocolConn, *protocol.ProtocolConn) {
	t.Helper()
	a, b := net.Pipe()
	pcA := protocol.NewProtocolConn(a, protocol.ProtocolOptions{})
	pcB := protocol.NewProtocolConn(b, protocol.ProtocolOptions{})
	t.Cleanup(func() {
		_ = pcA.Close()
		_ = pcB.Close()
	})
	return pcA, pcB
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// TestQueuedWriterDeliversInOrder проверяет FIFO-доставку пакетов
// активному клиенту без потерь.
func TestQueuedWriterDeliversInOrder(t *testing.T) {
	pcW, pcR := newPipePair(t)
	w := newQueuedWriter(pcW, discardLogger())

	got := make([][]byte, 0, 5)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 5; i++ {
			p, err := pcR.ReadIPPacket()
			if err != nil {
				return
			}
			got = append(got, append([]byte(nil), p...))
		}
	}()

	for i := 0; i < 5; i++ {
		if err := w.WriteIPPacket([]byte{byte(i)}); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
	}
	wg.Wait()

	if len(got) != 5 {
		t.Fatalf("expected 5 packets, got %d", len(got))
	}
	for i := range got {
		if !bytes.Equal(got[i], []byte{byte(i)}) {
			t.Fatalf("packet %d mismatch: %v", i, got[i])
		}
	}
	if w.dropped() != 0 {
		t.Fatalf("unexpected drops: %d", w.dropped())
	}
}

// TestQueuedWriterDropsOnOverflow проверяет, что при нечитающем клиенте
// WriteIPPacket не блокируется: очередь заполняется, лишние пакеты
// отбрасываются (медленный клиент не тормозит readTUN).
func TestQueuedWriterDropsOnOverflow(t *testing.T) {
	pcW, pcR := newPipePair(t)
	w := newQueuedWriter(pcW, discardLogger())

	// Читатель не запущен: writerLoop блокируется на сетевой записи первого
	// пакета (net.Pipe синхронный), очередь заполняется, остальное — дроп.
	for i := 0; i < packetQueueSize+500; i++ {
		if err := w.WriteIPPacket(bytes.Repeat([]byte{byte(i)}, 100)); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
	}

	if w.dropped() == 0 {
		t.Fatal("expected drops on overflow")
	}
	if w.queued() > packetQueueSize {
		t.Fatalf("queue exceeded capacity: %d", w.queued())
	}

	// Закрываем соединение — writerLoop должен завершиться по pc.Done().
	_ = pcR.Close()
}

// TestQueuedWriterStopsOnClose проверяет, что writerLoop завершается
// при закрытии соединения (нет утечки горутины).
func TestQueuedWriterStopsOnClose(t *testing.T) {
	pcW, pcR := newPipePair(t)
	w := newQueuedWriter(pcW, discardLogger())

	// Пишем пакет, чтобы writerLoop был заблокирован на записи.
	if err := w.WriteIPPacket([]byte("x")); err != nil {
		t.Fatalf("write: %v", err)
	}

	_ = pcW.Close()
	_ = pcR.Close()

	// После закрытия WriteIPPacket возвращает ошибку через pc.Done().
	if err := w.WriteIPPacket([]byte("y")); err == nil {
		t.Fatal("expected error after close")
	}
}
