package protocol

import (
	"net"
	"testing"
	"time"
)

// TestKeepAliveNoBackgroundGoroutine защищает от регрессии «двух горутин
// keep-alive на соединение»: NewProtocolConn не должен стартовать фоновый
// цикл (мёртвый run()), конкурирующий за интервал с keepAliveLoop.
// Единственная отправка — через StartKeepAliveLoop.
func TestKeepAliveNoBackgroundGoroutine(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()

	pc := NewProtocolConn(a, ProtocolOptions{KeepAliveInterval: 20 * time.Millisecond})
	defer pc.Close()

	ka := pc.KeepAlive()
	if ka == nil {
		t.Fatal("keep-alive not initialized")
	}

	// Если бы фоновая горутина стартовала, она бы двигала lastSent/counter
	// через интервал. За два интервала счётчик обязан остаться нулевым.
	time.Sleep(2 * ka.Interval())
	if got := ka.Counter(); got != 0 {
		t.Fatalf("background keep-alive goroutine is running: counter = %d, want 0", got)
	}
}

// TestKeepAliveLoopSendsFrames проверяет, что StartKeepAliveLoop реально
// отправляет keep-alive кадры. До удаления мёртвого run() обе горутины
// конкурировали за lastSent, и кадры могли не отправляться вовсе.
func TestKeepAliveLoopSendsFrames(t *testing.T) {
	a, b := net.Pipe()
	pcA := NewProtocolConn(a, ProtocolOptions{
		KeepAliveInterval: 20 * time.Millisecond,
		KeepAliveTimeout:  time.Second,
	})
	defer pcA.Close()

	pcB := NewProtocolConn(b, ProtocolOptions{})
	defer pcB.Close()

	stop, err := pcA.StartKeepAliveLoop()
	if err != nil {
		t.Fatalf("StartKeepAliveLoop: %v", err)
	}
	defer stop()

	got := make(chan struct{}, 1)
	go func() {
		for {
			frame, err := pcB.ReadFrame()
			if err != nil {
				return
			}
			if frame.IsKeepAlive() {
				got <- struct{}{}
				return
			}
		}
	}()

	select {
	case <-got:
		// keep-alive кадр доставлен.
	case <-time.After(2 * time.Second):
		t.Fatal("no keep-alive frame received within 2s")
	}
}
