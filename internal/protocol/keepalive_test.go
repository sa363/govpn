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

// TestKeepAlivePadding: keep-alive несёт случайный паддинг (размер по
// умолчанию), SetPadSize(-1) отключает его.
func TestKeepAlivePadding(t *testing.T) {
	ka := NewKeepAlive(time.Second, 3*time.Second)

	f1 := ka.GenerateFrame()
	f2 := ka.GenerateFrame()
	if len(f1.Payload) != defaultKeepAlivePadSize || len(f2.Payload) != defaultKeepAlivePadSize {
		t.Fatalf("padding sizes = %d/%d, want %d", len(f1.Payload), len(f2.Payload), defaultKeepAlivePadSize)
	}
	if string(f1.Payload) == string(f2.Payload) {
		t.Fatal("padding must be random, frames are identical")
	}

	ka.SetPadSize(-1)
	if got := len(ka.GenerateFrame().Payload); got != 0 {
		t.Fatalf("padding after disable = %d, want 0", got)
	}
}

// TestNextKeepAliveDelay: джиттер укладывается в ±20% от интервала и
// реально различается между вызовами.
func TestNextKeepAliveDelay(t *testing.T) {
	const base = 100 * time.Millisecond
	seen := make(map[time.Duration]struct{})
	for i := 0; i < 1000; i++ {
		d := nextKeepAliveDelay(base, 0.2)
		if d < 80*time.Millisecond || d > 120*time.Millisecond {
			t.Fatalf("delay = %v, want within [80ms, 120ms]", d)
		}
		seen[d] = struct{}{}
	}
	if len(seen) < 10 {
		t.Fatalf("only %d distinct delays, jitter not applied", len(seen))
	}
}

// TestNextKeepAliveDelayDisabled: без джиттера возвращается интервал.
func TestNextKeepAliveDelayDisabled(t *testing.T) {
	if got := nextKeepAliveDelay(2*time.Second, 0); got != 2*time.Second {
		t.Fatalf("delay = %v, want 2s", got)
	}
}