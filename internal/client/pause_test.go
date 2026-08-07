package client

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"vpn/internal/tunnel"
)

// removeRecorder записывает вызовы снятия маршрутов (removeRoutes):
// пары "имя-интерфейса:адрес" в порядке вызовов.
type removeRecorder struct {
	mu    sync.Mutex
	calls []string
}

func (r *removeRecorder) add(name, addr string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, fmt.Sprintf("%s:%s", name, addr))
}

func (r *removeRecorder) len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.calls)
}

func (r *removeRecorder) at(i int) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls[i]
}

// newPauseTestClient создаёт клиент с моками снятия/восстановления
// маршрутов для тестов паузы (tray «disconnect»/«connect»).
func newPauseTestClient(t *testing.T) (*Client, *fakeTUN, *removeRecorder, *reapplyRecorder) {
	t.Helper()
	c, tun, _, _, rr := newAssignTestClient(t)

	rm := &removeRecorder{}
	c.removeRoutes = func(name string, cfg *tunnel.InterfaceConfig) error {
		rm.add(name, cfg.Address)
		return nil
	}
	return c, tun, rm, rr
}

// TestSetPausedRemovesRoutes: пауза (tray «disconnect») разрывает
// соединение и снимает маршруты туннеля (default через туннель и
// блокировка IPv6 иначе блокировали бы сеть после разрыва). Идемпотентна.
func TestSetPausedRemovesRoutes(t *testing.T) {
	c, tun, rm, _ := newPauseTestClient(t)

	c.SetPaused(true)

	if rm.len() != 1 || rm.at(0) != "vpnclient0:10.0.0.10/24" {
		t.Fatalf("removeRoutes calls = %d, want [vpnclient0:10.0.0.10/24]", rm.len())
	}
	c.mu.Lock()
	paused, down, resume := c.paused, c.routesDown, c.resumeCh
	c.mu.Unlock()
	if !paused {
		t.Fatal("paused = false, want true")
	}
	if !down {
		t.Fatal("routesDown = false, want true (routes must be restored before reconnect)")
	}
	if resume == nil {
		t.Fatal("resumeCh = nil, want non-nil during pause")
	}

	// Повторная пауза — идемпотентна (без повторного снятия маршрутов).
	c.SetPaused(true)
	if rm.len() != 1 {
		t.Fatalf("removeRoutes calls after duplicate pause = %d, want 1", rm.len())
	}

	// Возобновление (tray «connect») закрывает resumeCh.
	c.SetPaused(false)
	c.mu.Lock()
	paused, resume = c.paused, c.resumeCh
	c.mu.Unlock()
	if paused {
		t.Fatal("paused = true after resume, want false")
	}
	if resume != nil {
		t.Fatal("resumeCh = non-nil after resume, want nil")
	}

	_ = tun
}

// TestSetPausedNoTUN: пауза до создания TUN (клиент ещё не в Run) — не
// ошибка и без снятия маршрутов (их не существует).
func TestSetPausedNoTUN(t *testing.T) {
	c, _, rm, _ := newPauseTestClient(t)
	c.tunnel = nil

	c.SetPaused(true)
	if rm.len() != 0 {
		t.Fatalf("removeRoutes calls = %d, want 0 (no tunnel)", rm.len())
	}
	c.mu.Lock()
	down := c.routesDown
	c.mu.Unlock()
	if down {
		t.Fatal("routesDown = true without tunnel, want false")
	}
}

// TestRestoreRoutesIfNeeded: перед подключением после паузы маршруты
// восстанавливаются, флаг routesDown сбрасывается.
func TestRestoreRoutesIfNeeded(t *testing.T) {
	c, _, rm, rr := newPauseTestClient(t)
	c.SetPaused(true)
	if rm.len() != 1 {
		t.Fatalf("removeRoutes calls = %d, want 1", rm.len())
	}

	c.restoreRoutesIfNeeded()

	if rr.len() != 1 || rr.at(0) != "vpnclient0:10.0.0.10/24" {
		t.Fatalf("reapplyRoutes calls = %d, want [vpnclient0:10.0.0.10/24]", rr.len())
	}
	c.mu.Lock()
	down := c.routesDown
	c.mu.Unlock()
	if down {
		t.Fatal("routesDown = true after restore, want false")
	}

	// Повторный вызов — no-op (флаг сброшен).
	c.restoreRoutesIfNeeded()
	if rr.len() != 1 {
		t.Fatalf("reapplyRoutes calls after second restore = %d, want 1", rr.len())
	}
}

// TestRestoreRoutesIfNeededError: при ошибке восстановления флаг не
// сбрасывается — следующая итерация попробует снова.
func TestRestoreRoutesIfNeededError(t *testing.T) {
	c, _, rm, rr := newPauseTestClient(t)
	c.SetPaused(true)
	if rm.len() != 1 {
		t.Fatalf("removeRoutes calls = %d, want 1", rm.len())
	}

	c.reapplyRoutes = func(name string, cfg *tunnel.InterfaceConfig) error {
		return errors.New("reapply failed")
	}
	c.restoreRoutesIfNeeded()
	if rr.len() != 0 {
		t.Fatalf("reapplyRoutes calls = %d, want 0 (mock error)", rr.len())
	}
	c.mu.Lock()
	down := c.routesDown
	c.mu.Unlock()
	if !down {
		t.Fatal("routesDown = false after failed restore, want true (retry next iteration)")
	}
}

// TestWaitPaused: waitPaused блокируется во время паузы и возвращает false
// после возобновления (tray «connect»); при отмене контекста — true.
func TestWaitPaused(t *testing.T) {
	c, _, _, _ := newPauseTestClient(t)
	c.SetPaused(true)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan bool, 1)
	go func() { done <- c.waitPaused(ctx) }()

	select {
	case got := <-done:
		t.Fatalf("waitPaused returned %v while paused, want block", got)
	case <-time.After(50 * time.Millisecond):
	}

	c.SetPaused(false)
	select {
	case got := <-done:
		if got {
			t.Fatalf("waitPaused = %v after resume, want false", got)
		}
	case <-time.After(time.Second):
		t.Fatal("waitPaused did not return after resume")
	}
}

// TestWaitPausedCancel: при отмене контекста во время паузы waitPaused
// возвращает true (Run завершается).
func TestWaitPausedCancel(t *testing.T) {
	c, _, _, _ := newPauseTestClient(t)
	c.SetPaused(true)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan bool, 1)
	go func() { done <- c.waitPaused(ctx) }()

	cancel()
	select {
	case got := <-done:
		if !got {
			t.Fatalf("waitPaused = %v after cancel, want true", got)
		}
	case <-time.After(time.Second):
		t.Fatal("waitPaused did not return after context cancel")
	}
}

// TestWaitPausedNotPaused: без паузы — немедленный false.
func TestWaitPausedNotPaused(t *testing.T) {
	c, _, _, _ := newPauseTestClient(t)
	if got := c.waitPaused(context.Background()); got {
		t.Fatal("waitPaused = true without pause, want false")
	}
}
