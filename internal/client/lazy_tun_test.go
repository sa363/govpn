package client

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"vpn/internal/tunnel"
)

// probeTUN — TUN для тестов Run: чтение блокируется до закрытия (читатель
// не крутится вхолостую), Close считает закрытия адаптера.
type probeTUN struct {
	probe *tunProbe
	done  chan struct{}
	once  sync.Once
}

func (t *probeTUN) Read(p []byte) (int, error) {
	<-t.done
	return 0, io.EOF
}

func (t *probeTUN) Write(p []byte) (int, error) { return len(p), nil }

func (t *probeTUN) Close() error {
	t.once.Do(func() {
		t.probe.countClosed()
		close(t.done)
	})
	return nil
}

func (t *probeTUN) Name() string { return "probe0" }

func (t *probeTUN) MTU() int { return 1400 }

// tunProbe — фабрика TUN для тестов ленивого создания: считает созданные
// адаптеры, умеет отказывать и задерживать создание.
type tunProbe struct {
	mu      sync.Mutex
	created int
	closed  int
	fail    error

	// entered — необязательный сигнал «фабрика вызвана» (ёмкость 1).
	entered chan struct{}
	// gate — если задан, создание ждёт закрытия канала: имитирует паузу,
	// пришедшую во время создания адаптера.
	gate chan struct{}
}

func (p *tunProbe) factory() (tunnel.Tunnel, error) {
	if p.entered != nil {
		p.entered <- struct{}{}
	}
	if p.gate != nil {
		<-p.gate
	}
	p.mu.Lock()
	err := p.fail
	p.mu.Unlock()
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	p.created++
	p.mu.Unlock()
	return &probeTUN{probe: p, done: make(chan struct{})}, nil
}

func (p *tunProbe) countClosed() {
	p.mu.Lock()
	p.closed++
	p.mu.Unlock()
}

func (p *tunProbe) setFail(err error) {
	p.mu.Lock()
	p.fail = err
	p.mu.Unlock()
}

func (p *tunProbe) counts() (created, closed int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.created, p.closed
}

// newLazyTUNClient — клиент для тестов Run: адрес сервера — закрытый
// локальный порт (подключение сразу падает), маршруты заменены моками,
// чтобы тесты не трогали реальные netsh/netlink.
func newLazyTUNClient(t *testing.T, p *tunProbe, startPaused bool) (*Client, *removeRecorder, *reapplyRecorder) {
	t.Helper()

	rm := &removeRecorder{}
	rr := &reapplyRecorder{}
	c, err := New(&tls.Config{}, Options{
		ServerAddr:        "127.0.0.1:1",
		LocalAddr:         "10.0.0.2/24",
		RemoteAddr:        "10.0.0.1",
		Transport:         "tcp",
		TUNFactory:        p.factory,
		StartPaused:       startPaused,
		ReconnectInterval: 20 * time.Millisecond,
		NetworkOps: &NetworkOps{
			RemoveRoutes: func(name string, cfg *tunnel.InterfaceConfig) error {
				rm.add(name, cfg.Address)
				return nil
			},
			ReapplyRoutes: func(name string, cfg *tunnel.InterfaceConfig) error {
				rr.add(name, cfg.Address)
				return nil
			},
		},
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return c, rm, rr
}

// runHandle — запущенный в горутине Run.
type runHandle struct {
	cancel context.CancelFunc
	done   chan error
	stop   sync.Once
	err    error
}

// finish отменяет контекст и ждёт завершения Run, возвращая его результат.
// Идемпотентна: вызывается и из тела теста, и из Cleanup (чтобы тест не
// оставил горутин).
func (h *runHandle) finish(t *testing.T) error {
	t.Helper()
	h.stop.Do(func() {
		h.cancel()
		select {
		case h.err = <-h.done:
		case <-time.After(5 * time.Second):
			t.Error("Run did not exit after context cancel")
		}
	})
	return h.err
}

// runAsync запускает Run в горутине и гарантирует его завершение после
// теста (см. finish).
func runAsync(t *testing.T, c *Client) *runHandle {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	h := &runHandle{cancel: cancel, done: make(chan error, 1)}
	go func() { h.done <- c.Run(ctx) }()

	t.Cleanup(func() { _ = h.finish(t) })
	return h
}

// waitFor опрашивает cond до истинности; дольше waitTimeout — падение теста.
const waitTimeout = 3 * time.Second

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(waitTimeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// TestRunStartPausedStaysIdle: клиент, стартовавший в режиме ожидания
// (StartPaused), не создаёт TUN и не подключается, пока tray не пришлёт
// возобновление. Выход по отмене контекста — без создания адаптера.
func TestRunStartPausedStaysIdle(t *testing.T) {
	p := &tunProbe{}
	c, rm, _ := newLazyTUNClient(t, p, true)
	run := runAsync(t, c)

	time.Sleep(150 * time.Millisecond)
	if created, _ := p.counts(); created != 0 {
		t.Fatalf("TUN created %d times while paused, want 0", created)
	}
	if st := c.Status(); !st.Paused || st.Connected {
		t.Fatalf("status while idle = connected=%v paused=%v, want disconnected+paused", st.Connected, st.Paused)
	}
	if rm.len() != 0 {
		t.Fatalf("removeRoutes calls while idle = %d, want 0 (no routes exist)", rm.len())
	}

	if err := run.finish(t); err != nil {
		t.Fatalf("Run = %v after cancel, want nil", err)
	}
	if created, closed := p.counts(); created != 0 || closed != 0 {
		t.Fatalf("TUN created=%d closed=%d, want 0/0", created, closed)
	}
}

// TestRunStartPausedCreatesTUNOnResume: первое возобновление (tray
// «connect») создаёт адаптер ровно один раз; повторные переподключения его
// переиспользуют; при выходе адаптер закрывается.
func TestRunStartPausedCreatesTUNOnResume(t *testing.T) {
	p := &tunProbe{}
	c, _, _ := newLazyTUNClient(t, p, true)
	run := runAsync(t, c)

	c.SetPaused(false)
	waitFor(t, "TUN creation", func() bool {
		created, _ := p.counts()
		return created == 1
	})
	if st := c.Status(); st.Paused {
		t.Fatal("status is paused after resume, want active")
	}

	// Сервер недоступен — клиент переподключается, не пересоздавая адаптер.
	time.Sleep(150 * time.Millisecond)
	if created, _ := p.counts(); created != 1 {
		t.Fatalf("TUN created %d times across reconnects, want 1", created)
	}

	if err := run.finish(t); err != nil {
		t.Fatalf("Run = %v after cancel, want nil", err)
	}
	if created, closed := p.counts(); created != 1 || closed != 1 {
		t.Fatalf("TUN created=%d closed=%d, want 1/1", created, closed)
	}
}

// TestRunStartPausedTUNErrorKeepsWaiting: при StartPaused ошибка создания
// TUN не завершает Run — клиент возвращается в режим ожидания, ошибка
// видна в Status, а следующее возобновление повторяет попытку.
func TestRunStartPausedTUNErrorKeepsWaiting(t *testing.T) {
	boom := errors.New("wintun is not available")
	p := &tunProbe{fail: boom}
	c, _, _ := newLazyTUNClient(t, p, true)
	run := runAsync(t, c)

	c.SetPaused(false)
	waitFor(t, "pause after TUN error", func() bool {
		st := c.Status()
		return st.Paused && st.LastError != ""
	})
	if st := c.Status(); !strings.Contains(st.LastError, boom.Error()) {
		t.Fatalf("LastError = %q, want it to contain %q", st.LastError, boom)
	}

	// Ошибка устранена (например, появились права): connect повторяет
	// попытку и доходит до подключения.
	p.setFail(nil)
	c.SetPaused(false)
	waitFor(t, "TUN creation on retry", func() bool {
		created, _ := p.counts()
		return created == 1
	})

	// Run всё это время ждал, а не завершился с ошибкой.
	if err := run.finish(t); err != nil {
		t.Fatalf("Run = %v after cancel, want nil (no exit on TUN error)", err)
	}
	if _, closed := p.counts(); closed != 1 {
		t.Fatalf("TUN closed %d times, want 1", closed)
	}
}

// TestRunTUNErrorFatalWithoutStartPaused: в консольном режиме (systemd,
// запуск вручную) ошибка создания TUN, как и раньше, завершает Run с
// ошибкой — процесс падает и перезапускается администратором системы.
func TestRunTUNErrorFatalWithoutStartPaused(t *testing.T) {
	boom := errors.New("create adapter: access denied")
	p := &tunProbe{fail: boom}
	c, _, _ := newLazyTUNClient(t, p, false)

	err := c.Run(context.Background())
	if !errors.Is(err, boom) {
		t.Fatalf("Run = %v, want error wrapping %v", err, boom)
	}
	if created, _ := p.counts(); created != 0 {
		t.Fatalf("TUN created %d times after fatal error, want 0", created)
	}
}

// TestRunPauseDuringTUNSetup: пауза (tray «disconnect»), пришедшая, пока
// адаптер ещё создавался, не теряется — настроенные при создании маршруты
// снимаются, подключение не устанавливается. После возобновления адаптер
// переиспользуется, маршруты восстанавливаются.
func TestRunPauseDuringTUNSetup(t *testing.T) {
	p := &tunProbe{entered: make(chan struct{}, 1), gate: make(chan struct{})}
	c, rm, rr := newLazyTUNClient(t, p, true)
	run := runAsync(t, c)

	c.SetPaused(false)
	<-p.entered // фабрика вызвана, адаптер ещё не создан

	c.SetPaused(true) // пауза: SetPaused не видит c.tunnel и пропускает маршруты
	close(p.gate)     // создание завершается

	waitFor(t, "route removal after pause during setup", func() bool { return rm.len() == 1 })
	if got := rm.at(0); got != "probe0:10.0.0.2/24" {
		t.Fatalf("removeRoutes called with %q, want probe0:10.0.0.2/24", got)
	}
	if st := c.Status(); !st.Paused {
		t.Fatal("status is not paused after pause during setup")
	}
	if rr.len() != 0 {
		t.Fatalf("reapplyRoutes calls while paused = %d, want 0", rr.len())
	}

	c.SetPaused(false)
	waitFor(t, "route restore after resume", func() bool { return rr.len() == 1 })
	if created, _ := p.counts(); created != 1 {
		t.Fatalf("TUN created %d times, want 1 (adapter reused after pause)", created)
	}

	if err := run.finish(t); err != nil {
		t.Fatalf("Run = %v after cancel, want nil", err)
	}
	if created, closed := p.counts(); created != 1 || closed != 1 {
		t.Fatalf("TUN created=%d closed=%d, want 1/1", created, closed)
	}
}
