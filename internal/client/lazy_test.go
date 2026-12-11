package client

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
)

// initCounter — счётчик вызовов init для тестов Lazy; умеет отказывать.
type initCounter struct {
	mu   sync.Mutex
	n    int
	fail error
}

func (c *initCounter) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.n
}

func (c *initCounter) setFail(err error) {
	c.mu.Lock()
	c.fail = err
	c.mu.Unlock()
}

// newTestLazy — Lazy, чей init создаёт тестового клиента с отложенным TUN
// в режиме StartPaused (как это делает служба Windows).
func newTestLazy(t *testing.T, ctx context.Context, p *tunProbe) (*Lazy, *initCounter) {
	t.Helper()
	ic := &initCounter{}
	l := NewLazy(ctx, func(context.Context) (*Client, error) {
		ic.mu.Lock()
		ic.n++
		err := ic.fail
		ic.mu.Unlock()
		if err != nil {
			return nil, err
		}
		c, _, _ := newLazyTUNClient(t, p, true)
		return c, nil
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	return l, ic
}

// TestLazyIdleBeforeConnect: до первой команды connect клиент не создан —
// ни инициализации, ни TUN; состояние «приостановлен» без ошибок.
// Disconnect до инициализации — no-op.
func TestLazyIdleBeforeConnect(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p := &tunProbe{}
	l, ic := newTestLazy(t, ctx, p)

	l.Disconnect()

	if st := l.Status(); !st.Paused || st.Connected || st.LastError != "" {
		t.Fatalf("status before connect = %+v, want paused without errors", st)
	}
	if ic.count() != 0 {
		t.Fatalf("init called %d times before connect, want 0", ic.count())
	}
	if created, _ := p.counts(); created != 0 {
		t.Fatalf("TUN created %d times before connect, want 0", created)
	}
}

// TestLazyConnectInitError: ошибка конфигурации возвращается команде и
// видна в Status, процесс продолжает работать; после устранения ошибки
// следующий connect инициализирует клиента и устанавливает соединение.
func TestLazyConnectInitError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p := &tunProbe{}
	l, ic := newTestLazy(t, ctx, p)

	boom := errors.New("open client.yaml: file does not exist")
	ic.setFail(boom)
	if err := l.Connect(); !errors.Is(err, boom) {
		t.Fatalf("Connect = %v, want %v", err, boom)
	}
	if st := l.Status(); !st.Paused || !strings.Contains(st.LastError, boom.Error()) {
		t.Fatalf("status after init error = %+v, want paused with LastError", st)
	}
	if ic.count() != 1 {
		t.Fatalf("init called %d times, want 1", ic.count())
	}

	ic.setFail(nil)
	if err := l.Connect(); err != nil {
		t.Fatalf("Connect after fixing config: %v", err)
	}
	waitFor(t, "TUN creation", func() bool {
		created, _ := p.counts()
		return created == 1
	})
	// Клиент активен, а ошибка конфигурации больше не показывается: в
	// LastError — уже ошибка подключения (сервер теста недоступен).
	if st := l.Status(); st.Paused || strings.Contains(st.LastError, boom.Error()) {
		t.Fatalf("status after successful connect = %+v, want active without init error", st)
	}

	cancel()
	waitFor(t, "TUN close on shutdown", func() bool {
		_, closed := p.counts()
		return closed == 1
	})
}

// TestLazyInitOnce: повторные connect/disconnect работают с одним и тем же
// клиентом — конфиг читается один раз, адаптер не пересоздаётся.
func TestLazyInitOnce(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p := &tunProbe{}
	l, ic := newTestLazy(t, ctx, p)

	if err := l.Connect(); err != nil {
		t.Fatalf("first Connect: %v", err)
	}
	if err := l.Connect(); err != nil {
		t.Fatalf("second Connect: %v", err)
	}
	waitFor(t, "TUN creation", func() bool {
		created, _ := p.counts()
		return created == 1
	})

	l.Disconnect()
	if st := l.Status(); !st.Paused {
		t.Fatal("status is not paused after Disconnect")
	}

	if err := l.Connect(); err != nil {
		t.Fatalf("Connect after Disconnect: %v", err)
	}
	if st := l.Status(); st.Paused {
		t.Fatal("status is paused after resume")
	}
	if ic.count() != 1 {
		t.Fatalf("init called %d times, want 1 (config read once)", ic.count())
	}
	if created, _ := p.counts(); created != 1 {
		t.Fatalf("TUN created %d times, want 1 (adapter reused)", created)
	}

	cancel()
	waitFor(t, "TUN close on shutdown", func() bool {
		_, closed := p.counts()
		return closed == 1
	})
}

// TestLazyRunExitResetsClient: если Run клиента завершился до остановки
// процесса (init создал клиента без StartPaused, и TUN не создался), клиент
// отбрасывается, ошибка видна в Status, а следующий connect создаёт его
// заново — служба не остаётся с «мёртвым» клиентом.
func TestLazyRunExitResetsClient(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	boom := errors.New("wintun is not available")
	p := &tunProbe{fail: boom}
	ic := &initCounter{}
	l := NewLazy(ctx, func(context.Context) (*Client, error) {
		ic.n++
		c, _, _ := newLazyTUNClient(t, p, false) // без StartPaused: ошибка TUN фатальна для Run
		return c, nil
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))

	if err := l.Connect(); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	waitFor(t, "client reset after Run exit", func() bool {
		st := l.Status()
		return st.Paused && strings.Contains(st.LastError, "client stopped") &&
			strings.Contains(st.LastError, boom.Error())
	})

	if err := l.Connect(); err != nil {
		t.Fatalf("Connect after client reset: %v", err)
	}
	if ic.count() != 2 {
		t.Fatalf("init called %d times, want 2 (client re-created)", ic.count())
	}
}
