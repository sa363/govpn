//go:build windows

package winsvc

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

func discardLog() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// fakeSCM — подмена Service Control Manager для тестов Execute: канал
// команд r, канал статусов changes и код завершения Execute.
type fakeSCM struct {
	requests chan svc.ChangeRequest
	changes  chan svc.Status
	exit     chan uint32
	code     uint32
	exited   bool // код уже прочитан (см. expectExit)
}

// startExecute запускает Execute обработчика с заданным run и гарантирует
// его завершение после теста.
func startExecute(t *testing.T, run func(ctx context.Context, ready func()) error) *fakeSCM {
	t.Helper()
	s := &fakeSCM{
		requests: make(chan svc.ChangeRequest, 4),
		changes:  make(chan svc.Status, 8),
		exit:     make(chan uint32, 1),
	}
	h := &handler{run: run, log: discardLog()}
	go func() {
		_, code := h.Execute(nil, s.requests, s.changes)
		s.exit <- code
	}()
	t.Cleanup(func() { expectExit(t, s) })
	return s
}

func (s *fakeSCM) send(cmd svc.Cmd) {
	s.requests <- svc.ChangeRequest{Cmd: cmd, CurrentStatus: svc.Status{State: svc.Running}}
}

// expect ждёт следующий статус SCM и сверяет состояние.
func (s *fakeSCM) expect(t *testing.T, want svc.State) svc.Status {
	t.Helper()
	select {
	case st := <-s.changes:
		if st.State != want {
			t.Fatalf("service status = %v, want %v", st.State, want)
		}
		return st
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for service status %v", want)
		return svc.Status{}
	}
}

// expectNone проверяет, что новых статусов нет.
func (s *fakeSCM) expectNone(t *testing.T, why string) {
	t.Helper()
	select {
	case st := <-s.changes:
		t.Fatalf("unexpected service status %v %s", st.State, why)
	case <-time.After(100 * time.Millisecond):
	}
}

// expectExit ждёт завершения Execute и возвращает код ошибки. Повторный
// вызов возвращает тот же код: expectExit зовут и из тела теста, и из
// Cleanup (который гарантирует, что Execute не останется висеть).
func expectExit(t *testing.T, s *fakeSCM) uint32 {
	t.Helper()
	if !s.exited {
		select {
		case s.code = <-s.exit:
			s.exited = true
		case <-time.After(5 * time.Second):
			t.Fatal("Execute did not return")
		}
	}
	return s.code
}

// TestExecuteRunningThenStop: StartPending → Running после ready (ровно
// один раз, даже если ready вызвана дважды) → по команде Stop служба
// переходит в StopPending, run получает отмену контекста, и Execute
// завершается без ошибки. Interrogate возвращает текущий статус.
func TestExecuteRunningThenStop(t *testing.T) {
	stopped := make(chan struct{})
	s := startExecute(t, func(ctx context.Context, ready func()) error {
		ready()
		ready() // идемпотентна: второй Running не отправляется
		<-ctx.Done()
		close(stopped)
		return nil
	})

	s.expect(t, svc.StartPending)
	st := s.expect(t, svc.Running)
	if want := svc.AcceptStop | svc.AcceptShutdown; st.Accepts&want != want {
		t.Fatalf("accepted controls = %#x, want stop+shutdown", st.Accepts)
	}

	s.send(svc.Interrogate)
	s.expect(t, svc.Running)

	s.send(svc.Stop)
	s.expect(t, svc.StopPending)
	if code := expectExit(t, s); code != 0 {
		t.Fatalf("exit code = %d after clean stop, want 0", code)
	}
	select {
	case <-stopped:
	case <-time.After(3 * time.Second):
		t.Fatal("run context was not cancelled on stop")
	}
	s.expectNone(t, "after StopPending")
}

// TestExecuteInitFailure: ошибка run до готовности — это ошибка запуска
// службы (код exitInitFailed), Running не отправляется.
func TestExecuteInitFailure(t *testing.T) {
	s := startExecute(t, func(ctx context.Context, ready func()) error {
		return errors.New("listen pipe: access denied")
	})

	s.expect(t, svc.StartPending)
	if code := expectExit(t, s); code != exitInitFailed {
		t.Fatalf("exit code = %d, want %d (init failed)", code, exitInitFailed)
	}
	s.expectNone(t, "after init failure")
}

// TestExecuteRunFailureAfterReady: ошибка run после готовности — авария
// работающей службы (код exitRunFailed), чтобы SCM применил восстановление.
func TestExecuteRunFailureAfterReady(t *testing.T) {
	s := startExecute(t, func(ctx context.Context, ready func()) error {
		ready()
		return errors.New("unexpected exit")
	})

	s.expect(t, svc.StartPending)
	s.expect(t, svc.Running)
	if code := expectExit(t, s); code != exitRunFailed {
		t.Fatalf("exit code = %d, want %d (run failed)", code, exitRunFailed)
	}
}

// TestExecuteLateReadyIsIgnored: если ready опоздала (SCM уже потребовал
// остановку), Running после StopPending не отправляется.
func TestExecuteLateReadyIsIgnored(t *testing.T) {
	s := startExecute(t, func(ctx context.Context, ready func()) error {
		<-ctx.Done()
		ready()
		return nil
	})

	s.expect(t, svc.StartPending)
	s.send(svc.Shutdown)
	s.expect(t, svc.StopPending)
	if code := expectExit(t, s); code != 0 {
		t.Fatalf("exit code = %d after shutdown, want 0", code)
	}
	s.expectNone(t, "after StopPending (late ready must be ignored)")
}

// TestExecuteStopWaitsForRun: после Stop Execute ждёт завершения run —
// TUN закрывается и маршруты снимаются до отчёта об остановке.
func TestExecuteStopWaitsForRun(t *testing.T) {
	finish := make(chan struct{})
	s := startExecute(t, func(ctx context.Context, ready func()) error {
		ready()
		<-ctx.Done()
		<-finish // «закрываем TUN и снимаем маршруты»
		return nil
	})

	s.expect(t, svc.StartPending)
	s.expect(t, svc.Running)
	s.send(svc.Stop)
	s.expect(t, svc.StopPending)

	select {
	case code := <-s.exit:
		t.Fatalf("Execute returned %d before run finished", code)
	case <-time.After(150 * time.Millisecond):
	}

	close(finish)
	if code := expectExit(t, s); code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
}

// TestRunRefusesOutsideSCM: запуск `vpn-client service` из консоли (не
// SCM) — понятная ошибка, а не зависание в ожидании менеджера служб.
func TestRunRefusesOutsideSCM(t *testing.T) {
	err := Run(func(ctx context.Context, ready func()) error {
		t.Error("run must not be called outside SCM")
		return nil
	}, nil)
	if !errors.Is(err, ErrNotUnderSCM) {
		t.Fatalf("Run outside SCM = %v, want ErrNotUnderSCM", err)
	}
}

// TestServiceQueryNeedsNoElevation: Installed и State работают через
// минимальные права (SC_MANAGER_CONNECT + SERVICE_QUERY_STATUS) — под
// обычным пользователем mgr.Connect/OpenService дали бы отказ в доступе.
func TestServiceQueryNeedsNoElevation(t *testing.T) {
	installed, err := Installed()
	if err != nil {
		t.Fatalf("Installed: %v", err)
	}
	_, err = State()
	switch {
	case !installed && !errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST):
		t.Fatalf("State of absent service = %v, want ERROR_SERVICE_DOES_NOT_EXIST", err)
	case installed && err != nil:
		t.Fatalf("State of installed service: %v", err)
	}
}
