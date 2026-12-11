//go:build windows

// Package winsvc запускает VPN-клиент как службу Windows и сообщает её
// состояние. Состояние нужно vpn-tray: по нему tray понимает, что демоном
// управляет SCM (служба установлена), а не сам tray.
package winsvc

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"

	"golang.org/x/sys/windows/svc"
)

// Name — имя службы в Service Control Manager. Его же использует
// установщик (deploy/windows/product.wxs).
const Name = "govpn-client"

// Служебные коды завершения (service-specific exit codes): SCM записывает
// их в системный журнал; по коду видно, упал запуск или уже работающая
// служба.
const (
	exitInitFailed = 1 // run завершился с ошибкой до состояния Running
	exitRunFailed  = 2 // run завершился с ошибкой после состояния Running
)

// ErrNotUnderSCM возвращается Run, когда процесс запущен не Service
// Control Manager.
var ErrNotUnderSCM = errors.New("winsvc: not started by the service control manager; run the service with `sc start " + Name + "`")

// Run выполняет run как службу Windows и блокируется до её остановки.
// Если процесс запущен не SCM (запуск из консоли), возвращает ErrNotUnderSCM.
//
// run вызывается сразу после перевода службы в StartPending. ready нужно
// вызвать, когда служба готова принимать команды (IPC-канал слушается): до
// этого служба считается запускающейся, и ошибка run — это ошибка запуска.
// После ready ошибка run останавливает службу с кодом ошибки — SCM
// перезапустит её по настройкам восстановления. Команда Stop или Shutdown
// отменяет ctx и ждёт завершения run.
func Run(run func(ctx context.Context, ready func()) error, log *slog.Logger) error {
	if log == nil {
		log = slog.Default()
	}
	inService, err := svc.IsWindowsService()
	if err != nil {
		return fmt.Errorf("winsvc: detect service mode: %w", err)
	}
	if !inService {
		return ErrNotUnderSCM
	}
	return svc.Run(Name, &handler{run: run, log: log})
}

// handler — реализация svc.Handler для службы клиента.
//
// Статусы в changes пишутся и горутиной run (ready → Running), и Execute
// (ответы SCM), поэтому каждая отправка идёт под мьютексом: Running не
// может уйти после StopPending, даже если ready опоздала.
type handler struct {
	run func(ctx context.Context, ready func()) error
	log *slog.Logger

	mu       sync.Mutex
	running  bool // SCM уже сообщил Running
	stopping bool // SCM уже потребовал остановку
}

// Execute реализует svc.Handler: StartPending → Running (после ready) →
// StopPending → Stopped. Возвращает service-specific код ошибки, если run
// завершился с ошибкой; итоговый Stopped отправляет сам пакет svc.
func (h *handler) Execute(args []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (svcSpecific bool, exitCode uint32) {
	changes <- svc.Status{State: svc.StartPending}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// ready идемпотентна: повторный вызов из run не отправляет Running
	// второй раз.
	var readyOnce sync.Once
	ready := func() {
		readyOnce.Do(func() {
			h.mu.Lock()
			defer h.mu.Unlock()
			if h.stopping {
				return // SCM уже потребовал остановку
			}
			h.running = true
			changes <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
		})
	}

	// runErr пишется горутиной run до закрытия done и читается после него.
	done := make(chan struct{})
	var runErr error
	go func() {
		defer close(done)
		runErr = h.run(ctx, ready)
	}()

	// failure возвращает код ошибки run: запуск или уже работающая служба.
	failure := func() uint32 {
		h.log.Error("service body exited with error", "error", runErr)
		h.mu.Lock()
		defer h.mu.Unlock()
		if !h.running {
			return exitInitFailed
		}
		return exitRunFailed
	}

	for {
		select {
		case <-done:
			// run завершился сам, без команды SCM.
			if runErr != nil {
				return true, failure()
			}
			return false, 0

		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				h.mu.Lock()
				changes <- c.CurrentStatus
				h.mu.Unlock()

			case svc.Stop, svc.Shutdown:
				h.mu.Lock()
				h.stopping = true
				changes <- svc.Status{State: svc.StopPending}
				h.mu.Unlock()

				cancel()
				<-done // ждём run: корректное закрытие TUN и снятие маршрутов
				if runErr != nil {
					return true, failure()
				}
				return false, 0
			}
		}
	}
}
