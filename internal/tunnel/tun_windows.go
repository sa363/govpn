//go:build windows
// +build windows

package tunnel

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wintun"
)

// wintunRingCapacity — размер кольцевого буфера сессии Wintun (4 MiB,
// как использует WireGuard). Должна быть степенью двойки в
// [RingCapacityMin, RingCapacityMax].
const wintunRingCapacity = 0x400000

// TUN — реализация TUN-интерфейса поверх драйвера Wintun (Windows).
//
// Требования:
//   - wintun.dll (официальный, подписанный) рядом с исполняемым файлом
//     или в System32;
//   - запуск от Administrator (создание адаптера и установка драйвера).
//
// Адаптер создаётся через wintun.CreateAdapter; при Close адаптер
// удаляется вместе с адресом и маршрутами (очистка post_down не нужна).
type TUN struct {
	name    string
	mtu     int
	adapter *wintun.Adapter
	session wintun.Session
	closed  atomic.Bool
	readMu  sync.Mutex // serializes reads; may block waiting for a packet
	writeMu sync.Mutex // serializes writes
}

// NewTUN создаёт Wintun-адаптер с заданным именем и MTU.
// Если адаптер с таким именем уже существует (после аварийного
// завершения), он переиспользуется. Имя ограничено AdapterNameMax-1.
func NewTUN(name string, mtu int) (*TUN, error) {
	if name == "" {
		return nil, fmt.Errorf("%w: name cannot be empty", ErrTUNInvalidName)
	}
	if len(name) >= wintun.AdapterNameMax {
		return nil, fmt.Errorf("%w: name %q exceeds maximum length %d", ErrTUNInvalidName, name, wintun.AdapterNameMax-1)
	}
	if mtu <= 0 {
		return nil, fmt.Errorf("%w: MTU must be positive, got %d", ErrTUNInvalidMTU, mtu)
	}

	adapter, err := wintun.CreateAdapter(name, "Wintun", nil)
	if err != nil {
		return nil, &ErrTUNCreateFailed{Name: name, Err: err}
	}

	session, err := adapter.StartSession(wintunRingCapacity)
	if err != nil {
		_ = adapter.Close()
		return nil, &ErrTUNCreateFailed{Name: name, Err: fmt.Errorf("start session: %w", err)}
	}

	return &TUN{
		name:    name,
		mtu:     mtu,
		adapter: adapter,
		session: session,
	}, nil
}

// Read читает IP-пакет из TUN-устройства в p.
// Блокируется до появления пакета или закрытия устройства.
// Возвращает ErrTUNClosed после Close.
func (t *TUN) Read(p []byte) (n int, err error) {
	t.readMu.Lock()
	defer t.readMu.Unlock()

	if t.closed.Load() {
		return 0, ErrTUNClosed
	}

	for {
		pkt, err := t.session.ReceivePacket()
		if err == nil {
			n = copy(p, pkt)
			t.session.ReleaseReceivePacket(pkt)
			return n, nil
		}

		if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
			// Кольцо пусто: ждём новый пакет или закрытие адаптера
			// (драйвер сигнализирует wait event при закрытии).
			if t.closed.Load() {
				return 0, ErrTUNClosed
			}
			_, waitErr := windows.WaitForSingleObject(t.session.ReadWaitEvent(), windows.INFINITE)
			if waitErr != nil {
				if t.closed.Load() {
					return 0, ErrTUNClosed
				}
				return 0, &ErrTUNReadFailed{Err: waitErr}
			}
			continue
		}

		if t.closed.Load() {
			return 0, ErrTUNClosed
		}
		return 0, &ErrTUNReadFailed{Err: err}
	}
}

// Write записывает IP-пакет p в TUN-устройство.
// Блокируется, пока в кольцевом буфере нет места.
// Возвращает ErrTUNClosed после Close.
func (t *TUN) Write(p []byte) (n int, err error) {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()

	if t.closed.Load() {
		return 0, ErrTUNClosed
	}

	pkt, err := t.session.AllocateSendPacket(len(p))
	if err != nil {
		if t.closed.Load() {
			return 0, ErrTUNClosed
		}
		return 0, &ErrTUNWriteFailed{Err: err}
	}
	copy(pkt, p)
	t.session.SendPacket(pkt)

	return len(p), nil
}

// Close завершает сессию и удаляет адаптер Wintun (вместе с адресом
// и маршрутами). Безопасен для многократного вызова: последующие
// вызовы возвращают ErrTUNClosed.
//
// Порядок завершения критичен: сначала сигналится wait event (пока
// сессия ещё жива), затем Close дожидается выхода Read/Write из
// C-вызовов wintun.dll (readMu/writeMu) и только после этого завершает
// сессию и закрывает адаптер. Иначе — гонка: разблокированный после
// session.End() читатель снова вызывает ReceivePacket с handle уже
// уничтоженной сессии, и драйвер падает с access violation (0xc0000005).
func (t *TUN) Close() error {
	if t.closed.Swap(true) {
		return ErrTUNClosed
	}

	// Сигналим receive event, чтобы читатель, ожидающий в
	// WaitForSingleObject, разблокировался, пока сессия ещё валидна:
	// после сигнала он выполнит ещё один ReceivePacket (вернёт
	// ERROR_NO_MORE_ITEMS), увидит closed и выйдет из цикла.
	waitEvent := t.session.ReadWaitEvent()
	if waitEvent != 0 {
		_ = windows.SetEvent(waitEvent)
	}

	// Дожидаемся выхода Read/Write из C-вызовов wintun.dll: после
	// захвата мьютексов ни один ReceivePacket/AllocateSendPacket
	// выполняться не будет, и сессию можно безопасно завершить.
	t.readMu.Lock()
	t.readMu.Unlock()
	t.writeMu.Lock()
	t.writeMu.Unlock()

	t.session.End()
	if err := t.adapter.Close(); err != nil {
		return &ErrTUNCloseFailed{Err: err}
	}
	return nil
}

// Name возвращает имя адаптера Wintun.
func (t *TUN) Name() string {
	return t.name
}

// MTU возвращает MTU интерфейса.
func (t *TUN) MTU() int {
	return t.mtu
}

// IsClosed возвращает, закрыт ли адаптер.
func (t *TUN) IsClosed() bool {
	return t.closed.Load()
}
