//go:build linux
// +build linux

package tunnel

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	tunDevicePath = "/dev/net/tun"
	ifrNameSize   = 16 // IFNAMSIZ on Linux

	// pollTimeoutMs — таймаут poll в миллисекундах. Неблокирующий fd
	// опрашивается с этим периодом, что позволяет Read/Write замечать
	// закрытие устройства и не висеть навсегда (close(2) из другой
	// горутины не прерывает блокирующий read/write на Linux).
	pollTimeoutMs = 200
)

// ifreq is the ioctl request structure for TUNSETIFF.
type ifreq struct {
	Name    [ifrNameSize]byte
	Flags   uint16
	Padding [14]byte // padding to match struct ifreq size on Linux (16 + 2 + 14 = 32 bytes on x86_64)
}

// TUN represents a Linux TUN device for L3 IP packet tunneling.
type TUN struct {
	name    string
	mtu     int
	fd      int
	closed  atomic.Bool
	readMu  sync.Mutex // serializes reads; may block waiting for a packet
	writeMu sync.Mutex // serializes writes
}

// NewTUN creates a new TUN interface with the given MTU. The interface name
// is chosen by the kernel (first free tunN: tun0, tun1, ...) — the name is
// not configured upfront. This removes collisions with busy interface names
// (another VPN client, leftover processes): the kernel atomically assigns
// the first free tunN, no busy-name fallback logic is needed. The actual
// name is available via TUN.Name() and is used by all configuration
// operations (address, MTU, routes).
func NewTUN(mtu int) (*TUN, error) {
	if mtu <= 0 {
		return nil, fmt.Errorf("%w: MTU must be positive, got %d", ErrTUNInvalidMTU, mtu)
	}

	// Открываем в неблокирующем режиме: иначе Close() не сможет прервать
	// Read, заблокированный в ожидании пакета (см. Read/Write и pollTimeoutMs).
	fd, err := unix.Open(tunDevicePath, unix.O_RDWR|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, &ErrTUNCreateFailed{Name: "", Err: err}
	}

	tun := &TUN{
		mtu: mtu,
		fd:  fd,
	}

	if err := tun.setInterfaceFlags(); err != nil {
		tun.closeFD()
		return nil, err
	}

	return tun, nil
}

// setInterfaceFlags configures the TUN interface with IFF_TUN | IFF_NO_PI flags.
// The request name is left empty: the kernel assigns the first free tunN and
// writes the actual name back into req.Name.
func (t *TUN) setInterfaceFlags() error {
	var req ifreq
	req.Flags = unix.IFF_TUN | unix.IFF_NO_PI

	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(t.fd), unix.TUNSETIFF, uintptr(unsafe.Pointer(&req)))
	if errno != 0 {
		return &ErrTUNCreateFailed{Name: t.name, Err: errno}
	}

	// Фактическое имя интерфейса, назначенное ядром (tun0, tun1, ...).
	if n := cstrlen(req.Name[:]); n > 0 {
		t.name = string(req.Name[:n])
	}

	// Disable checksum offload
	if err := t.setNoChecksum(); err != nil {
		return err
	}

	return nil
}

// cstrlen возвращает длину NUL-терминированной строки (C-строки).
func cstrlen(b []byte) int {
	for i, c := range b {
		if c == 0 {
			return i
		}
	}
	return len(b)
}

// setNoChecksum disables checksum offload on the TUN device.
func (t *TUN) setNoChecksum() error {
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(t.fd), unix.TUNSETNOCSUM, 1)
	if errno != 0 {
		return &ErrTUNConfigureFailed{Name: t.name, Err: fmt.Errorf("TUNSETNOCSUM: %w", errno)}
	}
	return nil
}

// Read reads an IP packet from the TUN device into p.
// Returns the number of bytes read and any error encountered.
// Returns ErrTUNClosed if the device has been closed.
// Использует отдельный readMu: ожидание пакета может блокироваться
// сколь угодно долго и не должно блокировать параллельную запись.
func (t *TUN) Read(p []byte) (n int, err error) {
	t.readMu.Lock()
	defer t.readMu.Unlock()

	for {
		if t.closed.Load() {
			return 0, ErrTUNClosed
		}

		n, err = unix.Read(t.fd, p)
		if err == nil {
			return n, nil
		}

		// Неблокирующий fd: данных пока нет — ждём POLLIN с таймаутом.
		// Каждый таймаут проверяем закрытие, чтобы Close() из другой
		// горутины гарантированно разблокировал Read.
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) {
			if _, perr := unix.Poll([]unix.PollFd{{Fd: int32(t.fd), Events: unix.POLLIN}}, pollTimeoutMs); perr != nil && !errors.Is(perr, unix.EINTR) {
				return 0, &ErrTUNReadFailed{Err: perr}
			}
			continue
		}
		if errors.Is(err, unix.EINTR) {
			continue
		}
		return 0, &ErrTUNReadFailed{Err: err}
	}
}

// Write writes an IP packet p to the TUN device.
// Returns the number of bytes written and any error encountered.
// Returns ErrTUNClosed if the device has been closed.
// Использует отдельный writeMu: запись не блокируется на
// параллельном ожидании пакета в Read.
func (t *TUN) Write(p []byte) (n int, err error) {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()

	for {
		if t.closed.Load() {
			return 0, ErrTUNClosed
		}

		n, err = unix.Write(t.fd, p)
		if err == nil {
			return n, nil
		}

		// Неблокирующий fd: буфер приёма переполнен — ждём POLLOUT
		// с таймаутом, проверяя закрытие (см. Read).
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) {
			if _, perr := unix.Poll([]unix.PollFd{{Fd: int32(t.fd), Events: unix.POLLOUT}}, pollTimeoutMs); perr != nil && !errors.Is(perr, unix.EINTR) {
				return 0, &ErrTUNWriteFailed{Err: perr}
			}
			continue
		}
		if errors.Is(err, unix.EINTR) {
			continue
		}
		return 0, &ErrTUNWriteFailed{Err: err}
	}
}

// Close closes the TUN device and releases the associated resources.
// It is safe to call Close multiple times; subsequent calls return ErrTUNClosed.
func (t *TUN) Close() error {
	if t.closed.Swap(true) {
		return ErrTUNClosed
	}

	if err := t.closeFD(); err != nil {
		return &ErrTUNCloseFailed{Err: err}
	}

	return nil
}

// closeFD closes the underlying file descriptor.
func (t *TUN) closeFD() error {
	if t.fd < 0 {
		return nil
	}
	err := unix.Close(t.fd)
	t.fd = -1
	return err
}

// Name returns the name of the TUN interface.
func (t *TUN) Name() string {
	return t.name
}

// MTU returns the MTU of the TUN interface.
func (t *TUN) MTU() int {
	return t.mtu
}

// IsClosed returns whether the TUN device has been closed.
func (t *TUN) IsClosed() bool {
	return t.closed.Load()
}
