//go:build windows

package ipc

import (
	"fmt"
	"net"
	"os"
	"sync/atomic"
	"testing"
)

var testPipeCounter atomic.Uint64

// testSocketPath возвращает уникальное имя named pipe: IPC на Windows
// работает через \\.\pipe\..., файловый путь (как на Unix) недопустим.
func testSocketPath(t *testing.T) string {
	t.Helper()
	n := testPipeCounter.Add(1)
	return fmt.Sprintf(`\\.\pipe\vpn-test-%d-%d`, os.Getpid(), n)
}

// socketPathOf возвращает адрес listener'а (имя named pipe) для Dial.
func socketPathOf(t *testing.T, ln net.Listener) string {
	t.Helper()
	return ln.Addr().String()
}
