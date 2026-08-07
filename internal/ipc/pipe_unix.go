//go:build !windows

package ipc

import (
	"context"
	"net"
	"os"
	"path/filepath"
)

// DefaultSocketPath возвращает путь к unix socket демона
// (~/.vpn/vpn-client.sock). Директория создаётся при Listen.
func DefaultSocketPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".vpn", "vpn-client.sock"), nil
}

// Listen создаёт unix socket listener. Удаляет «протухший» сокет,
// оставшийся после аварийного завершения предыдущего демона.
func Listen(socketPath string) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(socketPath), 0o700); err != nil {
		return nil, err
	}
	if err := os.Remove(socketPath); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	return net.Listen("unix", socketPath)
}

// Dial подключается к unix socket демона с учётом контекста.
func Dial(ctx context.Context, socketPath string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "unix", socketPath)
}
