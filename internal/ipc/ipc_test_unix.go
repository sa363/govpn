//go:build !windows

package ipc

import (
	"net"
	"path/filepath"
	"strings"
	"testing"
)

// testSocketPath возвращает путь unix-сокета во временной директории.
func testSocketPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "vpn-test.sock")
}

// socketPathOf извлекает путь из unix listener'а для Dial.
func socketPathOf(t *testing.T, ln net.Listener) string {
	t.Helper()
	addr := ln.Addr().String()
	if !strings.HasPrefix(addr, "@") && !strings.HasPrefix(addr, "/") {
		t.Fatalf("unexpected listener addr %q", addr)
	}
	return addr
}
