//go:build linux
// +build linux

package tunnel

import (
	"os"
	"strings"
	"testing"
)

// TestNewTUNAutoName проверяет, что NewTUN не принимает имя и ядро само
// назначает первый свободный tunN. Требует root и /dev/net/tun — без
// них тест пропускается (opt-in, например в Docker E2E).
func TestNewTUNAutoName(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("requires root")
	}
	if _, err := os.Stat(tunDevicePath); err != nil {
		t.Skip("no /dev/net/tun")
	}

	tun, err := NewTUN(1400)
	if err != nil {
		t.Fatalf("NewTUN: %v", err)
	}
	defer tun.Close()

	name := tun.Name()
	if name == "" {
		t.Fatal("NewTUN returned empty interface name")
	}
	if !strings.HasPrefix(name, "tun") {
		t.Fatalf("interface name %q: want tun-prefixed (kernel-assigned)", name)
	}
	if tun.MTU() != 1400 {
		t.Fatalf("MTU = %d, want 1400", tun.MTU())
	}
}

// TestNewTUNBusyNameFallback: занятое имя не мешает — NewTUN всегда создаёт
// свободный интерфейс (имя не задаётся заранее). Первый вызов держит fd на
// интерфейсе; повторный вызов обязан вернуть интерфейс с другим именем.
func TestNewTUNBusyNameFallback(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("requires root")
	}
	if _, err := os.Stat(tunDevicePath); err != nil {
		t.Skip("no /dev/net/tun")
	}

	first, err := NewTUN(1400)
	if err != nil {
		t.Fatalf("NewTUN (1st): %v", err)
	}
	defer first.Close()

	second, err := NewTUN(1400)
	if err != nil {
		t.Fatalf("NewTUN (2nd, first busy): %v", err)
	}
	defer second.Close()

	if first.Name() == second.Name() {
		t.Fatalf("second TUN reused busy name %q: want a free one", first.Name())
	}
}
