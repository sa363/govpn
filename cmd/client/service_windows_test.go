//go:build windows

package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"vpn/internal/winsvc"
)

// TestServiceNameMatchesWinsvc: имя службы в сообщениях IPC (serviceName,
// main.go — доступно и на Linux-сборке) должно совпадать с именем, под
// которым службу регистрируют SCM и установщик (winsvc.Name).
func TestServiceNameMatchesWinsvc(t *testing.T) {
	if serviceName != winsvc.Name {
		t.Fatalf("serviceName = %q, winsvc.Name = %q", serviceName, winsvc.Name)
	}
}

// TestServiceConfigPath: конфиг службы по умолчанию —
// %ProgramData%\govpn\client.yaml (раскладка установщика).
func TestServiceConfigPath(t *testing.T) {
	root := t.TempDir()
	t.Setenv("ProgramData", root)

	got, err := serviceConfigPath()
	if err != nil {
		t.Fatalf("serviceConfigPath: %v", err)
	}
	if want := filepath.Join(root, "govpn", "client.yaml"); got != want {
		t.Fatalf("serviceConfigPath = %q, want %q", got, want)
	}
}

// TestServiceConfigPathWithoutProgramData: без %ProgramData% понятная
// ошибка, а не конфиг в корне диска.
func TestServiceConfigPathWithoutProgramData(t *testing.T) {
	t.Setenv("ProgramData", "")
	if _, err := serviceConfigPath(); err == nil {
		t.Fatal("serviceConfigPath without %ProgramData% = nil, want an error")
	}
}

// TestRunServiceCommandRefusesOutsideSCM: запуск `vpn-client service` из
// консоли (не SCM) завершается ошибкой и без побочных эффектов — каталоги
// в ProgramData не создаются.
func TestRunServiceCommandRefusesOutsideSCM(t *testing.T) {
	root := t.TempDir()
	t.Setenv("ProgramData", root)
	cfgDir := filepath.Join(root, "govpn")

	err := runServiceCommand([]string{"-config", filepath.Join(cfgDir, "client.yaml")})
	if !errors.Is(err, winsvc.ErrNotUnderSCM) {
		t.Fatalf("runServiceCommand outside SCM = %v, want ErrNotUnderSCM", err)
	}
	if _, err := os.Stat(cfgDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("config directory was created outside SCM (%v)", err)
	}
}
