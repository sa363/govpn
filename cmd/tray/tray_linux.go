//go:build !windows

package main

import (
	"fmt"
	"os"
)

// main — заглушка для Linux/macOS. Полноценный tray требует
// getlantern/systray с CGO (GTK/appindicator), что противоречит
// чистой Linux-сборке проекта (CGO_ENABLED=0). Управление демоном
// на Linux выполняется через IPC: unix socket в ~/.vpn/ (см. docs/tray.md).
func main() {
	fmt.Fprintln(os.Stderr,
		"vpn-tray: system tray is not supported on this platform; "+
			"run the daemon with -ipc and control it via the IPC channel")
	os.Exit(1)
}
