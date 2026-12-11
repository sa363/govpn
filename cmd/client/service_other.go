//go:build !windows

package main

import "errors"

// runServiceCommand — режим службы есть только на Windows: на Linux
// клиент запускается под systemd (deploy/vpn-client.service).
func runServiceCommand(args []string) error {
	return errors.New(`"service" mode is available on Windows only; on Linux run vpn-client under systemd (deploy/vpn-client.service)`)
}
