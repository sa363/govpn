//go:build windows
// +build windows

package client

import (
	"fmt"
	"os"
	"os/exec"
)

// runHook выполняет команду post_up через cmd.exe (Windows).
// Используется %COMSPEC% (по умолчанию cmd.exe) с флагом /C.
// Команда не логируется: она может содержать секреты (ключи, пароли).
func (c *Client) runHook(cmd string) error {
	c.log.Info("running post_up hook")

	comspec := os.Getenv("COMSPEC")
	if comspec == "" {
		comspec = "cmd.exe"
	}
	out, err := exec.Command(comspec, "/C", cmd).CombinedOutput()
	if err != nil {
		return fmt.Errorf("post_up hook: %w: %s", err, out)
	}
	return nil
}
