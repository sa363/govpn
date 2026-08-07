//go:build !windows
// +build !windows

package client

import (
	"fmt"
	"os/exec"
)

// runHook выполняет команду post_up через /bin/sh (Unix-системы).
// Команда не логируется: она может содержать секреты (ключи, пароли).
func (c *Client) runHook(cmd string) error {
	c.log.Info("running post_up hook")

	out, err := exec.Command("/bin/sh", "-c", cmd).CombinedOutput()
	if err != nil {
		return fmt.Errorf("post_up hook: %w: %s", err, out)
	}
	return nil
}
